# teeVM implementation notes

These notes record wire formats, cryptographic parameters, and engineering decisions that are not
obvious from reading the code. For the high-level architecture and trust model, see
[DESIGN.md](DESIGN.md).

## Key derivation and vetKD

vetKD produces BLS12-381 vetKeys rather than ECDSA, BIP-340, Ed25519, or `fn-dsa` keys. ICP's
threshold signing APIs cover only the first three schemes and cannot sign `fn-dsa`, and switching a
scheme to threshold signing later would change its public keys. teeVM therefore uses one uniform
vetKD-to-local derivation pipeline across all four schemes.

| Key | vetKD context | vetKD input | `derive_symmetric_key` domain |
| --- | --- | --- | --- |
| `DK₀` | `teevm:decryption-key` | `v0` | `teevm/v0/decryption-key` |
| `AS₀` | `teevm:decryption-key` | `v0` | `teevm/v0/attestation-key` |
| `SS₀` | `teevm:signing-key` | `v0/<VK hex>` | `teevm/v0/signing-seed` |

Combining each 32-byte value with the 32-byte hedge secret `S` uses BLAKE3 `derive_key`
(`BLAKE3-KDF`):

- `DK' = BLAKE3-KDF("teevm/v0/decryption-key", DK₀ ‖ S)` (`RawDecryptionKey::hedge`).
- `SS' = BLAKE3-KDF("teevm/v0/signing-seed", SS₀ ‖ S)` (`signing::hedge_seed`), derived once per VK
  at `deploy` and stored sealed under `DK'`.
- `AS' = BLAKE3-KDF("teevm/v0/signing-seed", AS₀ ‖ S)` (`signing::hedge_seed`), derived from the same
  canister vetKey as `DK₀` so the canister makes only one canister-wide vetKD call. Because `DK₀`
  and `AS₀` share that underlying vetKey, compromising both that vetKey and `S` exposes both `DK'`
  and `AS'`. In the same step that hedges `AS₀` with `S`, teeVM expands `AS'` into the Falcon-1024
  attestation key pair, seals the 2305-byte secret key under `DK'` at `"v0/attestation"`, stores
  both halves in stable memory, sets `certified_data`, and zeroizes and drops `AS₀`, `AS'`, and the
  secret key so `AS'` stays off the heap.
- `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' ‖ signing_nonce ‖ scheme.id())`
  (`signing::mix_signing_nonce`), derived locally in `public_keys` and `run`.

Because `DK₀`, `SS₀`, `AS₀`, `S`, `SS'`, and `signing_nonce` are fixed 32-byte inputs, every
concatenation above is unambiguous. The combiner treats BLAKE3 `derive_key` as a dual PRF of its two
halves ([Bellare and Lysyanskaya, ePrint 2015/1198](https://eprint.iacr.org/2015/1198) and
[Bindel et al., PQCrypto 2019, ePrint 2018/903](https://eprint.iacr.org/2018/903)), which is
heuristic because BLAKE3's compression function is not indifferentiable
([BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.tex)).

Each `SignatureScheme` has one canonical string (`SignatureScheme::id`), formed by replacing `_`
with `-` and lowercasing. That string is bound into `SK` derivation, updatable VKs, error messages,
and `public_keys` attestation encoding, so changing it moves keys and breaks attestations:

| `SignatureScheme` | `SignatureScheme::id` |
| --- | --- |
| `Ecdsa_Secp256k1` | `ecdsa-secp256k1` |
| `Schnorr_Secp256k1` | `schnorr-secp256k1` |
| `Ed25519` | `ed25519` |
| `Fn_Dsa_1024_V0_4_0` | `fn-dsa-1024-v0-4-0` |

Local key expansion from each 32-byte `SK`:

- **ECDSA and BIP-340:** interprets `SK` big-endian as a secp256k1 scalar. If zero or at least the
  group order (probability about 2⁻¹²⁸), rehashes with `BLAKE3-KDF("teevm/v0/secp256k1-scalar", x)`
  until valid. Distinct `scheme.id()` values separate the two schemes' scalars.
- **Ed25519:** uses `SK` as the RFC 8032 secret key seed.
- **`fn-dsa-1024-v0-4-0`:** runs local `fn-dsa 0.4.0` degree-1024 keygen with `ZeroizingChaCha20`
  seeded by `SK`.

vetKD transport keys are seeded from `raw_rand` and checked via `decrypt_and_verify` against
`vetkd_public_key`. Replicas know `raw_rand`, so transport encryption provides no confidentiality
beyond the subnet TEEs.

### Fetch lifecycle and upgrade guards

Because `init` cannot make inter-canister calls, `init` and `post_upgrade` schedule a zero-delay
timer to fetch `DK₀`.
`deploy` (immutable and first updatable) and `prepare` can also trigger a `DK₀` fetch once `S` is
set. Failed fetches share an exponential backoff (1s, 2s, 4s, up to 64s) between timers and ingress
calls so vetKD retries cannot be spammed. `public_keys`, `run`, and `attestation_key` never start a
vetKD call.

`vetkd_key_name` (`test_key_1` locally and in tests, `key_1` on mainnet) and
`store::STABLE_FORMAT_VERSION` are fixed at install. `post_upgrade` accepts absent or identical
`vetkd_key_name` (because `icp` re-sends `init_args` on upgrade), traps on a mismatched key name or
`stable_format_version`, and immediately re-certifies `ATTESTATION_KEY` if present.
`STABLE_FORMAT_VERSION` stays 1. `previous_hash` is absent on a first deploy. It decodes as null,
and that null means the stored signature is
`BLAKE3(u32be(version) || BLAKE3(wasm))`. `post_upgrade` does not rewrite those records.

## Provisioning S

`S` is delivered sealed over HPKE rather than through canister environment variables, which status
viewers and subnet admins can read.

- **Ephemeral provisioning key.** Drawn from 32 bytes of `raw_rand` as an `MLKEM1024-P384` seed
  (`PrivateKey::from_bytes`, then `Kem::sk_to_pk`). Drawn on demand by `provisioning_key`, it stays
  on the heap and is dropped on a successful `provision` or on upgrade. Once `S` is set, a
  controller can still call `provisioning_key` to draw one heap-only key pair to verify a backup of
  `S` via
  `provision`, which compares the decrypted candidate against stored `S` in constant time
  (`subtle::ConstantTimeEq`) and zeroizes the candidate. Call `provisioning_key` as a certified
  update, never `--query`, and verify the subnet certificate before sealing `S`. Prefer
  `hedge_status` over re-sending `S`, because each `provision` call records an ingress message.
- **Wire format.** HPKE (RFC 9180) base mode with `MLKEM1024-P384`, HKDF-SHA256, and
  ChaCha20-Poly1305. Ciphertext is 1713 bytes (`1665` encapsulated key + `32` secret + `16` tag)
  with empty AAD and `info`:

```text
"teevm/v0/hedge-provision" || u32be(len(canister_id)) || canister_id || SHA-256(provisioning_pk)
```

- **Check value.** `BLAKE3-KDF("teevm/v0/hedge-check", S)`, returned by `provision` and
  `hedge_status` once `S` is set. Keys from `prepare` and `public_keys` also reproduce after a
  same-`S` reinstall.
- **Operator procedure.** Keep at least two offline backups of `S`, and keep `S` out of `icp.yaml`,
  environment variables, CI, and logs.

  1. Generate `S` offline (mode `0600`) with `scripts/hedge-provision gen <path>`, which prints its
     check value.
  2. Read the canister's provisioning key with a certified `provisioning_key` update call from a
     controller.
  3. Seal `S` into a Candid argument with
     `scripts/hedge-provision seal --canister <principal> --pk <key> --secret <path> --candid`,
     then submit that printed argument to `icp canister call teevm provision`.
  4. Confirm the check value returned by `provision` and `hedge_status` with
     `scripts/hedge-provision verify --secret <path> --check <hex>`, which prints `ok` on a match.

## Encryption and at-rest sealing

**Private input HPKE.** Single-shot HPKE (RFC 9180) base mode using `MLKEM1024-P384` (KEM id
`0x0051`), HKDF-SHA256, and ChaCha20-Poly1305, pinned to `hpke =0.15.3`. The private key seed is
`BLAKE3-KDF("teevm/v0/prepare", DK' ‖ VK ‖ nonce)` passed straight to `PrivateKey::from_bytes`,
bypassing `DeriveKeyPair` so library changes to `DeriveKeyPair` cannot move keys. The wire format is
the 1665-byte encapsulated key (1568-byte ML-KEM-1024 ciphertext followed by a 97-byte uncompressed
P-384 SEC1 point) plus ciphertext and 16-byte tag (`1665 + len(plaintext) + 16` bytes), with empty
AAD and `info`:

```text
"teevm/v0/private-input" || VK || nonce || u32be(len(principal)) || principal
```

`principal` is `Principal::as_slice()`. Rust clients seal with `teevm_core::seal` (and the canister
crate exposes `teevm::envelope::seal`). Any failure,
including an off-curve P-384 point caught during `decap`, returns `DecryptionFailed`. Because
prepare nonces are unrecorded, the same immediate caller can submit a ciphertext again and receive
the same stdout (with identical ECDSA and Ed25519 signatures, and freshly hedged BIP-340 and
`fn-dsa-1024-v0-4-0` signatures).

**Zeroization and P-384 tables.** `seed`, `PrivateKey`, and the decrypted plaintext `Vec` zeroize on
drop, and `run` drops its `DK'` handle and plaintext copy before any await (an await checkpoints
the Wasm heap). `hpke` 0.15.3 does not wipe its internal scratch buffers during `open`. `p384`'s
`precomputed-tables` feature and the single-threaded `critical_section` shim are wasm32-only.
Native unit tests take the no-table path while PocketIC exercises the table path. The P-384
basepoint table builds lazily once per Wasm instance (~107M instructions on the first `prepare`,
~28M thereafter on PocketIC).

**At-rest sealing.** Module signing seeds (`SS'`, 32 bytes -> 48-byte ciphertext) and the
canister-wide Falcon-1024 attestation secret key (2305 bytes) are sealed with AES-256-GCM-SIV under
`BLAKE3-KDF("teevm/v0/at-rest", DK')`, nonce `SHA-256(path)[..12]`, and AAD `path`. Module paths are
`v0/<64-hex-char VK>` (stored in `ModuleV0.sealed_signing_seed` or
`UpdatableModule.sealed_signing_seed`), and the attestation key path is `"v0/attestation"` (stored
in `AttestationKeyRecord::V0`).

## Signing and attestation wire formats

On wasm32, `ic-dummy-getrandom-for-wasm` wires `getrandom` to fail unconditionally so accidental OS
randomness cannot diverge replicas. For hedged calls (`public_keys`, and `run` when requesting
`Schnorr_Secp256k1` or `Fn_Dsa_1024_V0_4_0`), teeVM draws one 32-byte consensus `raw_rand` tape and
expands a per-scheme hedge `aux_rand = BLAKE3-KDF("teevm/v0/signing-aux", raw_rand ‖ scheme.id())`,
dropping the tape before the `settle` await.

| `SignatureScheme` | Message and signing details | Public key and signature |
| --- | --- | --- |
| `Ecdsa_Secp256k1` | Raw 32-byte `stdout` prehash (`sign_prehash`, no extra SHA-256), RFC 6979, low-S. Requires 32-byte `committed` != 0 mod `n` | 33-byte compressed SEC1 key, 64-byte compact `r ‖ s` signature |
| `Schnorr_Secp256k1` | Raw `stdout` of any length, BIP-340 `sign_raw` with `aux_rand` | 32-byte x-only key, 64-byte signature |
| `Ed25519` | Raw `stdout` of any length, pure RFC 8032 | 32-byte key, 64-byte signature |
| `Fn_Dsa_1024_V0_4_0` | Raw `stdout` of any length, `fn_dsa::DOMAIN_NONE` (`b""`), `HASH_ID_RAW`, hedged with `aux_rand` | 1793-byte key (`0x0A`), 1280-byte signature (`0x3A`) |

**ECDSA details.** `sign_prehash` avoids double-hashing Bitcoin BIP-143 sighashes. Raw-digest ECDSA
admits existential forgery on `z = 0`, so `parse_committed` (before the charge) and
`Committed::from_output` (before unsealing `SS'`) reject both the 32-zero-byte digest and the 32-byte
big-endian encoding of the secp256k1 group order `n`. `k256` 0.14 `SigningKey::sign_prehash` runs
RFC 6979 with empty additional data and ignores `aux_rand`.

**`fn-dsa-1024-v0-4-0` details.** Pinned to `fn-dsa = "=0.4.0"`, a pre-1.0 draft that is neither
round-3 Falcon nor FIPS 206 (FIPS 206 will be a separate scheme with separate keys). Signing seeds a
`ZeroizingChaCha20` RNG with
`BLAKE3-KDF("teevm/v0/fn-dsa-0.4.0/signing-seed", secret_key ‖ message ‖ aux_rand ‖ domain)`.
`domain` is `fn_dsa::DOMAIN_NONE` (`b""`) for run stdout and developer-signed programs, and
`teevm/v0/public-keys` for `public_keys` attestations. Because two signatures of one GPV hash point
leak the secret (ePrint 2007/432), bumping `fn-dsa` requires bumping `FN_DSA_IMPL_TAG`
(`fn-dsa-0.4.0`). `signing::sign` verifies every produced signature against the signing key's
verifying key before returning it.

With `HASH_ID_RAW`, `hvk` is `SHAKE256(public_key)` (64 bytes, also the last 64 bytes of the signing
key), and `mu = SHAKE256(hvk ‖ 0x00 ‖ u8(len(domain)) ‖ domain ‖ message)`. Public keys start with
`0x0A` (followed by the NTT polynomial, 14 bits per coefficient mod 12289), and signatures start with
`0x3A`, followed by a 40-byte nonce and a zero-padded compressed polynomial (L-infinity bound 840).
Although `fn-dsa` uses hardware `f64` on x86_64 and aarch64 and integer emulation on wasm32, native
and `wasm32-wasip1` signatures are byte-identical, verified by CI through
`src/teevm/testdata/fn-dsa-1024-v0-4-0.txt`, locked `Cargo.lock` checksum assertions, and the
`falcon-fingerprint` crate under wasmtime.

### `public_keys` attestation encoding and offline verification

`public_keys` signs the following canonical message under FN-DSA domain `teevm/v0/public-keys`
(`mu = SHAKE256(SHAKE256(attestation_pk) || 0x00 || 0x14 || "teevm/v0/public-keys" || message)`):

```text
vk (32 bytes)
|| signing_nonce (32 bytes)
|| u8(len(canister_id))
|| canister_id (Principal::as_slice(), up to 29 bytes)
|| u8(key_count)
|| for each (scheme, key) in ascending UTF-8 byte order of scheme_id:
     u8(len(scheme_id)) || scheme_id (UTF-8 bytes) || u16be(key_len) || key_bytes
```

`SignatureScheme::Ord` orders by ascending UTF-8 `scheme.id()` (`ecdsa-secp256k1` < `ed25519` <
`fn-dsa-1024-v0-4-0` < `schnorr-secp256k1`), so `BTreeSet`, `BTreeMap`, Candid wire serialization,
and the attestation message share one canonical order independent of Rust declaration order or
request wire order.

To verify offline:

1. Call the uncharged `attestation_key()` query for `{ public_key, certificate }`, verify the CBOR
   tag 55799 IC `Certificate` against the IC root public key (checking subnet delegation,
   `canister_ranges`, and `/time`), confirm `/canister/<canister_id>/certified_data` equals
   `SHA-256("teevm/v0/certified-attestation-key" || public_key)`
   (`teevm::signing::certified_attestation_key_hash`), and check certified `module_hash` and
   `controllers`.
2. Supply your own expected `(canister_id, vk, signing_nonce)`, check that `keys` is non-empty and
   contains every expected scheme with the exact key length (`signing::public_key_len`), and verify
   `attestation` under `DomainContext(b"teevm/v0/public-keys")` (or call
   `teevm::signing::verify_public_keys_attestation`).

## Guest runtime and instruction accounting

**WASI validation and program canister shim.** Modules are validated with `wasmparser` before
transformation: they must import only functions from the 46-function `wasi_snapshot_preview1` table
with exact signatures, export `_start: [] -> []` and `memory`, and stay within standard core Wasm
(multi-memory, custom page sizes, memory64, components, threads, GC, exceptions, SIMD, and wide
arithmetic are excluded; see [`docs/guest-wasm.md`](docs/guest-wasm.md)). Guests are transformed into dedicated program canisters (see
`docs/guest-program-canisters.md`) capped at 64 MiB linear memory, 1 memory, and 1 MiB stdout
(leaving room under the 2 MiB IC reply limit for all four signatures, checked by a compile-time
assertion). Shim behavior: `argv` is `["guest"]`, environment is empty, stderr is discarded, all
four preview 1 clocks return 0 with 1 ns resolution, `fd_prestat_get` returns `EBADF` (which stops
wasi-libc preopen scanning), stdio supports one `fd_close`, `fd_seek` and `fd_tell` return
`ESPIPE`, and unsupported WASI calls return `ENOSYS`.

**`random_get`.** Seeded with `ZeroizingChaCha20` from
`BLAKE3-KDF("teevm/v0/guest-random", DK' ‖ VK ‖ u64le(len(stdin)) ‖ stdin)`. Excluding the prepare
nonce keeps reruns deterministic across nonces, while binding `VK` and `stdin` stops a caller from
replaying another caller's stream under different input.

**Program canister execution and instruction accounting.** Every runnable module executes in its
own program canister holding no keys; legacy stored modules without a program canister are rejected
with `InvalidModule` before charging and are not auto-migrated. After `charge` and decryption,
`run` calls `canister_update exec` on the module's program canister (trapping unless
`ic0.msg_caller` is teeVM) with an unbounded wait. An unbounded wait avoids deadline-triggered
`SysUnknown` rejects while a legal guest runs up to the 40 billion instruction subnet limit. The
plaintext input crosses only same-subnet inter-canister queues on the confidential subnet. On a
guest trap, instruction-limit abort, or `SysUnknown` reject, teeVM infers burned guest instructions
from the program canister's cycle drop under the per-canister guard, replenishes the program
canister's spent cycles, settles `prices.run(inferred).min(reserved)`, and returns `GuestFailed`
(falling back to `prices.run(MAX_RUN_INSTRUCTIONS).min(reserved)` if `canister_status` fails, or
settling `used = 0` on a `SysTransient` reject where the guest never ran). On a reply, `run` meters
only the guest instructions returned by `exec` (`ic0.performance_counter(0)` inside the program
canister), excluding teeVM's own host slices for HPKE decrypt, guard, replenish, `raw_rand`, and
signing. A trap before `settle` leaves the reservation in place.

## Billing, ledger, and EVM purchases

**Microcent arithmetic and prices.** Ledger balances are signed `i64` microcents ($10⁻⁸ USD, up to
about $92 billion). Active prices live in stable memory (defaulting to `PRICES`), are returned by
`prices`, and can be updated at runtime by controllers via `set_prices`:

| Method | Default price |
| --- | --- |
| `deploy` | $0.70 (`deploy_base`) + $1.00 per 10⁶ bytes (`100` microcents per raw Wasm byte) |
| `prepare` | $0.00 (folded into `run`; skips ledger when `0`) |
| `public_keys` | `max($0.01, ceil(instructions × 25,000 / 1,000,000))` microcents ($10.00 reservation) |
| `run` | $0.10 flat including `0.4B` guest instructions, plus `ceil(max(0, instructions - 400,000,000) × 25,000 / 1,000,000)` microcents ($1.00 reservation) |

Instruction pricing multiplies `numerator * billable_instructions` in 128 bits and rounds up
(`div_ceil`). Because Falcon-1024 attestation signing takes ~128M wasm32 instructions, every
`public_keys` call exceeds the 40M-instruction $0.01 floor (~$0.033 for EC or Ed25519 schemes,
~$0.14 with `Fn_Dsa_1024_V0_4_0`). A `run` whose computed price exceeds `run_reservation` settles
`used = reserved` with no extra debit.

| Method | Checked free before `charge` | Paid work |
| --- | --- | --- |
| `deploy` | authenticated caller, 32-byte `vk`, immutable versus updatable kind conflict, readiness (`DK₀` and `S` on immutable and first updatable deploys). For `signed` `Some`, also decodable `public_key` and `previous_hash`. On first deploy, matching `vk`, `version >= 1`, and no `previous_hash`. On update, either an exact repeat of the stored `signed` fields (skipping the pre-charge frozen and stale-update checks; identical Wasm is verified after charging) or unfrozen (`< 0xffffffff`), matching scheme and key, `version >= current`, and `previous_hash` equal to BLAKE3 of the stored Wasm. Omitting it, or sending one on a first deploy, is rejected before charging | gzip decompression up to 10 MiB (`deploy_base` charged before decompression, remaining raw-byte fee after, with both held in the reservation until install succeeds), WASI validation, `vk` hash check or developer signature verification, one-time vetKD seed derivation, program-canister transformation and install/reinstall, and storage write (invalid Wasm, gzip-bomb/corrupt gzip, a different Wasm with repeated `signed` fields, or a bad signature stays charged; platform-side create/install/reinstall or vetKD failures settle the full reservation with `used = 0`) |
| `prepare` | authenticated caller, 32-byte `vk` and `nonce`, readiness (`DK₀` and `S`) | deriving the 1665-byte HPKE public key (charges `prices.prepare` only when non-zero) |
| `public_keys` | authenticated caller, 32-byte `vk` and `signing_nonce`, non-empty defined `schemes`, readiness (`DK₀`, `S`, and attestation key), deployed module, `i64` reservation fit | `raw_rand`, local key derivation from `SS'`, Falcon-1024 attestation signing, and settlement |
| `run` | authenticated caller, 32-byte `vk`, `nonce`, and `signing_nonce`, non-empty defined `schemes`, `committed` rules (32 bytes and != 0 mod `n` for ECDSA, at most 1 MiB otherwise), readiness (`DK'` held), deployed module with a program canister, `i64` reservation fit | HPKE open (`DecryptionFailed` settles `prices.run_base`), program canister `exec` call (traps/aborts settle inferred guest usage and replenish cycles), output checks, optional `raw_rand`, local signing from `SS'`, and settlement against guest instructions |

**Ledger chargers and settlement.** `icp deploy` wires `PUBLIC_CANISTER_ID:ledger` and
`PUBLIC_CANISTER_ID:teevm` as canister environment variables. Paid methods call ledger `charge`
directly with an unbounded wait without reading `balance_of` first. `charge` refuses any debit that
would take a balance below zero and adds accepted debits to `Reserved(charger, account)`. `settle`
requires `used <= reserved <= Reserved(charger, account)`, credits `reserved - used` back when
positive, and subtracts `reserved` from `Reserved`. `revoke_charger` blocks new charges while
allowing that principal to settle open reservations. `balance_of` answers only the account, a ledger
controller, or teeVM.

**EVM purchases and withdrawals (Ethereum and Base).** Deposit addresses come from the ledger's
threshold ECDSA key at derivation path `["eth-deposit", principal]`. When both Ethereum and Base are
configured, `set_payment_config` requires the same `ecdsa_key_name` and distinct `chain_id` values,
so `deposit_address` returns the same `0x...` address across Ethereum (USDC/USDT) and Base mainnet
(`chain_id = 8453`, Circle USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, 6 decimals). Each
accepted stablecoin base unit buys 100 microcents ($0.000001), with a $10 `MINIMUM_PURCHASE` and up
to 20 transaction hashes per claim (`claim_deposits` for Ethereum, `claim_deposits_on` for Ethereum
or Base). Claims reject anonymous callers (`Unauthorized`), unconfigured chains (`NotAccepted`), and
empty (`NothingToClaim`), malformed, or oversized (`InvalidArgument`) `tx_hashes` before any debit,
rate-limit check, or outcall. For an existing account, claims debit `POINTLESS_CLAIM_FEE` ($0.25,
25,000,000 microcents) before calling `ecdsa_public_key` or HTTPS outcalls, keeping the fee if
nothing is credited (including when the balance is zero or negative) and refunding it in the same
write if any transfer is credited. When every submitted transaction is valid, finalized, and all
matching transfers to the caller's deposit address were already credited to the caller (for
example, already credited by the deposit watcher or won in a concurrent race), the fee is waived
(fast-pathed with zero outcalls via Memory 11 `CREDITED_TX_ACCOUNTS`, or refunded on a concurrent
race). A brand-new non-anonymous principal (absent from `BALANCES`) may
self-serve its first claim on Ethereum or Base without a prior controller grant. Any claim that
cannot prepay `POINTLESS_CLAIM_FEE` from an existing balance (brand-new accounts, and existing
accounts whose balance is below `POINTLESS_CLAIM_FEE`) checks a bounded per-principal cooldown (60
s, up to 128 tracked principals) and then acquires `2 + distinct_hashes` outcall units from a global
GCRA rate limiter (Memory 7; 30-outcall burst, 20 s per outcall) synchronously before any await,
rejecting excess traffic with `PaymentFailed` before making outcalls or debiting the fee. A
qualifying claim (`>= MINIMUM_PURCHASE`) opens or recovers the account, clears its per-principal
cooldown, and refunds its global rate-limit reservation; a failed, empty, or below-minimum claim
keeps both the cooldown and global rate-limit charge (and leaves no account in `BALANCES` for
unopened principals). Claims check `eth_chainId` against the configured `chain_id`, read
`eth_getBlockByNumber("finalized")` before fetching `eth_getTransactionReceipt` (preventing reorg
races), and record credited transfers in one non-awaiting step (`(tx_hash, log_index)` in Memory 2
for Ethereum, `(chain_id, tx_hash, log_index)` in Memory 8 for non-Ethereum chains). `transform_rpc`
strips headers, keeps only required JSON fields, and sorts keys for replica consensus. `rpc_url` is
returned only to controllers, and error paths strip paths, queries, userinfo, and API-key-like
tokens, keeping only the host. `withdraw` accepts an optional `chain` (defaulting to Ethereum; Base
accepts `Usdc` only), signs an EIP-1559 ERC-20 `transfer` (100,000 gas limit) with the configured
`chain_id`, normalizes `s` to low-S, recovers parity by key recovery, and broadcasts with
`transform_send` treating `"already known"` responses as accepted. `withdraw_eth` recovers native
ETH on Ethereum from a deposit address (for example, leftover gas after an ERC-20 withdrawal) to an
externally owned account (EOA): after checking `eth_chainId`, it verifies via `eth_getCode` at
`"latest"` that the recipient has empty bytecode (refusing contract recipients before signing so the
fixed 21,000-gas transfer cannot fail on contract receive code while burning deposit gas), reads the
deposit address's `"latest"` balance with `eth_getBalance`, deducts the EIP-1559 21,000-gas maximum
fee (`21_000 * max_fee_per_gas`), refuses before signing if the balance does not exceed that maximum
gas cost, and signs and broadcasts a 21,000-gas EIP-1559 transfer with empty calldata via
`transform_send`. Retrying an uncertain broadcast for either method with the same nonce cannot
double-send.

**Delegated claims and deposit watcher (Cloudflare Worker).** `deposit_address` derives an
account's threshold-ECDSA deposit address with no outcall, and records `(address, issued_at)` once
per principal in the deposit-address registry (`MemoryId(16)` / `MemoryId(17)`, updating in place if
`ecdsa_key_name` rotates). First-time writes from unfunded `deposit_address` calls (principals
absent from `BALANCES`) are bounded by `MAX_UNFUNDED_DEPOSIT_ADDRESSES` (`10,000`) and a global GCRA
rate limiter (`MemoryId(18)`, 60-entry burst, 10 s per entry) so unfunded callers cannot grow stable
storage without bound while `deposit_address` still returns the derived address. Funded accounts and
credited claims (`credit_claimed_deposits`) bypass those unfunded limits so every depositing account
is always recorded; failed or below-minimum claims write nothing. To support automatic deposit crediting
without putting watching logic or webhook state in the ledger canister, the ledger exposes
`set_claimer` / `claimer` / `deposit_root_key` (controller-only) and delegated
`claim_deposits_for` / `claim_deposits_for_on` (callable only by a controller or the configured
claimer; charges no `POINTLESS_CLAIM_FEE`, skips self-serve rate limits, and returns only
`DelegatedPurchase { credited }` so the claimer never learns private account balances). Uncached
calls from the configured claimer are bounded by a per-account GCRA rate limiter (`MemoryId(13)`,
24-outcall burst, 10 s per outcall) checked ahead of a global GCRA rate limiter (`MemoryId(12)`,
120-outcall burst, 2 s per outcall) so one noisy account cannot starve other accounts while total
canister HTTPS outcall cycles stay capped; cached replays in `MemoryId(11)` still short-circuit
with zero outcalls before touching either GCRA, and controller calls are not blocked by a saturated
claimer bucket.

**Controller-only history and account queries.** For operational visibility without exposing
`payment_config` (`rpc_url` or keys), controllers can query three read-only paged endpoints (default
and max `limit` of `100`, rejecting `0` with `InvalidArgument`; non-controllers receive
`Unauthorized`):

- `deposits(DepositsRequest)`: returns credited transfers recorded in the append-only deposit log
  (`MemoryId(14)`, indexed per account in `MemoryId(15)`) newest first with optional `start` cursor,
  `limit`, and `account` filter, plus `next` and `total`. Each entry records `id`, `account`,
  `chain`, `asset` (`Usdc` or `Usdt`), `token_amount` (base units), `credited` (microcents),
  `tx_hash`, `log_index`, `credited_at` (IC time in ns), and `status` (`Credited`). Every entry is
  written in the same non-awaiting step as the balance credit across `claim_deposits`,
  `claim_deposits_on`, `claim_deposits_for`, and `claim_deposits_for_on`. Pending deposits live in
  the off-chain watcher, not the ledger, and history starts at the upgrade with no backfill of
  earlier deposits.
- `deposit_addresses(DepositAddressesRequest)`: returns principals whose deposit address was derived
  via `deposit_address` or a claim path since the upgrade, newest first (`account`, checksummed
  `address`, and first-issued `issued_at`), paged with `start`, `limit`, `next`, and `total`.
- `accounts(AccountsRequest)`: pages directly over `BALANCES` (`MemoryId(0)`) in ascending
  `Principal` order (`account` and `balance`, with `start : opt principal`, `limit`, `next`, and
  `total`), covering all accounts including those created before the upgrade.

The Cloudflare Worker and Workflow live in `workers/deposit-watcher/`:

- After calling `deposit_address()`, the Rust client, CLI, Rust SDK, and WASI P3 SDK call the
  Worker's `POST /watch {principal}` best-effort against the hardcoded mainnet Worker URL (with a
  build-time `TEEVM_DEPOSIT_WATCHER_URL` override available only under `test-overrides`).
- `POST /watch` is rate-limited per client IP (`WATCH_RATE_LIMITER`) plus globally on new
  registrations (`WATCH_GLOBAL_RATE_LIMITER`) and bounded by an atomic `WatchRegistry` Durable
  Object (`MAX_WATCHED_ADDRESSES`, default 10,000, bypassed for already-watched principals),
  validates the non-anonymous principal, derives the deposit address offline from
  `LEDGER_ROOT_PUBLIC_KEY` and `LEDGER_ROOT_CHAIN_CODE` using IC extended BIP-32 non-hardened
  secp256k1 derivation (`["eth-deposit", principal bytes]`), stores `address -> principal` and
  per-webhook registration progress in `WatchRegistry` (with a write-once `addr:<address>` KV mirror
  and Durable Object fallback on `/webhook`), and registers missing addresses on the configured
  Alchemy Address Activity webhooks via `PATCH /api/update-webhook-addresses`.
- Incoming webhooks (`/webhook/ethereum`, `/webhook/base`, `/webhook`) stream and cap request
  bodies before verifying `X-Alchemy-Signature` HMAC-SHA256 in constant time over the raw bytes,
  filter non-removed accepted stablecoin transfers to watched addresses (dropping tiny dust below
  `MIN_PENDING_TRANSFER_BASE_UNITS`, default 500,000 = $0.50), record transfers atomically in a
  per-`(chain, principal)` SQLite-backed `PendingDeposits` Durable Object, and ensure a single
  generation-keyed `DepositClaimWorkflow` runner (backed by a Durable Object `alarm()` watchdog)
  drains ready batches of at most 20 once they reach `MIN_DEPOSIT_BASE_UNITS` (default 10,000,000 =
  $10). On partial credit, the workflow probes each hash individually so already-credited hashes
  (zero-outcall via `MemoryId(11)`) are marked credited immediately and only genuinely uncredited
  below-minimum hashes remain pending.
- `DepositClaimWorkflow` sleeps until finality (`step.sleep`, 15 minutes default for Ethereum and
  Base, plus one optional 5-minute late-finality retry if the first claim returns `NothingToClaim`,
  and durable multi-hour exponential backoff on delegated-claim rate-limit rejections), then calls
  `claim_deposits_for_on` as the claimer identity loaded from Worker secrets
  (`ALCHEMY_NOTIFY_TOKEN`, `ALCHEMY_ETH_SIGNING_KEY`, `ALCHEMY_BASE_SIGNING_KEY`, and
  `CLAIMER_IDENTITY_PEM`).
- **Trust assumption:** the Worker only affects liveness. The ledger canister independently
  re-verifies every finalized stablecoin transfer on-chain before crediting, and users can always
  claim directly through `claim_deposits` / `claim_deposits_on` via the canister API or the Rust
  and WASI P3 client SDKs.

**Mainnet deployment and upgrades.** Production IDs live in `.icp/data/mappings/production.ids.json`
on confidential subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae` under sole
controller `5677n-v4qmr-2ht3n-ldxbg-jwcql-ec5kn-mg7pf-kazuh-rzzad-4ev5h-uae` (see [BUILD.md](BUILD.md)
for `v0.3.0` / `3c84df33` module hashes):

- `teevm` (`tacke-5iaaa-aaaay-aae4q-cai`): freezing threshold `7,776,000` s (90 days); live deploys
  receive `--mode upgrade` only and are never reinstalled (only per-program canisters may be
  reinstalled on updatable program updates).
- `ledger` (`thdmq-qqaaa-aaaay-aae4a-cai`): freezing threshold `7,776,000` s (90 days); never
  reinstalled.
- `signer` (`7rqb7-fqaaa-aaaay-aafsa-cai`): freezing threshold `2,592,000` s (30 days; raising to
  `315,360,000` s and blackholing are pending); explicit `--mode upgrade signer` only, never
  reinstalled.

`scripts/deploy.sh` pins `--subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`
for new canisters, defaults to `teevm` and `ledger` (leaving `signer` explicit and upgrade-only),
always refuses reinstalling `ledger` or `signer`, inspects deployed teeVM's `candid:service`
metadata to require `--mode reinstall teevm` only when migrating from an incompatible pre-hedge or
pre-nonce format, and refuses reinstalling a teeVM that already has `provision` and `signing_nonce`.
Because teeVM holds an in-flight run's reservation cap on the heap, stop teeVM and wait for it to
reach `stopped` before upgrading the ledger or teeVM:

```bash
icp canister stop -e production teevm
./scripts/deploy.sh --mode upgrade ledger
./scripts/deploy.sh --mode upgrade teevm
icp canister start -e production teevm

# Signer is explicit and upgrade-only (keep a canister snapshot first):
./scripts/deploy.sh --mode upgrade signer
```

**Pinned attestation key.** The mainnet Falcon-1024 attestation verifying key for
`tacke-5iaaa-aaaay-aae4q-cai` (SHA-256
`d5f3291b6d52a48075aaea2b77225877653afd60168f2fc6fe3e4f809fdf2df4`) is baked into every mainnet client build as a single compile-time
constant from `clients/rust/teevm-core/src/mainnet_attestation_key.hex` and shared across the Rust,
WASI/JS, and CLI clients. There are no runtime key lists, runtime overrides, or
rotation APIs: offline verify-only clients and online mainnet sessions verify `public_keys`
attestations directly against the build-time constant without requiring IC certificate
verification, CBOR, BLS12-381, the IC root key, or a wall clock at verification time, and reject
any unexpected key swap.

Once a new attestation key is in use, the old key is dead and clients must be rebuilt with the new
constant. After any fresh install or reinstall that replaces the mainnet attestation key (once `S`
is provisioned and `attestation_key` is certified), fetch, cryptographically verify against
`MAINNET_ROOT_KEY` and the canister id, update both the pinned key
(`clients/rust/teevm-core/src/mainnet_attestation_key.hex`) and the verified IC certificate test
fixture (`clients/rust/teevm-core/tests/mainnet_attestation_cert.txt`), and rebuild:

```bash
just export-attestation-key --write
# or: ./scripts/export-attestation-key.sh --write
just build
```

If the production canister id also changed, update `MAINNET_TEEVM` and `MAINNET_TEEVM_PRINCIPAL`
in `clients/rust/teevm-core/src/pinned.rs`. A custom teeVM canister, a different hedge secret `S`, or a
PocketIC test instance uses a separate build compiled with `--features test-overrides` and
`TEEVM_ATTESTATION_KEY=<verified-hex>` (or with its verified key written to
`mainnet_attestation_key.hex`). To verify a captured `(public_key, certificate)` artifact offline
without calling mainnet, run `./scripts/export-attestation-key.sh --from-capture <path>`.

## Stable memory and updatable modules

**teeVM stable memory** (`ic-stable-structures` memory manager):

- **Memory 0 (`MODULES`):** `StableBTreeMap<[u8; 32], DeployedModule>` in externally tagged CBOR
  with byte strings: `{"V0": {"wasm", "sealed_signing_seed", "canister"}}` for immutable modules and
  `{"Updatable": {"version", "signature_scheme", "public_key", "signature", "previous_hash"?, "wasm", "sealed_signing_seed", "canister", "code_hash"}}`
  for developer-signed updatable modules. `previous_hash` is absent on a first deploy and decodes as null.
  Canister-backed records store `canister` (and `code_hash` for updatable modules) with empty `wasm`.
- **Memory 1 (`CONFIG`):** CBOR `Cell<Config>` holding `vetkd_key_name` and `stable_format_version`.
- **Memory 3 (`HEDGE`):** bounded 33-byte `Cell<StoredHedgeRecord>` (`0` for unset, or `1 || S`).
- **Memory 4 (`ATTESTATION_KEY`):** CBOR `Cell<AttestationKeyRecord>` (`Unset` or
  `{"V0": {"public_key", "sealed_secret_key"}}`).

**Ledger stable memory:** Memory 0 holds balances, Memory 1 payment config (`ethereum` and optional
`base`), Memory 2 credited Ethereum deposit keys `(tx_hash || u32be(log_index))`, Memories 3 and 4
are retired (pre-charger records), Memory 5 authorized chargers, Memory 6 `Reserved(charger,
account)`, Memory 7 the 8-byte big-endian GCRA arrival time for the global unpaid-claim rate
limiter, Memory 8 chain-scoped non-Ethereum credited deposit keys
`(u64be(chain_id) || tx_hash || u32be(log_index))`, Memory 9 tracks the `chain_id` values
recorded in Memory 2 so `set_payment_config` rejects moving a network with claim history between
`ethereum` and `base`, changing `ethereum.chain_id` after Memory 2 claims exist, or changing
`base.chain_id` after Memory 8 claims exist, Memory 10 stores the optional delegated claimer
principal (`CLAIMER`), Memory 11 (`CREDITED_TX_ACCOUNTS`, keyed by
`config_fingerprint || tx_hash || account`, where `config_fingerprint` is a Keccak-256 digest of
`chain_id`, `ecdsa_key_name`, and configured stablecoin contract addresses) records
already-credited transactions per account and payment configuration so repeat self-serve or
delegated claims waive fees with zero HTTPS outcalls without hiding uncredited transfers after a
contract or key change, Memory 12 (`DELEGATED_CLAIM_RATE_LIMIT`) and Memory 13
(`DELEGATED_CLAIM_ACCOUNT_RATE_LIMITS`) hold the global and per-account GCRA rate limiters for
delegated claims, Memory 14 (`DEPOSIT_LOG`) and Memory 15 (`DEPOSIT_LOG_BY_ACCOUNT`) store the
append-only credited deposit log and its per-account index (history starts at the upgrade; no
backfill), and Memory 16 (`DEPOSIT_ADDRESSES`) and Memory 17 (`DEPOSIT_ADDRESS_ORDER`) store the principal-to-deposit-address
registry and its newest-first sequence index, and Memory 18 (`DEPOSIT_ADDRESS_RATE_LIMIT`) holds the
8-byte big-endian GCRA arrival time bounding first-time registry writes from unfunded
`deposit_address` calls. If a pre-upgrade ledger
had Memory 2 claims and disabled `ethereum` before upgrading, a controller attributes the missing
chain ID once via `set_legacy_ethereum_chain` before re-enabling payments.

**Updatable module checks.** `VK = BLAKE3(UTF-8(SignatureScheme::id()) || public_key)`, where
`public_key` must decode under `signature_scheme`. With `previous_hash` null, the developer signs
`BLAKE3(u32be(version) || BLAKE3(new wasm))`. With it present, the preimage appends that previous
hash. For canister-backed updatable records (which clear `wasm`), the canister checks
`previous_hash` against the stored `code_hash` field (`BLAKE3` of the deployed Wasm, not the prior
deploy's `previous_hash`); for legacy records without a program canister, it hashes the stored
`wasm`. A replacement that omits it is rejected before charging. Every scheme signs those 32 bytes.
`fn-dsa-1024-v0-4-0` uses `fn_dsa::DOMAIN_NONE` (`b""`) and `HASH_ID_RAW`. `signing::sign_deploy`
takes the signer's `aux_rand` for hedged schemes. ECDSA and Ed25519 ignore it, and verification
takes only `(public_key, message, signature)`. Immutable deploys do not use this signature.
On an update, `deploy` checks `version >= current` and `previous` against the stored Wasm hash both
before charging and again after the charge await, against the freshly read record, so concurrent
updates cannot regress the version or restore a replaced build. A previous-hash mismatch returns
before charging. The README states why the previous hash is signed, and why `run` does not pin an
updatable build.

**Candid verification.** Unit tests compare `teevm.did` and `ledger.did` against `__export_service()`
via `candid_parser::utils::service_equal`, and compare `signer.did` directly against
`__export_service()`.

## Platform constraints

- **vetKD cycle cost.** Each `vetkd_derive_key` costs roughly 26 billion cycles on `key_1` and 10
  billion on `test_key_1`. teeVM calls it once per install or upgrade for the canister vetKey, plus
  once per newly deployed VK.
- **Draft PQ dependencies.** `hpke =0.15.3` implements draft hybrid KEM specs
  (`draft-irtf-cfrg-hybrid-kems`, `draft-ietf-hpke-pq`) and is unaudited. `fn-dsa = "=0.4.0"` is an
  unaudited pre-1.0 FN-DSA draft whose constant-time properties are best-effort under Wasm.
- **IC message limits.** 2 MiB ingress cap (bounding compressed deploys and private inputs), 10 MiB
  decompressed Wasm cap (`MAX_DECOMPRESSED_WASM_BYTES`, for gzip and xz), 16 MiB per-block XZ
  decoder memory cap (`MAX_XZ_MEMORY_KIB`), and 40 billion instructions per message execution.
- **Manual operations.** `withdraw` moves one token from one deposit address at a time after funding
  ETH gas, and `withdraw_eth` sweeps leftover native ETH from that deposit address to an externally
  owned account. Deployed modules remain stored permanently, and `vetkd_key_name` stays fixed for
  the life of an install.
