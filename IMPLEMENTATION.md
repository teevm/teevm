# teeVM implementation notes

These notes record the decisions you cannot read off the code. For the overall shape, see
[DESIGN.md](DESIGN.md).

## Keys from vetKD

vetKD gives a canister a deterministic secret (a "vetKey") per `(canister, context, input)`. It
does not produce ECDSA, BIP-340, Ed25519, or fn-dsa keys. teeVM uses the smallest construction
that works for all four schemes: take vetKey material, then derive the scheme's key pair from
it.

| Key | vetKD context | vetKD input | vetKey → 32 bytes |
| --- | --- | --- | --- |
| `DK₀`, for the canister decryption key | `teevm:decryption-key` | `v0` | `derive_symmetric_key("teevm/v0/decryption-key")` |
| `AS₀`, for the canister attestation key (same canister vetKey as `DK₀`) | `teevm:decryption-key` | `v0` | `derive_symmetric_key("teevm/v0/attestation-key")` |
| `SS₀`, for the module signing seed (derived once at `deploy`) | `teevm:signing-key` | `v0/<VK hex>` | `derive_symmetric_key("teevm/v0/signing-seed")` |

teeVM then combines each value with the operator's 32-byte hedge secret S:

- `DK' = BLAKE3-KDF("teevm/v0/decryption-key", DK₀ ‖ S)` is the canister decryption key
  (`RawDecryptionKey::hedge`).
- `SS' = BLAKE3-KDF("teevm/v0/signing-seed", SS₀ ‖ S)` is the module's hedged signing seed
  (`signing::hedge_seed`), derived once at `deploy` and stored sealed under `DK'`.
- `AS' = BLAKE3-KDF("teevm/v0/signing-seed", AS₀ ‖ S)` is the canister-wide attestation seed
  (`signing::hedge_seed`), derived from the same `vetKey("teevm:decryption-key", "v0")` output
  under its own HKDF-SHA256 domain `"teevm/v0/attestation-key"` (separate from `DK₀`'s
  `"teevm/v0/decryption-key"`, so the canister makes only one canister-wide vetKD call). In the
  same step that hedges `AS₀` with S, teeVM expands `AS'` via local `fn-dsa 0.4.0` keygen into
  the canister's Falcon-1024 attestation key pair, seals the secret key under `DK'` at
  `"v0/attestation"`, stores both in stable memory (Memory 4), and immediately zeroizes and drops
  `AS'` and the secret key — `AS'` is never retained on the heap.
- `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' ‖ signing_nonce ‖ scheme)` is the seed each scheme
  key pair is derived from locally (`signing::mix_signing_nonce`) in `public_keys` and `run`.
  `signing_nonce` is the 32-byte field on `public_keys` and `run`. It is not the prepare nonce and
  it is not the guest PRNG seed.

In `DK'`, `SS'`, and `AS'`, both halves are 32 bytes, so the concatenation is unambiguous. In `SK`, the
fixed 32-byte `SS'` and 32-byte `signing_nonce` precede `<scheme>`, so the concatenation is also
unambiguous. The hedge reuses its vetKey's domain string as the BLAKE3 context, so the hedge adds
no labels. The local nonce mix uses `teevm/v0/signing-nonce` and separates the four schemes locally
without per-call vetKD. The input keys, at-rest key, and guest seed derive from `DK'` as before.
Every scheme key pair comes from `SK`, so the same module, scheme, and nonce always yield the same
key, and a different nonce yields a different key. `deploy` returns only `vk` and no public keys,
and no method returns a nonce-independent module public key.

The combiner treats BLAKE3's `derive_key` under a fixed context as a dual PRF of its two halves. A
dual PRF is a PRF when keyed by either half ([Bellare and Lysyanskaya, ePrint 2015/1198](https://eprint.iacr.org/2015/1198)).
The dual-PRF KEM combiner in [Bindel et al., PQCrypto 2019, ePrint 2018/903](https://eprint.iacr.org/2018/903)
uses the same assumption. Under it, `DK'`, `SS'`, and `AS'` are pseudorandom if either the vetKey
half or S is secret and uniform. That is heuristic. BLAKE3's compression function is not indifferentiable
([BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.tex)).

Each `SignatureScheme` has one official string (`SignatureScheme::id`), derived from its variant
name by replacing `_` with `-` and lowercasing. That string is used everywhere: error messages,
local signing-key derivation (`teevm/v0/signing-nonce`), and length-prefixed `public_keys`
attestation messages:

| `SignatureScheme` | Official string (`SignatureScheme::id`) |
| --- | --- |
| `Ecdsa_Secp256k1` | `ecdsa-secp256k1` |
| `Schnorr_Secp256k1` | `schnorr-secp256k1` |
| `Ed25519` | `ed25519` |
| `Fn_Dsa_1024_V0_4_0` | `fn-dsa-1024-v0-4-0` |

Because the official string is bound into local `SK` derivation (`teevm/v0/signing-nonce`),
changing it changes that scheme's keys for every module. `signing_nonce` is a public label that
anyone can use; not binding it to the caller is intentional, because a signature under a
nonce-derived key attests that this module produced this stdout, not who asked for it.

Each 32-byte derived seed `SK` becomes a key pair locally:

- **ECDSA and Schnorr (BIP-340):** the seed, read big-endian, is the secp256k1 secret scalar. If it is zero
  or at least the group order (probability about 2⁻¹²⁸), it is rehashed as
  BLAKE3-KDF(`"teevm/v0/secp256k1-scalar"`, scalar) until valid. BLAKE3-KDF(context, key material)
  is BLAKE3's `derive_key` mode. The two schemes pass different scheme strings into
  `mix_signing_nonce`, so they get independent scalars.
- **Ed25519:** the seed is the RFC 8032 secret key.
- **`fn-dsa-1024-v0-4-0`:** local fn-dsa 0.4.0 key generation at degree 1024, with a ChaCha20 RNG seeded by the seed.

The canister decrypts vetKeys itself. The transport key is seeded from `raw_rand`, and the result
is checked against `vetkd_public_key` (`decrypt_and_verify`). The subnet's replicas know
`raw_rand`'s output, so transport encryption protects nothing beyond the subnet. **Every secret in
teeVM is confidential only if the subnet's TEEs are.**

ICP's threshold signing APIs could sign ECDSA, BIP-340, and Ed25519 without the canister ever
holding a secret. They cannot sign fn-dsa, though, and the spec asks for one construction across
all four schemes. Switching a scheme to threshold signing later would change its public
keys.

### When keys are fetched

`init` cannot make inter-canister calls, so `init` and `post_upgrade` schedule a zero-delay timer
that fetches `DK₀` (retrying with backoff on failure). While S is unset, they also schedule a timer
that draws the provisioning key (see [Provisioning S](#provisioning-s)). Once S is set, timers
never draw a provisioning key. `attestation_key`, `deploy`, `prepare`, `public_keys`, and `run` read
the hedge record first. With S unset, they return `NotReady` before any charge and start no fetch.
With S set, `deploy` and `prepare` start the `DK₀` fetch if it is missing and no failure backoff
cooldown is active; `public_keys` and `run` never call vetKD or `vetkd_public_key`
and return `NotReady` until `DK'` is held, and `attestation_key` is an uncharged query over
certified data that returns `NotReady` until the key is stored and never starts vetKD. A call that
arrives while a fetch is in flight or during a post-failure backoff window (1s, 2s, 4s, …, capped
at 64s, shared between the retry timer and ingress-triggered fetches) gets `NotReady` without
issuing another vetKD call. A failed fetch resets the state and advances that shared backoff, so
neither the timer nor ingress calls can spam vetKD retries. A `DK₀` fetched before S arrives waits on
the heap. Once both are held, teeVM computes `DK'` and drops `DK₀`. `DK'` lives in a `thread_local`
and is zeroized on drop. It stays on the heap for the life of the process, including while the
guest runs. It derives every HPKE input key and encrypts each module's hedged signing seed `SS'`
at rest. Signing seeds are not derived from `DK'`: each comes from its own vetKD result and S, and
`DK'` only seals it for stable memory. A leak of `DK'`, with no code execution, exposes the private
inputs of any (VK, nonce) whose ciphertext the attacker has seen, and the signing seed of any
module whose sealed blob is also readable. The running module's blob is on the heap during the run.
Code execution inside the canister can read stable memory, request any vetKD derivation for this
canister, and call the ledger as teeVM. Unsealing a module's signing seed only after the guest
commits keeps plaintext signing secrets out of memory during the run. That helps against a partial
or windowed leak. It does not protect against a guest escape. The structural fix is a guest
canister that holds no keys (https://github.com/teevm/teevm/issues/27, not part of this build).
[DESIGN.md](DESIGN.md) states the same limit.

`deploy` calls vetKD once per new module (`v0/<VK hex>`), hedges `SS₀` with S into `SS'`, and
stores `SS'` sealed under `DK'` (`BLAKE3-KDF("teevm/v0/at-rest", DK')`, AES-256-GCM-SIV with path
`v0/<VK hex>` as nonce input and AAD). Two concurrent deploys of a new module may both derive that
seed; derivation is deterministic, so they write the same sealed seed. Redeploying a module that
is already stored still charges the deploy fee and validates the bytes, then returns the same VK
without calling vetKD again.

The canister-wide Falcon-1024 attestation key makes no extra vetKD call. When the canister's
single `vetKey("teevm:decryption-key", "v0")` fetch finishes and `ATTESTATION_KEY` (Memory 4) is
still `Unset`, teeVM takes `AS₀ = vetkey.derive_symmetric_key("teevm/v0/attestation-key", 32)`
from that same vetKey alongside `DK₀`. Both `DK₀` and `AS₀` wait on the heap only while S is
unset (before S is provisioned, `attestation_key` and `public_keys` return `NotReady` and derive
nothing). In the same step that hedges `DK₀` and `AS₀` with S — inside `provision` if the vetKey
arrived first, or inside `fetch_decryption_key` if S was provisioned first — teeVM computes
`AS' = signing::hedge_seed(AS₀, S)`, runs local `fn-dsa 0.4.0` degree-1024 keygen, seals the
2305-byte secret key under `DK'` at path `"v0/attestation"`, stores both the 1793-byte verifying
key and sealed secret key in stable memory (`ATTESTATION_KEY`, Memory 4), certifies the verifying
key via `ic_cdk::api::certified_data_set(SHA-256("teevm/v0/certified-attestation-key" || public_key))`,
and immediately zeroizes and drops `AS₀`, `AS'`, and the Falcon secret key so `AS'` never lives on
the heap. On `post_upgrade`, if `ATTESTATION_KEY` is already populated, teeVM re-certifies
`certified_data` immediately and never derives or retains `AS₀` or `AS'` when `vetKey` is
re-fetched. `attestation_key` is an uncharged **query** method callable by anyone, returning
`AttestationKeyResponse { public_key, certificate }` where `certificate` is
`ic_cdk::api::data_certificate()`. Serving it as a certified query avoids letting anonymous callers
burn canister cycles on repeated update reads while still letting verifiers cryptographically
authenticate `public_key` against the IC root public key. While `S` is unset or `ATTESTATION_KEY`
is not yet stored, `attestation_key` returns `NotReady` without starting vetKD; calling it as a
replicated update (where no data certificate is supplied) returns `InvalidArgument`. Neither
`public_keys` nor `run` ever calls vetKD or `vetkd_public_key`. `public_keys` draws one consensus
`raw_rand` after its charge returns, before any signing secret is unsealed, and drops that tape
before the refund await. `run` draws it only after decryption, the guest, and the output checks
succeed, and only when the request includes `Schnorr_Secp256k1` or `Fn_Dsa_1024_V0_4_0`. They unseal `SS'` (and, in `public_keys`, the attestation secret key)
locally, derive each requested scheme key pair locally, sign, and drop the secrets immediately.

The vetKD key name (`test_key_1` locally and in tests, `key_1` on mainnet) and stable-memory
format version (`store::STABLE_FORMAT_VERSION`) are fixed at install. `post_upgrade` accepts no
argument or the same `vetkd_key_name` (because `icp` re-sends `init_args` on upgrade), traps on a
different name (which would make every stored sealed signing seed and the sealed attestation key
impossible to decrypt), and traps if `config.stable_format_version != STABLE_FORMAT_VERSION` so an
incompatible pre-versioned canister cannot be upgraded in place.

### Provisioning S

S reaches the canister once, sealed with HPKE to a key pair that exists only on the canister's
heap. teeVM does not read S from environment variables, because status viewers and subnet admins
can read them and they are visible in transit.

**Provisioning key.** While S is unset, `init` and `post_upgrade` schedule a timer that draws 32
bytes from `raw_rand` and uses them as an MLKEM1024-P384 private-key seed
(`PrivateKey::from_bytes`, then `Kem::sk_to_pk`). A `provisioning_key` call that arrives before
the timer runs draws the key itself, and a call during the draw gets `NotReady`. The key pair
lives on the heap only, is never written to stable memory, and the key pair that opened S is
dropped when `provision` succeeds. After S is set, a later controller call to `provisioning_key`
may draw a new heap-only key pair (at most one at a time, never from a timer) so a re-provision
can be checked: `provision` opens it, compares against the stored S in constant time, and returns
`Ok` with the stored check value on a match or `InvalidArgument` otherwise. A new key cannot open
earlier `provision` ciphertexts, because the HPKE `info` binds the provisioning key's hash. An
upgrade also drops any heap key pair, so a blob sealed to a pre-upgrade key fails to open with
`DecryptionFailed`. Prefer `hedge_status` to re-sending S, since each re-send is another recorded
ingress of S.

**Methods.** `provisioning_key`, `provision`, and `hedge_status` are update calls. They are not
charged. Every caller that is not a controller, the anonymous principal included, gets
`Unauthorized`. An update reply is certified. The agent reads it from `/request_status/<id>` in the
state tree that the subnet signs, and it checks that signature. A query is answered by one replica
and is not certified. Call `provisioning_key` as an update, never with `--query`, and check the
certificate before sealing S. Substituting a provisioning key then takes a forged subnet
certificate at provisioning time.

`hedge_status` returns `Ok` with a `HedgeStatus`, whose `state` is one of these:

- `WaitingForProvisioningKey` until the key pair is drawn.
- `AwaitingSecret` once `provisioning_key` can return it.
- `Ready` once S is set. Only then is `check_value` present.

**Wire format.** HPKE (RFC 9180) base mode with MLKEM1024-P384, HKDF-SHA256, and ChaCha20-Poly1305,
the same suite as private input. The sealed blob is 1713 bytes, `1665 + 32 + 16`: the 1665-byte
encapsulated key, then S, then the 16-byte tag. The `info` is:

```text
"teevm/v0/hedge-provision" || u32be(len(canister_id)) || canister_id || SHA-256(provisioning_pk)
```

`canister_id` is the canister's `Principal::as_slice()`, and `provisioning_pk` is the 1665-byte key
from `provisioning_key`. The associated data is empty. A blob sealed for another canister or to
another provisioning key does not open. `hedge::seal_provision` is the Rust sealing side.

**Check value.** `BLAKE3-KDF("teevm/v0/hedge-check", S)`. `provision` returns it, and so does
`hedge_status` once S is set. The operator computes it offline from the backup of S and compares.
It is a KDF output of a uniform 256-bit S under its own context, so it reveals nothing usable about
S or any key. Only controllers can read it. The public keys from `prepare` and `deploy` also
reproduce after a reinstall with the same S, which is a second check.

**Rejections.** `provision` checks the caller first. A blob that is not 1713 bytes (including one
sealing a plaintext other than 32 bytes) is `InvalidArgument`. A 1713-byte blob that arrives before
the key pair is drawn is `NotReady`. A blob that does not open, including an off-curve P-384 point,
is `DecryptionFailed`. Every rejection leaves S unset.

**Write-once.** S is set once per install. After S is set, a later controller call to
`provisioning_key` may draw a new heap-only key pair (at most one at a time, never from a timer)
so a re-provision can be checked: `provision` opens it, compares the decrypted candidate against
the stored S in constant time (`subtle::ConstantTimeEq`), zeroizes the candidate in both cases,
and returns `Ok` with the stored check value on a match (equal to `hedge_status`, dropping the
key pair that opened S) or `InvalidArgument("hedge secret already set")` with no check value
otherwise (never computing a check value from the candidate). A new key cannot open earlier
`provision` ciphertexts, because the HPKE `info` binds the provisioning key's hash. Prefer
`hedge_status` to re-sending S, since each re-send is another recorded ingress of S. There is no
rotate method. A new S means new keys and new Bitcoin addresses, so rotating S requires a
reinstall and a new `provision`. Provisioning the same S after a reinstall reproduces the same
keys.

### Installing and upgrading

This build is deployed by a fresh install (or reinstall), followed by `provision`, then deploying
modules. Upgrading an older pre-nonce, pre-hedge, or pre-attestation canister in place is
unsupported (`post_upgrade` enforces `Config.stable_format_version == STABLE_FORMAT_VERSION`).
Note the breaking Candid interface change: `public_keys` returns `variant { Ok : PublicKeyResponse;
Err : Error }` (with `keys : vec record { SignatureScheme; blob }` and `attestation : blob`) and
`run` returns `RunResponse` with `signatures : vec record { SignatureScheme; blob }`. Subsequent
upgrades of a canister running this build keep S, the attestation key, and every deployed module
with its sealed signing seed.

### Operator steps

The operator owns S. S and vetKD together are the root of every key.

1. Generate S offline with `scripts/hedge-provision gen <path>`. It writes S to a new file with
   mode 0600 and prints the check value. Keep at least two offline backups. Without S, a reinstall
   cannot reproduce the keys.
2. After install, read the provisioning key with a certified `provisioning_key` update call from a
   controller.
3. Seal S with `scripts/hedge-provision seal --canister <principal> --pk <key> --secret <path>`.
   With `--candid`, it prints the sealed blob as the Candid argument of `provision`. Send that
   blob to `provision`.
4. Confirm the check value from `provision` and from `hedge_status` with
   `scripts/hedge-provision verify --secret <path> --check <hex>`, which prints `ok` on a match.

The helper reads S only from a file and never prints it.

Provision once, soon after install, preferably through a boundary node that uses hybrid post-quantum
TLS. Prefer `hedge_status` to re-sending S, since each re-send is another recorded ingress of S.
Never put S in `icp.yaml`, environment variables, CI, or logs. Deploy this build over an older
pre-hedge or pre-nonce canister by running `./scripts/deploy.sh --mode reinstall teevm`, then
provisioning S, then redeploying modules. `scripts/deploy.sh` checks the deployed `teevm`
canister's `candid:service` metadata, refuses an in-place upgrade when the deployed canister uses
an older pre-hedge or pre-nonce format, always refuses reinstalling `ledger`, and refuses
reinstalling a `teevm` canister that already uses the current format.

## Encryption

**Private input.** HPKE (RFC 9180) base mode: MLKEM1024-P384 (KEM id `0x0051`), HKDF-SHA256, and
ChaCha20-Poly1305, pinned to `hpke =0.15.2`. The 32-byte output of
`BLAKE3-KDF("teevm/v0/prepare", decryption key ‖ VK ‖ nonce)` is the private-key seed passed
directly to `PrivateKey::from_bytes`. `prepare` derives the 1665-byte public key with
`Kem::sk_to_pk`, and `run` uses the private key directly. teeVM does not call `DeriveKeyPair`, so a
library change to `DeriveKeyPair` cannot move `prepare` keys. The key does not depend on the caller.
The HPKE `info` is `"teevm/v0/private-input" ‖ VK ‖ nonce ‖ u32be(len(principal)) ‖ principal`,
where `principal` is `Principal::as_slice()`. The associated data is empty. A ciphertext opens only
in a `run` whose caller is that principal, for the same VK and nonce. The wire format is the
1665-byte encapsulated key (1568-byte ML-KEM-1024 ciphertext followed by a 97-byte uncompressed P-384
SEC1 point) followed by the ciphertext (`1665 + len(plaintext) + 16` bytes). Rust clients call
`teevm::envelope::seal` with the same principal.
teeVM does not store nonces. The same caller can submit the ciphertext again; another caller
cannot open it. The binding is the immediate caller of `run`. A shared proxy or wallet canister
is that caller for every user behind it, so seal to the principal that actually calls `run`.
`run` charges the reservation before decrypting, then opens the ciphertext once for the guest.
Any open failure, including an off-curve uncompressed P-384 point that passes
`EncappedKey::from_bytes` and fails in `decap`, maps to `DecryptionFailed`.
Because the decrypt runs after the charge await, and the plaintext and guest scratch are dropped
before `raw_rand` and before the `settle` await, no plaintext lives across either await
(an await checkpoints the Wasm heap, including live `Zeroizing` buffers). Charging first also stops callers from forcing free HPKE work
at teeVM's cost: a bad ciphertext is charged and the unused part of the reservation is credited
back, so the caller pays the base fee plus the instructions used. The per-run HPKE private key is
dropped before the guest starts.
`seed` is `Zeroizing`, `PrivateKey::drop` zeroizes its 32-byte seed, and the expanded ML-KEM-1024
and P-384 secret keys zeroize themselves on drop. `hpke` 0.15.2 does not wipe its internal buffers
during `open`. The plaintext `Vec` it returns is moved into `Zeroizing` and wiped on drop. The
library's own intermediates are not.

**At-rest sealing of `SS'` and the attestation key.** `deploy` seals each module's 32-byte hedged
signing seed `SS'` with AES-256-GCM-SIV under `BLAKE3-KDF("teevm/v0/at-rest", DK')`, with
`SHA-256("v0/<VK hex>")[..12]` as the nonce and `"v0/<VK hex>"` as AAD, and stores the 48-byte
ciphertext in `ModuleV0.sealed_signing_seed`. Derived scheme keys are never stored. The
canister-wide Falcon-1024 attestation secret key (2305 bytes) is sealed the same way with path
`"v0/attestation"` (which cannot collide with any 64-hex-character module path) and stored alongside
its 1793-byte verifying key in `AttestationKeyRecord::V0` (Memory 4). `public_keys` unseals `SS'`
locally, derives each requested `(signing_nonce, scheme)` public key, drops `SS'`, then unseals the
attestation secret key, signs the attestation, and drops that secret before returning (with no await
while secrets are live). `run` unseals `SS'` only after the guest has committed stdout and the
output / `committed` check has passed.

## Hedged signing

Every replica of one update must return identical bytes. `public_keys` draws one 32-byte ICP
consensus `raw_rand` after `charge` returns and before any signing secret is unsealed, then drops
that tape before the refund await. `run` draws that tape only when the request includes
`Schnorr_Secp256k1` or `Fn_Dsa_1024_V0_4_0`, and only after decryption, the guest, and the output
checks succeed, including an ECDSA digest that is zero modulo the secp256k1 order. A request
whose schemes are only `Ecdsa_Secp256k1` and `Ed25519` does not draw it. A failed decryption, a
rejected output, or a guest trap does not. `run` drops its `DK'` handle, the plaintext, and the
guest scratch before any later await. When it draws a tape, it unseals `SS'` only after that tape
returns, and it drops the tape before the refund await. The resident `DK'` cache stays on the heap. An await checkpoints the Wasm
heap, so the tape and the unsealed signing secrets do not live across one. The tape is the same on every replica and fresh on
every call. teeVM expands it with
BLAKE3-KDF(`"teevm/v0/signing-aux"`, raw_rand ‖ scheme id) into an independent 32-byte `aux_rand`
per scheme. Falcon and BIP-340 mix that `aux_rand` in and keep the key and the message. ECDSA and
Ed25519 ignore it. The `getrandom` backend is wired to always fail, so accidental use of OS
randomness is an error and cannot silently diverge.

| Scheme | What is signed | Encoding |
| --- | --- | --- |
| `Ecdsa_Secp256k1` | raw `stdout` as a 32-byte prehash (no extra SHA-256), RFC 6979 nonce, low-S; rejected with `InvalidOutput` unless `stdout` is 32 bytes and equals the request's `committed`. A `committed` that is zero modulo the secp256k1 order (32 zero bytes or the order's 32-byte encoding) is `InvalidArgument` before the guest starts, and the same stdout is `InvalidOutput` before signing | 33-byte compressed SEC1 public key; 64-byte compact `r ‖ s` signature |
| `Schnorr_Secp256k1` (BIP-340) | raw `stdout` of any length, auxiliary randomness = that scheme's `aux_rand` | 32-byte x-only public key; 64-byte signature |
| `Ed25519` | raw `stdout` of any length (RFC 8032, pure) | 32-byte public key; 64-byte signature |
| `Fn_Dsa_1024_V0_4_0` | raw `stdout` of any length, `fn_dsa::DOMAIN_NONE` (`b""`), `HASH_ID_RAW` | 1793-byte public key, header `0x0A`; 1280-byte signature, header `0x3A` |

ECDSA, BIP-340, and Ed25519 sign the guest's raw stdout directly, with no wrapper or domain tag.
For those three, the only domain separation is the per-`(VK, scheme, signing_nonce)` key.
`fn-dsa-1024-v0-4-0` signs the same raw stdout under `fn_dsa::DOMAIN_NONE` (`b""`).
For ECDSA, `sign_prehash` and
`verify_prehash` are used so the canister does not add an extra SHA-256 (matching Bitcoin BIP-143),
and `Committed::from_ran` rejects a stdout that is not the 32-byte `committed` before any signing key is
derived (`signing::sign` also enforces the 32-byte check as defense in depth so `ecdsa` 0.17's
truncation/left-padding and `rfc6979`'s empty-input debug assert cannot be hit). `parse_committed`
rejects a `committed` that is zero modulo the secp256k1 order (32 zero bytes or the order's
32-byte encoding) with `InvalidArgument` before the guest starts. `Committed::from_ran` rejects
that same stdout with `InvalidOutput` before any signing key is derived.

An ECDSA signature attests that teeVM ran the guest (identified by its VK) and that its output
equals `committed`, a 32-byte digest the verifier computed in advance from the data it is
validating (for example, a Bitcoin sighash). Verifiers must check the signature against a digest
they computed themselves.

Note. ECDSA here signs `committed` as a raw 32-byte digest, with no hashing inside. Raw-digest
ECDSA admits a known existential forgery: from the public key alone one can produce a valid
signature on a pseudorandom digest one cannot choose, or on z = 0. The all-zero digest and the
32-byte encoding of the group order are both that scalar. This is harmless when the verifier
computes the digest itself, as required above. teeVM also refuses to sign z = 0, both the
all-zero digest and the 32-byte encoding of the secp256k1 order, as a second layer of protection.

A mixed scheme set containing ECDSA fails as a whole with `InvalidOutput` and derives no key.
Non-ECDSA schemes may omit `committed` and then sign raw stdout; whenever `committed` is provided
for any scheme, `Committed::from_ran` rejects a stdout that does not equal `committed` with
`InvalidOutput` before unsealing `SS'`. BIP-340
passes that scheme's `aux_rand` to `sign_raw`. The nonce still depends on the key and the message.
A repeated call draws a new tape, so the signature changes; replicas of one call match. For
Bitcoin Taproot script-path spends, Bitcoin verifies only when stdout is the exact 32-byte
BIP-341/342 sighash.
ECDSA does not mix `aux_rand`. `k256` 0.14 `SigningKey::sign_prehash` calls RFC 6979 with empty
additional data. `sign_prehash_with_rng` fills that field from an RNG rather than taking a byte
string, and `ecdsa::hazmat::sign_prehashed_rfc6979` is the hazardous interface. teeVM does not
hand-roll the nonce. Ed25519 stays RFC 8032 and ignores `aux_rand`.
`fn-dsa-1024-v0-4-0` signing consumes randomness. teeVM seeds it with
BLAKE3-KDF(`"teevm/v0/fn-dsa-0.4.0/signing-seed"`, secret key ‖ message ‖ aux_rand ‖ domain). The
domain is empty (`fn_dsa::DOMAIN_NONE`) for a run and for an updatable-program approval, and
`teevm/v0/public-keys` for an attestation. `aux_rand`
is the `fn-dsa-1024-v0-4-0` hedge from that call's tape. The context contains
`FN_DSA_IMPL_TAG` (`fn-dsa-0.4.0`). Bumping the `fn-dsa` crate requires bumping that tag, so a
new implementation does not reuse a salt for the same key, message, hedge, and domain. Two
signatures of one GPV hash point leak the secret (ePrint 2007/432). The salt differs per message
and per `aux_rand`, and matches on every replica of the call. fn-dsa reads a 40-byte seed from the ChaCha20 stream seeded by that 32-byte KDF
output, then hedges it into a 40-byte derived seed via SHAKE256(hashed signing key ‖ `mu` ‖
seed40). On each signing attempt (`counter` in `0..27`), fn-dsa seeds a SHAKE256 PRNG with
`derived_seed ‖ counter`, takes the first 40 bytes as the nonce stored in the signature, and draws
Gaussian samples from the rest of that stream. The RNG is RustCrypto `chacha20` `ChaCha20Rng`, and teeVM only adapts `rand_core` 0.10 to 0.6. The module's signing seed is unsealed only after the guest has committed
stdout, and the parsed key is dropped as soon as the signature bytes are copied out.

fn-dsa's `sign` returns `None` when the private key is invalid. `signing::sign` then returns
`SigningFailed` and drops the 1280-byte buffer, which starts as zeros. When `sign` returns
`Some`, teeVM verifies the signature under the public key encoded from the signing key. A failed
verify is also `SigningFailed`, and those bytes are dropped.

fn-dsa 0.4.0 is the author's pre-1.0 best guess at the FN-DSA draft, adjusted on 2026-07-22. It
is not round-3 Falcon and not FIPS 206. FIPS 206 will be a separate scheme with separate keys.
Round-3 verifiers (PQClean, liboqs) reject these signatures. Keys and signatures may change
before fn-dsa 1.0.

For `HASH_ID_RAW` the caller does not pre-hash. `hvk` is SHAKE256 of the verifying key, 64
bytes, and is also the last 64 bytes of the signing key. Run stdout and updatable-program
approval use the empty context `fn_dsa::DOMAIN_NONE` (`b""`). `mu` is SHAKE256(`hvk` ‖ `0x00` ‖
`0x00` ‖ message), 64 bytes. The first `0x00` selects the raw-message form. The second `0x00` is
the context length. The public key's first byte
is `0x0A` (`0x00 + logn` for `logn` 10). The rest is the public polynomial in NTT, little-endian,
14 bits per coefficient modulo 12289. The signature's first byte is `0x3A` (`0x30 + logn`). The
next 40 bytes are the nonce. The remainder is the compressed signature polynomial, zero-padded
out to 1280 bytes. The L-infinity norm bound is 840.

The published vectors live in `src/teevm/testdata/fn-dsa-1024-v0-4-0.txt`. They record verifying
keys and signatures across four message lengths (empty, 5 bytes, 32-byte SHA-256 of
`committed stdout`, and a 256-byte multi-block message) and two seeds. Unit tests also pin the
versions and `Cargo.lock` checksums of all five `fn-dsa*` crates (`fn-dsa`, `fn-dsa-comm`,
`fn-dsa-kgen`, `fn-dsa-sign`, `fn-dsa-vrfy`). CI runs those vectors on native x86_64 and on
`wasm32-wasip1`. The tests fail if any crate or signature byte changes while the tag and vectors
still name `fn-dsa-0.4.0`.

fn-dsa signing also uses floating point. fn-dsa uses hardware `f64` on x86_64 and aarch64 and
integer emulation on wasm32. Keys and signatures for the same seed were checked to be
byte-identical on x86_64 and on wasm32 (run under wasmtime). The tests `key_derivation_is_stable`
and `signing_is_deterministic` pin those values (including the `public_keys` attestation signature
fingerprint). CI runs those tests, including the published fn-dsa vectors, on `wasm32-wasip1` under
wasmtime.

### `public_keys` attestation

`public_keys(vk, signing_nonce, schemes)` returns a `PublicKeyResponse` record holding `keys` (a
`BTreeMap<SignatureScheme, ByteBuf>` from each requested scheme to its nonce-scoped public key,
encoded in Candid as `vec record { SignatureScheme; blob }`) and `attestation`, a 1280-byte
Falcon-1024 (`fn-dsa 0.4.0`, degree 1024, `HASH_ID_RAW`) signature from the canister-wide
attestation key returned by `attestation_key()`. This lets a verifier pin one canister public key
and check offline that teeVM derived those nonce-scoped keys for `(vk, signing_nonce, canister_id)`.

**Domain separation.** Attestations use the 20-byte FN-DSA domain context `teevm/v0/public-keys`
(`FN_DSA_PUBLIC_KEYS_CONTEXT`). Run stdout and updatable-program approval use `fn_dsa::DOMAIN_NONE`
(`b""`). In `fn-dsa 0.4.0` with `HASH_ID_RAW`, the attestation `mu` is:

```text
mu = SHAKE256(SHAKE256(attestation_pk) || 0x00 || 0x14 || "teevm/v0/public-keys" || message)
```

where `0x00` selects raw-message mode and `0x14` (20) is the context length. A stdout or approval
signature never verifies as a `public_keys` attestation, and a `public_keys` attestation never
verifies as a stdout signature. Signing uses the same seed derivation (`FALCON_SIGNING_SEED_CONTEXT`,
including `aux_rand` and the domain) and the verify-after-sign check under `teevm/v0/public-keys`.

**Exact message encoding.** The signed `message` is:

```text
vk (32 bytes)
|| signing_nonce (32 bytes)
|| u8(len(canister_id))
|| canister_id (Principal::as_slice(), up to 29 bytes)
|| u8(key_count)
|| for each (scheme, key) in ascending UTF-8 byte order of scheme_id:
     u8(len(scheme_id)) || scheme_id (UTF-8 bytes) || u16be(key_len) || key_bytes
```

- `vk` is the 32-byte module id. For an immutable module it is BLAKE3 of the raw decompressed Wasm
  (raw or gzipped deploy). For an updatable module it is
  `BLAKE3(scheme_id || public_key)`, which is not the Wasm hash. `scheme_id` is the UTF-8 scheme
  string.
- `signing_nonce` is the 32-byte signing nonce from `PublicKeyRequest`.
- `canister_id` is the canister principal's canonical bytes (`Principal::as_slice()`, up to 29 bytes
  on IC), prefixed by its 1-byte length `u8(len(canister_id))`.
- `key_count` is `keys.len()` as a single byte (`1..=4`).
- `scheme_id` is the UTF-8 bytes of the scheme's official string (`SignatureScheme::id`:
  `ecdsa-secp256k1`, `ed25519`, `fn-dsa-1024-v0-4-0`, or `schnorr-secp256k1`), prefixed by its
  1-byte length `u8(len(scheme_id))`.
- `key_len` is `key_bytes.len()` as a 2-byte big-endian unsigned integer, matching
  `signing::public_key_len(scheme)` (`ecdsa-secp256k1`: `33`, `ed25519`: `32`,
  `fn-dsa-1024-v0-4-0`: `1793`, `schnorr-secp256k1`: `32`).
- `key_bytes` are the exact bytes of each public key.
- **Canonical map ordering:** map entries are encoded in ascending UTF-8 (ASCII) lexicographic byte
  order of `scheme_id`: `ecdsa-secp256k1` < `ed25519` < `fn-dsa-1024-v0-4-0` < `schnorr-secp256k1`.
  `SignatureScheme`'s `Ord` uses the same `scheme.id()` ordering, so `BTreeSet<SignatureScheme>`,
  `BTreeMap<SignatureScheme, ByteBuf>`, Candid map serialization, and the attestation wire encoding
  all share one language-independent order that does not depend on Rust variant declaration order.

Every field is fixed-width or length-prefixed, so the encoding is canonical and unambiguous: any
single-byte change to `vk`, `signing_nonce`, `canister_id`, `key_count`, `scheme_id`,
`key_len`, or any `key_bytes` (including swapping keys between two schemes or dropping a scheme)
changes `message` and invalidates the signature. The attested statement carries no timestamp, key
id, or epoch: identical `(vk, signing_nonce, canister_id, schemes)` under the same `S`
always yield the same keys map regardless of Candid request wire order or repeated wire entries.
The attestation signature is hedged with that call's `aux_rand`, so a repeated call signs the same
message with a fresh signature.

**How to verify offline.**

1. Pin the canister principal (`canister_id`) and the IC root public key. Call the uncharged
   `attestation_key()` **query**, which returns `AttestationKeyResponse { public_key, certificate }`,
   and verify the IC certificate before trusting `public_key`:
   - decode `certificate` (CBOR tag 55799 IC `Certificate`) and verify its BLS12-381 threshold
     signature against the IC root public key (including checking the subnet `delegation`
     certificate and verifying `canister_id` falls within the delegated `canister_ranges`, and
     checking the certified `/time` leaf for freshness as appropriate),
   - look up `/canister/<canister_id>/certified_data` in the certificate's `HashTree` and check
     that those 32 bytes equal
     `SHA-256("teevm/v0/certified-attestation-key" || public_key)`
     (`teevm::signing::certified_attestation_key_hash(&public_key)`), and
   - verify the canister's `module_hash` (against an audited release) and its controller set via
     certified IC state (`/canister/<canister_id>/module_hash` and `/canister/<canister_id>/controllers`).
   Re-check `module_hash` and the controller set on every release, and re-fetch and re-verify the
   pinned verifying key after any `S` rotation.
2. Supply your own expected `(vk, signing_nonce, canister_id)` (never accept `vk` solely from an
   untrusted response) and, given a `PublicKeyResponse { keys, attestation }`:
   - check `!keys.is_empty()` and verify `keys` contains every scheme you expect,
   - check each key's length against `signing::public_key_len(scheme)` (`ecdsa-secp256k1`: `33`,
     `ed25519`: `32`, `fn-dsa-1024-v0-4-0`: `1793`, `schnorr-secp256k1`: `32`),
   - sort entries by ascending UTF-8 byte order of `scheme_id` and build `message` using the exact
     byte layout above, and
   - verify `attestation` (1280 bytes) with `fn-dsa 0.4.0` degree 1024, `HASH_ID_RAW`, and
     `DomainContext(b"teevm/v0/public-keys")` against the pinned key.
   Rust verifiers should call `teevm::signing::verify_public_keys_attestation` directly. It
   enforces the non-empty map and per-scheme key-length checks before verifying the signature.
3. Verify guest stdout signatures from `run` against the attested nonce-scoped keys in `keys`.

**Trust assumption.** A valid attestation proves that the canister holding the attestation key
returned those nonce-scoped keys for `(vk, signing_nonce, canister_id)`. It is not a
cryptographic proof of execution and is only as good as:

- the canister code running on teeVM,
- the SEV-SNP confidential subnet guarding canister memory and execution,
- the subnet's vetKD threshold key,
- the operator's hedge secret `S`, and
- the canister's controller set, which can upgrade the canister code at any time.

**Key identity and upgrade semantics.** The attestation key identifies `(canister_id,
vetkd_key_name, S)` — **not** the running Wasm code. An in-place canister upgrade keeps `S` and
the attestation key unchanged, and reinstalling with the same `S` reproduces the exact same key,
so a buggy or malicious upgrade keeps the same pinned verifying key. The controller set is
therefore part of the trust root, and verifiers must re-check `module_hash` (and the controller
set) on each release rather than relying on the pinned key alone to detect code changes. Rotating
`S` requires a reinstall and changes the pinned attestation key (along with all module keys), so
verifiers must re-pin after an `S` rotation.

**Coupling between `DK₀` and `AS₀`.** Both `DK₀` and `AS₀` derive from the single canister-wide
`vetKey("teevm:decryption-key", "v0")` output via HKDF-SHA256 (`VetKey::derive_symmetric_key`)
under separate domain labels (`"teevm/v0/decryption-key"` and `"teevm/v0/attestation-key"`), and
both still require `S` (`DK'` and `AS'`). Because they share that one underlying vetKey, a leak of
that vetKey (before `derive_symmetric_key`), combined with a leak of `S`, exposes both `DK'`
(private inputs and at-rest sealing) and `AS'` (the canister attestation key) together. Once `AS'`
is hedged, expanded, sealed under `DK'`, and dropped, a heap-only leak of `DK'` without stable
memory does not expose the attestation secret key.

## Guest runtime

**Validation.** Wasmi validates the module, with multi-memory and custom page sizes turned off and
memory64 and SIMD not compiled in. teeVM then checks that:

- every import comes from `wasi_snapshot_preview1`,
- every import is a function in the 46-function preview 1 table, with the exact signature, and
- the module exports `_start: [] -> []` and `memory`.

The linker defines all 46 functions, so any accepted module also links.

**Host behavior.** WASI calls behave as follows:

- **Arguments:** `argv` is `["guest"]` only.
- **Environment:** always empty.
- **stdin:** the private input. The host buffer is `Zeroizing` and is wiped when the guest
  context is dropped. The copy written into Wasmi linear memory is not wiped, and Wasmi does not
  zero that memory when the store is dropped.
- **stdout:** collected as the committed output, up to 1 MiB, which leaves room under the 2 MiB
  response limit for the signature map returned with it (a compile-time assertion checks that all
  defined schemes fit beside a full 1 MiB stdout). Larger output fails with `OutputTooLarge`.
- **stderr:** accepted and discarded.
- **Clocks:** all four preview 1 clocks (realtime, monotonic, process CPU time, and thread CPU
  time) read 0 and never advance, and `clock_res_get` reports 1 ns. The guest never sees
  wall-clock or IC time, so a run depends only on the module and its inputs. `poll_oneoff` returns
  `ENOSYS`, so a guest cannot sleep or wait on a clock.
- **`random_get`:** ChaCha20 seeded from `BLAKE3-KDF("teevm/v0/guest-random", decryption key ‖ VK
  ‖ u64le(len(private_input)) ‖ private_input)`. The prepare nonce is not an input. Callers cannot
  predict the stream. Every replica draws the same bytes, and so does any rerun of the same module
  on the same private input, including one that uses a different nonce. A caller who copies
  someone else's VK but sends different input draws different bytes, so they cannot replay the
  victim's pad.
- **Preopens:** `fd_prestat_get` returns `EBADF`, which is how wasi-libc learns that there are none.
- **Closing:** `fd_close` on stdio succeeds once. After that, every operation on that descriptor,
  including a second close, returns `EBADF`.
- **Seeking:** `fd_seek` and `fd_tell` on open stdio return `ESPIPE`.
- **`proc_exit`:** exit code 0 succeeds, and any other code fails the run.
- **Everything else** returns `ENOSYS`.

**Wasmi configuration.** These settings matter here:

- `portable-dispatch` and `indirect-dispatch` together select Wasmi's switch-loop, the dispatcher
  Wasmi 1.0 used. Execution is a loop that matches on opcodes.
- `prefer-btree-collections` keeps Wasmi on btree maps.
- `deterministic` canonicalizes NaNs, so guest floats behave the same everywhere.
- Lazy translation compiles only the functions that actually run. That work is IC instructions,
  counted with the rest of the call.

Guests are limited to 64 MiB of memory, one instance, and one memory.

**Instruction limit.** Wasmi does not meter fuel. `run` does not execute the guest in its own
message. After the charge and a successful decrypt, it calls `exec_guest` on itself and waits
with no deadline. `exec_guest` is a hidden update. It is not in `teevm.did`. The first statement
traps unless the caller is `canister_self()`. The method loads the module, runs it, and returns
the stdout and that message's `performance_counter(0)`. A guest trap rejects `exec_guest` instead
of returning. The subnet still stops a message at 40 billion instructions, and that limit now
applies to `exec_guest`.

The wait is unbounded because the guest may legally run until that limit. A deadline can produce
reject code `SysUnknown` while `exec_guest` is still running. `run` does not retry. On every
rejected self-call, including `SysUnknown`, a trap, a panic, and the instruction limit, `run`
settles once with `used` equal to the reservation and returns `GuestFailed`. The caller pays the
whole cap and the reservation is released.

On a successful self-call the price is the sum of three counts. The first is `performance_counter(0)`
in `run` after the charge await, read just before the self-call. The second is the count
`exec_guest` returns. The third is `performance_counter(0)` in the execution that signs, plus the
slice between the reply and `raw_rand` when a tape is drawn. Decryption failure still settles from
the single post-charge count and does not call `exec_guest`. Guest output checks that come back as
a reply, such as a non-zero exit, settle from the sum and do not unseal the signing seed.

The private input is an argument of the self-call. The `Zeroizing` copy in `run` is dropped before
that await. The remaining copy is the call argument on teeVM's message queue. teeVM runs on one
SEV subnet, and this design assumes that queue stays on that subnet. `run` and `exec_guest` do not
log the private input or stdout. The signing seed is still unsealed only in `run`, and only after
a committed stdout. Signing remains in `run`. A trap there can leave the reservation. The bound
on that work is about 1 billion instructions. There is no backstop for it in this change.

`public_keys` is not split the same way. It does not run a guest. After its charge it draws
`raw_rand`, then derives at most the four schemes and signs one short attestation. A `raw_rand`
failure already settles. The cryptographic work cannot loop on caller input. It sits under the
same about-1-billion-instruction bound as signing, and under the 40 billion instruction message
limit. A panic in that code can still leave the reservation. There is no backstop for it here.

The instruction term is $0.000250 per megacycle: 25,000 microcents per 1,000,000 instructions,
`ceil(instructions × 25,000 / 1,000,000)`. `run` adds it to the $0.10 run base. The instruction
count is the sum described above, and key derivation and signing are in that sum. `public_keys` reserves the 40-billion-instruction
term ($10.00) and refunds down to the greater of the $0.01 `public_key` floor and the instruction
term from its own `performance_counter(0)` read after key derivation and Falcon-1024 attestation
signing. Because Falcon-1024 attestation signing takes ~128M instructions on release wasm32
(including key decode and verify-after-sign), every `public_keys` call exceeds the 40M-instruction
$0.01 floor and bills its exact instruction term (~$0.033 for fast EC/Ed25519 schemes, ~$0.14 when
`Fn_Dsa_1024_V0_4_0` is included), so `PRICES` rates stay unchanged.

## Billing

Every call to `deploy`, `prepare`, `public_keys`, and `run` is charged to the caller's principal in
USD credits, which a separate ledger canister (`src/ledger`) holds. There are no payment proofs. A
call is authorized by who makes it and by that principal's ledger balance. Anonymous callers are
refused with `Unauthorized`, because everyone shares the anonymous principal.

**Credits.** The ledger keeps one balance per principal, in microcents ($10⁻⁸), as an `i64`, which
holds about $92 billion. A grant, purchase, or charge whose amount, or the balance after it, does
not fit is refused with `InvalidArgument`.
Every price is a whole number of microcents. $1.00 per MB is 100 microcents per byte and $0.50 per
MB is 50; per-byte prices move in steps of $0.01 per MB. Only the instruction term (`run` and
`public_keys`) can cost a part of a microcent, and that part is rounded up. An account exists once it receives credits, from a grant or
a [purchase](#buying-credits), or once a pointless claim debits it. Only a controller of the ledger
can grant, any positive amount to any principal except the anonymous one.

**Chargers.** `charge` succeeds only for teeVM, named by `PUBLIC_CANISTER_ID:teevm`, or for a
canister principal a controller has added with `authorize_charger`. A successful charge by C for
account U adds the debited amount to Reserved(C, U): what C has charged U and has not settled.
`settle` from C takes `{ account, reserved, used }` with `used <= reserved` and
`reserved <= Reserved(C, U)`. It credits `reserved - used` to U, skips that credit when the
difference is zero, and lowers Reserved(C, U) by `reserved`. `used == reserved` is allowed.
A failed check writes nothing. Another charger cannot settle that reservation.
`revoke_charger` removes C from the set and refuses later `charge` calls from C. It does not
delete the reservation. C can still `settle` up to that open reservation, and the credit is added
only to U. An open reservation includes a charge whose `settle` never ran, such as a trap before
it, so C can return that whole charge by settling with `used` = 0. C cannot open a new charge or
settle another charger's reservation.
`authorize_charger` of the same principal again continues from that reserved amount. A principal
that was never a charger has no reservation and `settle` from it is `Unauthorized`, the same
refusal as `charge`.

`authorize_charger` is the power to debit any account's balance down to zero. It does not withdraw
deposited tokens. Authorize only a canister that is fully trusted, and preferably one that is
immutable or blackholed. The intended chargers are teeVM and the signer
`7rqb7-fqaaa-aaaay-aafsa-cai`. After this ledger upgrade is installed, a controller calls
`authorize_charger` with that signer id before the signer can charge credits.

`Error` has exactly seven variants: `Unauthorized`, `InvalidArgument`, `NoAccount`, `NotAccepted`,
`PaymentFailed`, `NothingToClaim`, and `PurchaseTooSmall`. A signer decodes replies with its own
copy of these types. A new variant makes that decode fail. Billing fails safe, and a refund that
was due is not paid. A new error needs a new method or a new type, not a new variant on this enum.
`charge` and `settle` are not frozen. The signer canister `7rqb7-fqaaa-aaaay-aafsa-cai` has no
code installed and is not blackholed. `credit_unused` is removed. The signer repo still calls it
from `src/payment.rs` (`credit_unused` and `Receipt::refund`) and from `sign` and
`fn_dsa_public_key` in `src/lib.rs`, which refund only on failure. `tests/credits-ledger/src/lib.rs`
implements that method for tests. Those call sites need `settle` next. This repo does not change
them.

The mainnet ledger is still the pre-charger module (hash `b1691897…`). It stored no reservations,
so this upgrade does not migrate memory 6. Stop teeVM and let in-flight runs finish before
installing this upgrade. Later ledger upgrades keep the charger set and the reservations in
stable memories 5 and 6. The canister has no upgrade hook that rewrites them. Memories 3 and 4
still hold retired scan accounts and admitted runs, and this version does not read them.

teeVM keeps an in-flight run's cap in its heap across the await for the ledger. Upgrading teeVM
during that call drops the cap, so `settle` is never sent. Stop teeVM before upgrading it.

**Prices.** They are compile-time constants (`api::PRICES`), not stored state, so no call can
change them and only a new build does. Anyone can read them with the `prices` query:

| Method | Price |
| --- | --- |
| `deploy` | $0.70 plus $1.00 per MB (10⁶ bytes) of raw Wasm, prorated per byte |
| `prepare` | $0.01 |
| `public_keys` | `max($0.01, ceil(instructions × 25,000 / 1,000,000))` microcents, from `performance_counter(0)` after key derivation and attestation signing ($10.00 reservation, credited down) |
| `run` | $0.10 plus `ceil(instructions × 25,000 / 1,000,000)` microcents, from the sum of `performance_counter(0)` on the `run` message and on `exec_guest` |

A pointless `claim_deposits` costs `POINTLESS_CLAIM_FEE`, $0.25, which is 25,000,000 microcents.
That constant lives in the ledger API crate. It is a compile-time constant for the same reason
`api::PRICES` is: no call can change it, and only a new build does. It is not a field of the
`prices` query. That query is what teeVM charges. teeVM does not read the balance before a charge.
A flat fee does not need `set_prices`, so that method stays absent.

**Run instructions.** Callers declare no limit. A run costs
`run_base + ceil(instructions × run_instruction_numerator / run_instruction_denominator)`
microcents. The shipped ratio is 25,000/1,000,000, so that is
`run_base + ceil(instructions × 25,000 / 1,000,000)`. `run_base` stays $0.10 (10,000,000
microcents). The numerator and denominator are fields of `prices`. The instruction term rounds up,
so a fraction of a microcent is not free. One million instructions costs 25,000 microcents,
$0.000250. `numerator * instructions` is computed in 128 bits, and `deploy`, `public_keys`, and `run` return the
price as a `u64`. The ledger still refuses the amount, where it converts `Nat` to `i64`, when that
amount does not fit in a 64-bit balance.

The instructions are `performance_counter(0)` in each message, added together for `run`. A new
message execution starts after an await, and one read counts only that execution. For `public_keys`
the priced execution is the one after `raw_rand`, which follows `charge`. For `run`, the priced
count adds the execution after `charge` (decrypt and the self-call setup), the `exec_guest`
message, and the execution that signs. A hedged `run` also adds the slice before `raw_rand` and
the execution after it. The subnet stops one execution at 40 billion instructions. A rejected
`exec_guest` has no readable count, and `run` charges the whole reservation instead. A sum of the
messages that do return can exceed one execution. `MAX_RUN_INSTRUCTIONS` is 40 billion, and the
reservation is still one execution at that limit. A sum above the reservation credits nothing.
The reservation is both terms at 40 billion: $0.10 plus exactly $10.00, 1,010,000,000
microcents ($10.10), and
it is what teeVM debits before the guest. A compile-time assertion checks that
this fits in an `i64`. If a build's reservation would not, `run` returns `BillingFailed` and does
not charge or start the guest. If the counted price is above the reservation, nothing is credited
back; the caller keeps the reservation rather than being charged again.

**When a call is charged.** Raw `deploy` and `prepare` make one ledger call,
`charge`; gzipped `deploy` charges `deploy_base` before decompression and the remaining raw-byte
fee after (skipping the second call when the decompressed length is 0).
`public_keys` reserves the 40-billion-instruction term ($10.00) with `charge` before deriving keys
and signing the Falcon-1024 attestation, then credits back the unused part down to a floor of
`PRICES.public_key` ($0.01). Because the Falcon-1024 attestation signature takes ~128M instructions
on release wasm32, every call bills its instruction term above the $0.01 floor (~$0.033 for EC/Ed25519
schemes, ~$0.14 when `Fn_Dsa_1024_V0_4_0` keygen is included). An empty scheme set and an unknown
scheme are refused before it.
teeVM does not read the balance before that call. The ledger takes that amount
only when the balance after it is zero or above. A result below zero is `InvalidArgument` (`the
balance would be below zero`) and the balance is unchanged. A pointless claim may also debit a
balance that is zero or already negative. It does not use `charge`.

A run does not read the balance. `charge` is the only gate, and teeVM calls it before decrypting
the input and loading the module. Decryption and the guest run only if that call succeeds,
including when the balance after it is zero. A
result below zero leaves the balance unchanged, neither decryption nor module load runs, and teeVM returns
`BillingFailed` with the ledger's reason. After decryption fails, guest output checks fail, or
signing completes, or the `exec_guest` self-call is rejected, it calls `settle` once for the
charged reservation, including when `used` equals that charge. A rejected self-call uses the whole
reservation, so nothing is credited. Two paid calls from the same caller may overlap. Each call whose price still fits is charged,
including one that lands on exactly zero. A later call whose price would go negative is refused.
A `public_keys` call, a decrypt failure, a failed guest output check, or a finished run is then
credited down to the instructions it actually used.

None of the four paid methods reads `balance_of` before it charges. `charge` is refused when the
balance after it would be below zero, so overlapping calls cannot drive it negative: the one that
does not fit is refused and writes nothing. A balance of zero or below is that refusal, not a
separate check. A later call is refused the same way until new credits cover its price. The rule
is the same for granted and bought credits. A purchase is at least $10. Overlapping runs are each
charged the reservation when each one still fits.

**Who can read a balance.** A run's charge follows the instructions the call executed (including
decryption, the guest, key derivation, and signing), and a guest that branches or loops on its
private input uses a count that depends on it. A public balance would let anyone who watched an account learn that. So `balance_of` answers
only the account itself, a controller of the ledger, and teeVM; anyone else gets `Unauthorized`,
even for an account that does not exist. The caller who pays for a run still sees its charge, so a
guest that must hide input-dependent work from that caller has to execute the same instructions
whatever the input.

teeVM checks what costs it little first:

| Method | Refused for free, before the charge | Paid for |
| --- | --- | --- |
| `deploy` | anonymous caller, not ready (`DK₀` or S missing) | decompressing gzip if present (`deploy_base` charged before decompression; corrupt, truncated, trailing-garbage, or oversized > 10 MiB gzip fails with `InvalidModule` and keeps `deploy_base` charged, as does a second-charge refusal for the remaining raw-byte fee), then validating the raw module, deriving and sealing `SS'` once via vetKD if absent, and storing the raw module. Deploy returns only `vk` and no public keys. Every `deploy` call is charged, including a repeat deploy of the same module (raw or gzipped, which validates and returns the same VK without calling vetKD again). An invalid module stays charged and is not stored. No account, and a first charge that would leave the balance below zero, are refused and nothing is debited |
| `prepare` | anonymous caller, bad lengths, not ready (`DK₀` or S missing) | the encryption key, also before the module is deployed |
| `public_keys` | anonymous caller, bad VK, a `signing_nonce` that is not 32 bytes, an empty scheme set, an unknown scheme, not ready (`DK₀` or S missing), module not deployed, a reservation that does not fit in a 64-bit balance | deriving the public keys locally from the stored `SS'` and `signing_nonce` into a `BTreeMap` keyed by scheme and signing the Falcon-1024 attestation locally from the stored sealed attestation key (no vetKD), reserved with `charge` ($10.00) before derivation and credited down to `max($0.01, instruction term)` afterward |
| `run` | anonymous caller, bad arguments (including a `signing_nonce` that is not 32 bytes, ECDSA without `committed` or with `committed` not 32 bytes, and `committed` larger than the 1 MiB stdout limit), an empty scheme set, an unknown scheme, not ready (`DK₀` or S missing), module not deployed, a reservation that does not fit in a 64-bit balance | decrypting the private input, calling `exec_guest` for the guest, and (when output checks pass) unsealing `SS'` locally to derive each requested scheme key and sign stdout (no vetKD). `charge` reserves the cap before decryption. `run` settles once after the self-call, after a decrypt failure, or after guest output checks fail. A rejected self-call, including a guest trap, a panic, and the instruction limit, settles with `used` equal to the reservation. No account and a charge that would leave the balance below zero are refused, nothing is debited, and neither decryption nor the guest runs. A bad ciphertext is charged and settled down to the instructions used. Signing in `run` can still trap before `settle` and leave the reservation. That gap is about 1 billion instructions and has no backstop here |

`deploy` charges before it validates, because validation is the work the fee pays for. Every
`deploy` call is charged, including a repeat deploy of the same bytes (which validates and skips
vetKD).

For `run`, the reservation is settled once when decryption fails, when the `exec_guest` self-call
is rejected, when guest output checks fail, or after key derivation and signing complete. For
`public_keys`, it is settled once after key derivation and attestation signing complete. A bad
ciphertext, a non-zero exit, output that does not fit, a wrong-length ECDSA output, or a stdout
that does not match a provided `committed` (`InvalidOutput`) is charged for the base fee plus the
instructions used. A guest trap, panic, or instruction-limit reject settles with `used` equal to
the reservation, so nothing is credited and the reservation is released. `deploy` and `prepare`
settle each charge as fully used. `InvalidModule` and an internal unseal or signing error do the
same. Signing in `run`, and the bounded work in `public_keys`, can still trap before `settle` and
leave the reservation. If `settle` itself fails, the reservation also stays, and the call still
returns its result. A debit is committed on the ledger as soon as that call replies, so a later
trap in teeVM cannot undo it. Neither `public_keys` nor `run` calls vetKD. Signing uses the sealed
secrets stored in stable memory.

The free checks cost about as much as reading the message, and teeVM already pays the ingress fee for
every message it receives. A caller without credits can make teeVM pay for those, but for no key
derivation, no HPKE decryption, and no guest.

**How the canisters find each other.** `icp deploy` sets a `PUBLIC_CANISTER_ID:<name>` environment
variable in every canister for every canister in `icp.yaml`. teeVM charges through the canister in
`PUBLIC_CANISTER_ID:ledger`. The ledger accepts `charge` and `settle` from that teeVM canister and
from each authorized charger. `balance_of` for any account answers only the account, a controller,
or teeVM. `settle` adds to an account that
already exists. Environment variables are canister settings, so
only controllers can change them. If either one is missing or wrong, paid calls fail with
`BillingFailed` and are not charged.

**When the ledger call fails.** teeVM calls the ledger with an unbounded wait, so the outcome is
always known. A rejected call committed no debit, and teeVM returns `BillingFailed` without doing the
work. A debit is committed as soon as the ledger replies, so it stands even if teeVM traps later in
the same call; for a gzipped `deploy`, if the second charge for the remaining raw-byte fee fails,
`deploy_base` stays charged. A run debits the reservation before the guest. If that debit fails, the guest does
not start and teeVM returns `BillingFailed`. A credit that fails after signing (or after key derivation in `public_keys`) leaves the
reservation charged and still returns the result.

## Buying credits

Any authenticated principal can buy credits for itself with USDC or USDT on Ethereum. A controller
of the ledger configures the chain with `set_payment_config`. Until then every purchase is refused
with `NotAccepted`, before any fee debit and before any outcall, and the balance is not changed.
There is no price oracle and no rate table: one base unit of either token is
one microdollar, so it is credited as exactly 100 microcents, with nothing rounded.

The buyer sends USDC or USDT to its address from `deposit_address`, as often as it likes, then calls
`claim_deposits` with the hashes of those transactions, at most 20 per claim. The claim credits
every USDC or USDT `Transfer` to that address in those transactions that was not credited before, if
together they are worth at least the minimum purchase of $10 (`MINIMUM_PURCHASE`, 1,000,000,000
microcents). A smaller sum is refused with `PurchaseTooSmall` and nothing is recorded, so those
transactions can be named again in a later claim. A transaction that is not mined, failed, is not
finalized yet, or sent nothing new to the address adds nothing; a claim to which no transaction adds
anything, including one with an empty list, returns `NothingToClaim`. A malformed hash, or more than
20 distinct ones, is refused with `InvalidArgument` before the chain is read. The tokens stay at the
deposit address.

**Deposit addresses.** Each principal gets one Ethereum address from the ledger canister's
threshold ECDSA key, with derivation path `[eth-deposit, principal]`. Only the ledger canister can
sign for it. A deposit therefore shows who paid without a memo, and nobody else can claim it,
because a claim only credits transfers to the caller's own address.

**Each deposit is credited once.** The ledger records every credited transfer log, by transaction
hash and log index, in stable memory. A claim reads the chain first. Then, in one message with no
await, it skips recorded logs, credits the rest, and records them, so concurrent claims cannot
credit a deposit twice, and a hash named twice counts once. If the credit fails, for example because
the sum is below the minimum or the balance would not fit in an `i64`, no deposit is recorded. A claim
that started under a payment config that has since changed is refused before it credits anything.

**Reading Ethereum.** The ledger reads the chain itself, with JSON-RPC over HTTPS outcalls to the
configured `rpc_url`: `eth_chainId` (it must equal `chain_id`), `eth_getBlockByNumber("finalized")`,
then `eth_getTransactionReceipt` for each named transaction. Only a successful transaction in a
block at or below that finalized height counts, and only its USDC and USDT `Transfer` logs whose
recipient is the caller's deposit address. The finalized height is read before the receipts, so a
receipt that passes the check comes from a block that can no longer be reorganized away. A
transaction mined moments before the claim can make replicas see different receipts, which fails the
outcall; claiming once its block is finalized avoids that. A transform drops the headers and the
JSON-RPC envelope, keeps only the result fields the ledger reads, and sorts the keys, so every
replica hands consensus the same bytes. The finalized block changes about every 6.4 minutes, far
less often than the latest block, so replicas rarely see different ones. The ledger trusts that one
endpoint: a dishonest RPC provider could report payments that never happened. ETH and other tokens
sent to a deposit address are not credited.

**The RPC URL.** `rpc_url` is the endpoint the ledger calls, and it may contain an API key, as Alchemy
URLs do in the path. A controller stores that full URL with `set_payment_config`, in stable memory,
as before. `payment_config` returns it only to a controller. Anonymous callers and every other
caller get `Unauthorized`, and that error does not include the URL. Outcall errors name the host
and drop the rest of the URL, including when a replica reject message quotes it. The ledger does
not print the URL, so logs and trap messages do not contain the key. An empty config is unchanged:
the mainnet ledger was created with no payment config, and this upgrade does not read or write one
and does not change the stable layout. It must not be a reinstall.

`.icp/cache/` is gitignored. `.icp/data/` is not: it holds the mainnet canister IDs.

The deployed canisters, both on `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`, are
recorded in [`.icp/data/mappings/production.ids.json`](.icp/data/mappings/production.ids.json):

| Canister | Id |
| --- | --- |
| teevm | `tacke-5iaaa-aaaay-aae4q-cai` |
| ledger | `thdmq-qqaaa-aaaay-aae4a-cai` |

`./scripts/deploy.sh` runs `icp deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`.
With those IDs recorded, that upgrades compatible canisters and keeps stable memory. `--subnet`
applies only when a canister is created. The script always refuses reinstalling `ledger`, inspects
`teevm`'s `candid:service` metadata before deploying, requires `--mode reinstall teevm` when
deployed `teevm` uses an incompatible pre-hedge or pre-nonce format, and refuses `--mode reinstall`
when `teevm` already uses the current format.

Stop teeVM and wait until it is stopped before upgrading the ledger. The teeVM already on mainnet
charges after the guest returns. This ledger's `charge` rejects a debit that would leave the
balance below zero and writes nothing. An in-flight run can finish its guest and then have that
debit refused: the caller receives `BillingFailed` instead of the result, and teeVM is not paid.
While the canister is `stopping`, those runs still finish and still charge the old ledger. `stopped`
means no run is in flight. Only then upgrade the ledger, then teeVM. A live teeVM must not call
the new debit until the build that charges before the guest is the one running.

```bash
icp canister stop -e production teevm
./scripts/deploy.sh ledger
./scripts/deploy.sh teevm
```

teeVM debits a run's reservation with `charge` and does not probe for `settle`. Upgrading teeVM
alone leaves the older ledger, whose `charge` still applies below zero and which has no `settle`,
so the whole reservation stays. Start teeVM after its upgrade if that upgrade left it stopped.

After teeVM is stopped and no run is in flight, upgrade the already-deployed ledger, then have a controller store the provider URL, key included:

```bash
./scripts/deploy.sh ledger
```

That upgrades `thdmq-qqaaa-aaaay-aae4a-cai`. It does not reinstall. Do not pass `--mode reinstall`.
`set_payment_config` then stores `rpc_url` as the provider gives it, for example
`https://eth-mainnet.g.alchemy.com/v2/<key>`.

An anonymous query is refused. A controller's query returns the stored URL:

```bash
icp canister call -e production --query ledger payment_config '()'
```

**A pointless claim costs $0.25.** The ledger still pays for `ecdsa_public_key`, two HTTPS outcalls,
and one `eth_getTransactionReceipt` outcall per named transaction, so a claim names at most 20. A
worst-case claim makes about 23 HTTPS outcalls, about 129 billion cycles, about $0.18. The fee is
$0.25. A receipt larger than an outcall reply may be, 1,000,000 bytes, fails the claim; the caller
can leave that transaction out.

A claim is pointless when it credits nothing. The fee stays for every authenticated result except
one overflow, and it is not charged to the anonymous principal:

| Result | The claim credited nothing because |
| --- | --- |
| `InvalidArgument` | a hash is malformed, the claim names more than 20 distinct transactions, or a quantity, credit, or the balance after a credit does not fit in 64 bits |
| `NothingToClaim` | the list is empty, or no named transaction adds a finalized successful USDC or USDT transfer to the caller's own deposit address that was not credited before. That includes an already-claimed log, the wrong recipient, the wrong token, ETH, a failed or not-yet-finalized transaction, a removed log, and a hash the endpoint does not know |
| `PurchaseTooSmall` | the new deposits are worth less than $10. No deposit is credited or recorded, so a later claim can name them again, and this attempt still costs the fee |
| `PaymentFailed` | an outcall or the deposit-key derivation failed, the RPC chain id does not match, or the payment config changed during the claim |

`Unauthorized` is only the anonymous principal. Nothing is debited and no account is created.
`NotAccepted` is Ethereum payments left unset (`ethereum` null). It is returned before any debit,
for a new principal and for an existing account. The balance is unchanged, no account is created,
and there is no `ecdsa_public_key` call and no HTTPS outcall.
A caller with no account is refused with `NoAccount` before any debit and before any outcall. No
account is created. A first deposit does not open one. The fee applies only to an account that
already exists.
`InvalidArgument` is also returned, with the balance unchanged and with no outcall, when subtracting
the fee itself would overflow `i64`. That balance is already within one fee of `i64::MIN`.

The fee is a flat `POINTLESS_CLAIM_FEE` per call. There is no one-charge limit. A balance of zero
or below still pays the fee, and goes further negative, once the account exists. teeVM asks for a
one-step `charge` without reading the balance first. That `charge` is refused when the
balance after it would be below zero, and the balance is unchanged. A run uses the same `charge`.

Memory 4 is unused. An upgrade does not read it. 8719e40 did not use it either. A claim fee may
drive the balance negative. A later `charge` does not.

If any named transaction is credited, the call is not pointless, including when other hashes in the
same call add nothing. The fee is not kept, and it is not subtracted from `Purchase.credited` or
from the balance increase. A later claim of a hash that was already credited is a new call. If that
call credits nothing, it pays the fee.

The debit is stored before `ecdsa_public_key` and before every HTTPS outcall. The order is:

1. Anonymous callers return `Unauthorized`. There is no stable write.
2. If Ethereum payments are not configured, return `NotAccepted`. There is no debit, no account
   insert, and no outcall. The balance is unchanged for every caller.
3. A caller with no account returns `NoAccount`. There is no debit, no insert, and no outcall.
4. Debit `POINTLESS_CLAIM_FEE` from the existing account, including when the list is empty or the
   balance is zero or negative. If the debit does not fit in an `i64`, return `InvalidArgument`
   and stop. No outcall has been made.
5. An empty list, a malformed hash, or more than 20 distinct hashes returns that error. The fee
   already debited stays.
6. Derive the deposit address and make the HTTPS outcalls. Any error returns here and the fee
   stays. A trap after step 4 has committed the debit, so an outcall cannot run and then skip the fee.
7. With no further await, credit the new deposits or return `NothingToClaim`, `PurchaseTooSmall`,
   or `InvalidArgument`. A refusal records no deposit. The fee stays.
8. When something is credited, add the credit and add the fee back in the same balance write, then
   record the deposits. `Purchase.credited` is not reduced by the fee. A trap in this step rolls
   the credit and the refund back together and leaves the debit from step 4.

The refund adds the fee to the balance as it stands after the outcalls. It does not restore a
snapshot, so a grant or another claim that landed during the outcalls is kept. Relative to the
balance before this call, and with no concurrent change, a successful claim changes the balance by
exactly `Purchase.credited`.

The fee is not its own stable record. It is a debit of the existing `i64` balance. Memory 0 stays
the balance map, memory 1 the payment config, and memory 2 the credited deposits, the same layout
as `8719e40`. An empty payment config and existing accounts decode unchanged. Upgrading
`thdmq-qqaaa-aaaay-aae4a-cai` with `./scripts/deploy.sh ledger` is that upgrade, and only after
teeVM is stopped and no run is in flight. It is not a
reinstall, and the subnet pin is unchanged.

**Withdrawing.** Only a controller of the ledger can call `withdraw`. It names a principal whose
deposit address to empty, the token, an amount in base units, the receiving Ethereum address,
EIP-1559 fees in wei, and the nonce. The ledger builds an ERC-20 `transfer` in an EIP-1559
transaction with a gas limit of 100,000, signs the hash with `sign_with_ecdsa` under the deposit
address's derivation path, and broadcasts it with `eth_sendRawTransaction`. Threshold ECDSA
returns only `r ‖ s`, so the ledger normalizes `s` to its low form and finds the parity bit by
recovering the public key. It returns the deposit address and
the transaction hash once a node takes the transaction; the receipt, mined later, says whether the
transfer succeeded.

- **Gas.** The deposit address pays for gas in ETH, so it must hold at least 100,000 times
  `max_fee_per_gas` first. The controller sends that ETH there.
- **Duplicates.** Every replica broadcasts the same signed transaction, and nodes answer the copies
  with errors such as "already known". A second transform, `transform_send`, reports those as
  accepted, so replicas agree; other errors, such as insufficient funds, come back as
  `PaymentFailed`.
- **Nonces make retries safe.** A broadcast whose reply fails may still have reached a node, so the
  error names the transaction hash and nonce. Ethereum mines at most one transaction per nonce from
  an address, so retrying with the same nonce cannot send twice; the node refuses it as "nonce too
  low" if the first was mined. The controller passes the address's transaction count as the nonce,
  and the next nonce for a new withdrawal.
- **Credits are separate.** Withdrawing moves tokens; it does not change any credit balance.

## Storage

The `ic-stable-structures` memory manager holds four structures (memory 2 is unused):

- **Memory 0** (`MODULES`) is a `StableBTreeMap<[u8; 32], DeployedModule>`.
- **Memory 1** (`CONFIG`) is a `Cell<Config>`: the vetKD key name and `stable_format_version`
  (`store::STABLE_FORMAT_VERSION`). A config an earlier canister wrote may hold prices and omit
  `stable_format_version` (decoding as `0`), which `post_upgrade` rejects so incompatible canisters
  are reinstalled rather than upgraded in place.
- **Memory 3** (`HEDGE`) is a `Cell<StoredHedgeRecord>`, bounded at 33 bytes. One tag byte says
  which record it is: `0` for unset, or `1` followed by the 32 bytes of S. It changes at most once
  per install. Controllers can read S, and so can anyone allowed to read the canister's snapshots,
  because snapshots include stable memory. The hedge does not protect against controllers, who can
  also upgrade the code.
- **Memory 4** (`ATTESTATION_KEY`) is a `Cell<AttestationKeyRecord>`: `Unset` until first derived
  after S is provisioned, then `{"V0": {"public_key": <bytes>, "sealed_secret_key": <bytes>}}` in
  CBOR, holding the 1793-byte Falcon-1024 verifying key and its 2305-byte secret key sealed under
  `DK'` at `"v0/attestation"`. Survives canister upgrades and is cleared on reinstall.

Memories 0, 1, and 4 hold CBOR (ciborium with serde) in externally tagged form:
`{"V0": {"wasm": <bytes>, "sealed_signing_seed": <bytes>}}` for an immutable module,
`{"Updatable": {"version": <u32>, "signature_scheme": <scheme>, "public_key": <bytes>, "signature": <bytes>, "wasm": <bytes>, "sealed_signing_seed": <bytes>}}`
for an updatable module, and
`{"V0": {"public_key": <bytes>, "sealed_secret_key": <bytes>}}` for the attestation key. Binary
fields are CBOR byte strings. Version `0xffffffff` is frozen. Deploying an existing immutable VK
keeps the stored entry and its sealed seed. An immutable `deploy` does not replace an updatable VK,
and an updatable `deploy` does not replace an immutable VK.

### Updatable modules

```text
scheme_id = UTF-8(SignatureScheme::id())
VK = BLAKE3(scheme_id || public_key)
```

`public_key` is one verifying key for `signature_scheme` and must decode. Every scheme signs:

```text
BLAKE3(u32be(version) || code_hash)
```

`code_hash` is BLAKE3 of the decompressed Wasm and is not stored. `fn-dsa-1024-v0-4-0` signs that
32-byte hash under `fn_dsa::DOMAIN_NONE` (`b""`) and `HASH_ID_RAW`, the same domain as run stdout.
An external authorizing key should be dedicated to approvals. A dedicated `signing_nonce` does not
isolate the approval key, because the caller chooses the nonce after the guest finishes and the
guest cannot see it. The guest must treat every successful output as an approval, or use a
separate approval-only program. The other schemes sign
the same hash. `signing::sign_deploy` takes the aux the signer chooses. Ed25519 and ECDSA ignore
it. Verification does not use it.

`SS'` is still `vetKey("teevm:signing-key", "v0/<VK hex>")` hedged with S and sealed under `DK'`.
It is derived once, at the initial deploy, and kept across updates. Input keys and guest randomness
still mix `DK'`, the VK, and the nonce or private input. New Wasm therefore decrypts ciphertexts
for that VK and signs with the same scheme keys. Stdout signatures stay over stdout; they do not
bind the code hash or a module kind. An output signature is verified from the attested keys.
An immutable program is checked by comparing the VK with BLAKE3 of the program binary.

The version check is `version > current` before the charge and again after the charge await, on
the record read in that execution. An authorization for an older version cannot land. The key
holder can still approve the previous Wasm bytes at a new version by sending those bytes again.
`deploy` stores the scheme, the public key, and the new signature. Version `0xffffffff` returns
`InvalidArgument` (`updatable module is frozen`) before charging. A different public key is
rejected. The stored key does not change.

## Candid

`prepare` returns `variant { Ok : PrepareResponse; Err : PrepareError }`, where `PrepareError` is
`record { error : Error; encryption_key : opt blob }`. This is how it reports "not deployed" and
still returns the key. Other errors (bad lengths, `NotReady`, vetKD failures, billing errors) carry
`null`. A unit test fails if `teevm.did` drifts from the code, and another fails if `ledger.did`
does.

## Platform limits

- **Confidential subnet required.** vetKeys are decrypted in canister memory, and the transport key
  comes from `raw_rand`. On an ordinary subnet, node operators can read private inputs and signing
  keys. Mainnet creation of teeVM and the ledger is [`scripts/deploy.sh`](scripts/deploy.sh), which
  runs `icp deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`.
  `--subnet` applies when a canister is created. A canister that already exists stays on its subnet.
  The script refuses another subnet, engine, or environment. `icp.yaml` has no subnet field, and
  `icp deploy` without `--subnet` selects an application subnet on its own.
- **vetKD key types.** vetKD emits only BLS12-381 vetKeys. The ECDSA, BIP-340, Ed25519, and
  fn-dsa keys are derived from them in the canister, as described above. ICP's threshold
  ECDSA/Schnorr APIs never expose secrets, but they cover only three of the four schemes.
- **vetKD cost.** Each `vetkd_derive_key` costs cycles: about 26 billion on `key_1` and 10 billion
on `test_key_1` at the time of writing. That is one call per install or upgrade (for
`vetKey("teevm:decryption-key", "v0")`, which yields both `DK₀` and `AS₀`), plus one call per
module when first deployed. `attestation_key` (a query), `public_keys`, and `run` never call vetKD.
- **HPKE PQ hybrid is a draft.** `hpke` 0.15.2 and `ml-kem` are not independently audited and
  implement draft hybrid KEM specifications (`draft-irtf-cfrg-hybrid-kems`,
  `draft-irtf-cfrg-concrete-hybrid-kems`, `draft-ietf-hpke-pq`). `hpke` is pinned to `=0.15.2` so
  updates are taken deliberately.
- **fn-dsa 0.4.0 is not FIPS 206.** The crate is the author's pre-1.0 best guess at the
  unpublished FN-DSA draft. Keys and signatures may differ from FIPS 206 and from round-3 Falcon.
  The dependency is pinned at `=0.4.0`. Bumping it requires bumping `FN_DSA_IMPL_TAG`. FIPS 206
  will be a separate scheme with separate keys. Verifiers need fn-dsa 0.4.0, which Rust clients
  get through `teevm::signing::verify`. The scheme id is `fn-dsa-1024-v0-4-0`. The golden
  tests flag any signature change. fn-dsa's constant-time behavior is best-effort, especially
  under Wasm.
- **Message limits.** The 2 MiB ingress limit bounds private-input size and compressed `deploy`
  payloads. `deploy` accepts raw Wasm or RFC 1952 gzip (magic `0x1f 0x8b`, single or multi-member,
  rejecting trailing non-gzip bytes); gzipped input charges `deploy_base` before
  streaming-decompressing up to 10 MiB (`MAX_DECOMPRESSED_WASM_BYTES`), then charges the remaining
  raw-byte fee before validating, hashing, and storing the raw Wasm.
  The 40 billion instruction limit bounds each message execution. In a `run` that does not draw
  `raw_rand`, decryption, module load, guest execution, key derivation, and signing share the one
  execution after `charge`. A hedged `run` does the guest work in that execution and signing in
  the execution after `raw_rand`, and prices the sum, then makes one `settle`. In
  `public_keys`, key derivation and Falcon-1024 attestation signing run under one 40 billion
  instruction budget in the execution after `raw_rand`, followed by `settle` crediting back down to
  `max($0.01, instruction term)`.
- **Withdrawals are manual.** USDC and USDT stay in deposit addresses until a controller withdraws
  them, one token and one address at a time, after funding the address's gas. Both tokens are taken
  at $1.00, and the Ethereum RPC endpoint is trusted. `payment_config` returns its URL, which may
  contain an API key, only to a controller; other callers are refused. Modules, once deployed, are
  stored for good.
- **Fixed vetKD key name.** It cannot change after install.

## Tests

`./scripts/test.sh` builds both canisters and the example guest, then runs all tests.

- **Unit tests** cover CBOR layout and round-trips, BLAKE3 VKs, WASI validation and execution in
  Wasmi, clocks frozen at 0, output limits, run prices rounded up to a whole
  microcent, HPKE and at-rest encryption, and golden values
  for key derivation and signatures. `precomputed-tables` and the `critical_section` shim are
  Wasm-only, so native unit tests take the no-table path and only PocketIC covers the table path.
  Hedge unit tests pin `DK'`, `SS'`, the check value, the
  provisioning key, its `info`, and a sealed 1713-byte blob. They also pin the `prepare` key, the
  at-rest blob, the guest seed, the public keys, and the signatures derived under the hedge. They
  check that a wrong length, a flipped bit, another provisioning key, another canister id, a
  31-byte secret, and an off-curve P-384 point are rejected. They check that keys are ready only
  with both `DK₀` and S, that `provision` is write-once and accepts the same S sealed fresh to a
  new provisioning key while rejecting any other secret, and that the hedge record encodes in at
  most 33 bytes with S redacted from `Debug`.
- **End-to-end tests** run the real canister and its ledger on PocketIC with the `test_key_1` vetKD
  key, wired through environment variables as `icp deploy` wires them. Nothing is mocked. Billing
  tests cover refusing anonymous callers and callers without an account, grants only by a ledger
  controller, the exact price of each method, with a finished run charged for the instructions it
  had used and a guest that hits the instruction limit keeping the reservation, a prepare that
  would go negative and is not charged, overlapping prepares that stop once another charge would
  go negative,
  overlapping paid calls from one caller that are all charged when each reservation fits,
  a one-microcent balance whose run reservation is refused, a balance under the reservation that
  does not load the module, a reservation one microcent short that
  does not start the guest, a reservation that lands on zero and is kept when the guest hits the
  instruction limit, a zero balance that does not start a call, free failures before the charge,
  an invalid module charged the deploy fee once and not stored, charged guest failures after the
  run, prices that stay the compiled constants across an upgrade, with no method that changes them,
  calls that do nothing when the ledger cannot charge, an older ledger that keeps the whole
  reservation because it cannot credit it back, and a run whose debit fails returning no
  result. The other tests cover deploy returning only the VK, `public_keys` returning a scheme-keyed
  map for a nonce, for a missing module, a bad nonce length rejected before any key is derived and
  not charged, an empty scheme set rejected before any key is derived and not charged, wire order
  and repeated wire schemes collapsing to one set (returning identical `BTreeMap` responses and
  attestations in ascending `scheme_id` byte order), an
  unknown scheme rejected the same way `run` rejects one, `prepare` before deploy, runs with all
  four schemes over raw stdout where each signature verifies with `public_keys` for that nonce and
  not for another, `committed` precommit enforcement (missing or non-32-byte ECDSA `committed`
  rejected uncharged, a stdout that does not equal a provided `committed` rejected before derivation
  with `InvalidOutput` for every scheme, charged and refunded, a matching `committed` succeeds, and
  `committed` is not stdin, argv, or the guest seed, while BIP-340, Ed25519, and fn-dsa still run
  with `committed` omitted), one run that signs
  several schemes, an empty scheme set rejected before the guest starts and
  not charged, an unknown
  scheme rejected before the guest starts, decryption failures,
  BIP-143 and BIP-341/342 sighash vectors through a WASI guest cross-checked against `rust-bitcoin`,
  end-to-end Bitcoin P2WPKH, P2WSH, and Taproot script-path spends verified with
  `libbitcoinconsensus` (including tampered-output and trailing-newline negative cases),
  per-module keys, guest clocks that read 0 while IC time moves, and upgrades that keep modules,
  keys, and encryption keys.
  A guest that never returns is rejected at the instruction limit, and the reservation stays
  charged. The tests provision S through `provisioning_key` and `provision` after install. Dedicated
  hedge tests check that `deploy`, `prepare`, `public_keys`, and `run` return `NotReady` uncharged
  while `DK₀` or S is missing, that only a controller can call the three hedge methods, that bad
  sealed secrets are rejected leaving S unset, that S is write-once (accepting the same S sealed
  fresh to a lazily issued provisioning key before and after an upgrade, and rejecting a different
  S), that reinstalling with the
  same S reproduces every key while a different S changes them, that the provisioning key lives
  only on the heap and is dropped when `provision` succeeds, that blobs sealed to pre-upgrade keys
  fail with `DecryptionFailed`, and that upgrades keep S. The tests also cover `attestation_key`
  (served as a zero-cycle uncharged query over IC `certified_data`, returning `NotReady` until S is
  provisioned and the key is stored without ever starting vetKD, rejecting update calls without a
  data certificate, derived and sealed when hedging `AS₀` with S and dropping `AS'` immediately
  with no extra vetKD call, shared ingress+timer vetKD failure backoff on `ready_keys`, re-certified
  across upgrades, reproduced on same-S reinstall, and changed when S rotates on reinstall),
  `public_keys`
  attestation verification against the exact wire encoding (ordering map entries by ascending UTF-8
  byte order of `scheme_id`, returning identical attestations for any Candid wire order of the same
  scheme set, and rejecting any single-byte change to `vk`, `signing_nonce`, `canister_id`,
  `scheme_id`, returned key, swapped keys, missing schemes, key length, or signature), cross-domain isolation proving a stdout signature never verifies as a `public_keys`
  attestation or vice versa, incompatible `stable_format_version` rejection in `post_upgrade`, and
  gzipped deploys proving `vk` remains `BLAKE3(decompressed wasm)` in both `deploy` and the signed
  `public_keys` attestation.
- **Ledger tests** cover a charge that stops at zero and refuses to go below,
  overflow, amount limits, the minimum
  purchase, and the pointless-claim fee as unit tests: a missing account is not created, zero and
  negative balances pay again, an anonymous caller is not recorded, and a fee that would overflow
  `i64` changes nothing. On PocketIC they check that only a controller may grant, who may charge,
  who may read a balance, and that balances survive an upgrade. An upgrade test installs the
  `8719e40` ledger, grants an account, leaves the payment config empty, upgrades to this build, and
  reads both back. With payments still unset, a claim returns `NotAccepted` and does not debit.
  With payments configured, a caller with no account gets `NoAccount` before any outcall, including
  for a well-formed hash, and no account is created. An empty claim from a zero balance and from a
  negative balance each cost the fee. A `charge` on that negative balance is refused and writes
  nothing. An upgrade keeps the balance, and a claim proceeds. Unit tests also pin deposit addresses to
  EIP-55 vectors, the 100-microcent stablecoin unit, the outcall transforms, RLP to the
  specification's examples, and a signed EIP-1559 withdrawal transaction to the bytes anvil produces
  for the same key. A purchase test checks that anonymous and other non-controller
  `payment_config` calls return `Unauthorized` and that the error does not contain the API key,
  that a controller still receives the stored URL, and that a rejected outcall whose replica
  message quotes the request URL, and the canister logs, come back without the key. The outcall
  uses the stored URL. That rejected outcall still leaves the pointless-claim fee, and the balance
  is already debited when the first HTTPS outcall is waiting.
- **Purchase tests** run the ledger on PocketIC against a local `anvil` Ethereum devnet. Nothing
  touches mainnet or a public testnet, and no real funds exist anywhere in them. The test answers
  the ledger's HTTPS outcalls by forwarding them to anvil. USDC and USDT transfers are real devnet
  transactions, so the ledger reads real receipts and logs, but the token contracts are mocks that
  only emit `Transfer` logs and hold no balances. The purchase test claims an empty list and a
  malformed hash, each of which costs the fee, refuses a $6 claim and keeps another fee, then
  credits that sum together with a later USDT deposit in one claim. That claim also names ETH, an
  unknown token, a transfer to another caller's address, an unfinalized transaction, a hash that
  was never sent, and a repeated hash, none of which adds credit. Because something was credited,
  that call's fee is returned and the credit is not reduced by it. It checks that a repeated claim
  of those transfers costs the fee, that the unfinalized one is
  credited once finalized, that the other caller can claim its own deposit, that a claim names at
  most 20 transactions, and that a charge of the remaining balance lands on zero while one more
  microcent is refused. A test with a
  contract that sends USDC twice in one transaction checks that both transfers are credited, and
  neither twice. The balance is already minus the fee while the first HTTPS outcall waits, and the
  final balance is the full credit. A later claim of the same transaction keeps the fee. A claim
  that mixes a new deposit with a hash that adds nothing returns the fee and does not take it out
  of the credit. Another test configures the wrong USDC contract, claims nothing and keeps the fee,
  and then claims the same transaction after the controller corrects the config, so the balance is
  the credit minus that earlier fee. The withdrawal test has a
  controller withdraw USDC and then USDT from a deposit address funded with ETH, and checks on anvil
  that both are mined EIP-1559 transactions from that address, with nonces 0 and 1, emitting the
  expected `Transfer`. It retries the first withdrawal with its nonce and checks that it fails and
  that the address sent only two transactions. It also checks that other callers are refused, that
  an address without ETH for gas fails, and that bad requests are refused before anything is signed.
  Because the mock tokens hold no balances, the test shows that the ledger signs and sends correct
  transfers, not that a real token's balance moves.

  `scripts/test.sh` downloads Foundry 1.10.0's `anvil` and checks its SHA-256 hash. Set `ANVIL_BIN`
  to use another build.
