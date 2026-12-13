# teeVM

teeVM is an Internet Computer canister that runs a program on private input and signs what the
program prints. Run on a confidential (TEE-backed) ICP subnet, it behaves like an emulated zkVM.
You don't get a zero-knowledge proof. You get a signature from a key that exists only inside the
canister and belongs to one exact Wasm module. Anyone holding that module's public key can check
that an output came from that module, without ever seeing the private input.

## How it works

Programs are ordinary command-line programs compiled to WASI preview 1 (`wasm32-wasip1`).

1. **Deploy** the program. `wasm_module` may be raw Wasm or gzipped (magic `0x1f 0x8b`, up to
   10 MiB decompressed). For gzipped input, teeVM charges `deploy_base` ($0.70) before
   decompressing and the remaining per-raw-byte fee after, then checks that the raw bytes are a
   valid WASI command module, runs vetKD once for the module to derive and seal its hedged signing
   seed `SS'`, and stores both raw. Deploy returns only the raw module's BLAKE3 hash (its **VK**)
   and no public keys.
   `public_keys` takes that VK, a 32-byte `signing_nonce`, and a set of schemes
   (`BTreeSet<SignatureScheme>`, Candid `vec SignatureScheme`), mixes
   `signing_nonce` and each scheme into the stored seed locally via BLAKE3-KDF (no vetKD), and
   returns `{ keys, attestation }`: a map from each requested scheme to its public key for that
   nonce (`BTreeMap<SignatureScheme, ByteBuf>`, Candid `vec record { SignatureScheme; blob }`),
   together with a 1280-byte Falcon-1024 (`fn-dsa-1024-v0-4-0`) attestation signature from the
   canister's pinned attestation key (`attestation_key()`). The same module, scheme, and nonce
   always yield the same key. A different nonce yields a different key.
   Any other nonce length is rejected before a key is derived, and that call is not charged. Name
   at least one scheme. You can name several; wire order does not matter and repeated wire entries
   deduplicate. An empty set or a scheme teeVM does not define is rejected before any key is
   derived, and that call is not charged. The call fails if that module is not deployed.
2. **Prepare** a run: send the VK and a fresh 256-bit nonce, and get back an encryption key for
   the private input. This works before the module is deployed. You get a "not deployed" error
   together with the key, so you can encrypt early. The key does not depend on who called
   `prepare`. Seal the plaintext with your principal in the HPKE `info` (see below). `run` opens
   with the caller's principal, so the principal that seals must be the principal that runs.
   That principal is the immediate caller. A shared proxy or wallet canister is the caller for
   every user behind it, and those users can submit each other's ciphertexts. Seal to the
   principal that actually calls `run`.
3. **Run** the program. teeVM decrypts the private input inside the canister and runs the program:

   | The program sees | Comes from |
   | --- | --- |
   | stdin | the decrypted private input |
   | argv | `["guest"]` |
   | stdout | becomes the **committed output**, signed directly |
   | every clock | always 0; time never advances |

   teeVM returns the raw stdout (`committed`) and a map (`signatures`) from each requested scheme to
   its signature directly over `committed` (`BTreeMap<SignatureScheme, ByteBuf>`, Candid
   `vec record { SignatureScheme; blob }`). `schemes` is a set (`BTreeSet<SignatureScheme>`); wire
   order does not matter and repeated wire entries deduplicate. Name at least one scheme. An empty
   set or a scheme teeVM does not define is rejected before the program starts, and that call is not
   charged. `run` takes the same 32-byte
   `signing_nonce` as `public_keys` and signs with those keys. It is not the prepare nonce, and it
   does not change the guest's random bytes. `signing_nonce` is a public label that anyone can use;
   not binding it to the caller is intentional, because a signature under a nonce-derived key
   attests that this module produced this stdout, not who asked for it. When the schemes include
   `Ecdsa_Secp256k1`, `run` also requires a 32-byte `committed` that is not zero modulo the
   secp256k1 order. That rules out 32 zero bytes and the 32-byte encoding of the order. For
   BIP-340, Ed25519, and `fn-dsa-1024-v0-4-0`, `committed` is optional (up to the 1 MiB stdout
   limit); when omitted, they sign raw stdout and attest that the guest emitted it. `committed` is
   not passed to the guest, and whenever `committed` is provided (for any scheme), stdout must
   equal those exact bytes or the run fails as a whole with `InvalidOutput` before any key is
   derived, on the same charge and refund path as a wrong-length ECDSA output. An ECDSA signature
   attests that teeVM ran the guest (identified by its VK) and that its output equals `committed`,
   a 32-byte digest the verifier computed in advance from the data it is validating (for example, a
   Bitcoin sighash). Verifiers must check the signature against a digest they computed themselves.

   The same principal can submit a ciphertext again and gets the same stdout and the same
   signatures. teeVM does not remember nonces. A different principal cannot open that ciphertext.

## Sealing the private input

HPKE base mode uses MLKEM1024-P384 (KEM id `0x0051`), HKDF-SHA256, and ChaCha20-Poly1305. `prepare`
returns a 1665-byte public key, made of a 1568-byte ML-KEM-1024 encapsulation key followed by a
97-byte uncompressed P-384 SEC1 point. The wire format is the 1665-byte encapsulated key (1568-byte
ML-KEM-1024 ciphertext followed by a 97-byte uncompressed P-384 point) followed by the ciphertext,
for `1665 + len(plaintext) + 16` bytes total. The `info` is:

```text
"teevm/v0/private-input" || VK || nonce || u32be(len) || principal
```

`VK` and `nonce` are 32 bytes each. `principal` is the canonical bytes of the immediate caller of `run`
(`Principal::as_slice()`), not the text form, and the length is a 4-byte big-endian integer.
The associated data is empty. Rust clients call `teevm::envelope::seal` with that principal.
If a proxy or wallet canister is what calls `run`, seal to that canister. Users who share it
can submit each other's ciphertexts.

## Checking a signature

BIP-340 and Ed25519 sign the guest's raw `stdout` (`committed`) with no wrapper and no domain
tag. `fn-dsa-1024-v0-4-0` signs that same stdout under `fn_dsa::DOMAIN_NONE` (`b""`).
The per-`(VK, scheme, signing_nonce)` key separates the elliptic-curve schemes. `signing_nonce` is
a public label that anyone can use; a valid signature attests that the guest emitted those bytes,
not who asked for the run. ECDSA secp256k1 signs a 32-byte stdout as a raw prehash. An ECDSA
signature attests that teeVM ran the guest (identified by its VK) and that its output equals
`committed`, a 32-byte digest the verifier computed in advance from the data it is validating
(for example, a Bitcoin sighash). Verifiers must check the signature against a digest they
computed themselves. The guest writes that digest with no trailing newline.

| Scheme | Check |
| --- | --- |
| ECDSA secp256k1 | An ECDSA signature attests that teeVM ran the guest (identified by its VK) and that its output equals `committed`, a 32-byte digest the verifier computed in advance from the data it is validating (for example, a Bitcoin sighash). Verifiers must check the signature against a digest they computed themselves. For Bitcoin, check compact `r ‖ s` against the computed sighash (DER-encode and append the sighash-type byte for P2WPKH / P2WSH). Raw 32-byte prehash, no extra SHA-256, RFC 6979, low-S. The canister rejects the run unless stdout is 32 bytes and equals the `committed` field on the request, and it rejects a `committed` that is zero modulo the secp256k1 order (32 zero bytes or the order's 32-byte encoding) before signing. |
| BIP-340 | Raw `committed` of any length. Auxiliary randomness comes from this call's consensus tape, so a repeated call signs the same bytes differently; replicas of one call match. A valid signature attests that the guest emitted those bytes. For Bitcoin Taproot script-path spends (`committed` = 32-byte BIP-341/342 sighash), place the 64-byte signature directly in the witness (append the sighash byte if not `SIGHASH_DEFAULT`). |
| Ed25519 | Pure Ed25519 over raw `committed` of any length, not Ed25519ph. A valid signature attests that the guest emitted those bytes. |
| `fn-dsa-1024-v0-4-0` | Raw `committed` of any length, `fn_dsa::DOMAIN_NONE` (`b""`), fn-dsa 0.4.0 degree 1024, `HASH_ID_RAW`. Auxiliary randomness comes from this call's consensus `raw_rand`, so a repeated call signs the same bytes differently; replicas of one call match. Pre-1.0 FN-DSA draft; not round-3 Falcon and not FIPS 206. FIPS 206 will be a separate scheme with separate keys. Public key is 1793 bytes and starts with `0x0A`. Signature is 1280 bytes and starts with `0x3A`, then a 40-byte nonce and a zero-padded compressed polynomial. `mu` is SHAKE256 of SHAKE256(public key), the byte `0x00`, the context length `0x00`, and the message. Vectors: `src/teevm/testdata/fn-dsa-1024-v0-4-0.txt`. A valid signature attests that the guest emitted those bytes. |

`teevm::signing::verify` on the ECDSA branch checks a 32-byte digest you pass in. Verifiers must
check the signature against a digest they computed themselves. For BIP-340 and Ed25519,
`verify` checks the signature against raw `committed`. For `fn-dsa-1024-v0-4-0`, `verify`
uses `fn_dsa::DOMAIN_NONE` (`b""`).

### Verifying a `public_keys` attestation offline

An offline verifier pins the canister principal (`canister_id`) and the IC root public key, calls
the uncharged `attestation_key()` **query** to obtain `{ public_key, certificate }`, verifies the
IC state-tree `certificate` against the IC root key (including subnet delegation and canister range
for `canister_id`), checks `/canister/<canister_id>/certified_data == SHA-256("teevm/v0/certified-attestation-key" || public_key)`
(`teevm::signing::certified_attestation_key_hash`), and verifies the canister's `module_hash` and
controller set via certified IC state before pinning the 1793-byte Falcon-1024
(`fn-dsa-1024-v0-4-0`) verifying key (`attestation_key()` returns `NotReady` until S is provisioned
and the key is derived during hedging, and never starts vetKD). Each
`public_keys(vk, signing_nonce, schemes)` response carries a 1280-byte `attestation` signed by
that key under FN-DSA context `teevm/v0/public-keys` (`HASH_ID_RAW`, distinct from
`fn_dsa::DOMAIN_NONE`) over:

```text
vk (32) || signing_nonce (32) || u8(len(canister_id)) || canister_id || u8(key_count)
  || for each (scheme, key) in ascending UTF-8 byte order of scheme_id:
       u8(len(scheme_id)) || scheme_id || u16be(key_len) || key_bytes
```

`canister_id` is `Principal::as_slice()`, and `scheme_id` is the UTF-8 official scheme
string (`ecdsa-secp256k1`, `ed25519`, `fn-dsa-1024-v0-4-0`, or `schnorr-secp256k1`, which is also
the canonical map order). The keys are deterministic and independent of Candid request wire order.
The attestation signature is hedged with that call's consensus `raw_rand`. Verifiers supply their
own expected `canister_id`, `vk`, and `signing_nonce`, verify that `keys` contains the
schemes they expect and that each key's length matches its scheme, and re-check `module_hash` (and
the controller set) on each release — because the attestation key identifies canister + `S`, not
code, and survives upgrades. Rust clients call `teevm::signing::verify_public_keys_attestation`. See
[IMPLEMENTATION.md](IMPLEMENTATION.md) for the full encoding, verification steps, and threat model.

## Updatable programs

`deploy` with `signed` null binds a VK to exact Wasm: `vk` is BLAKE3 of the decompressed module.
`deploy` with `signed` set binds a VK to one verifying key and its scheme:

```text
VK = BLAKE3(scheme_id || public_key)
```

`scheme_id` is the UTF-8 scheme string (`ecdsa-secp256k1`, `ed25519`, `fn-dsa-1024-v0-4-0`, or
`schnorr-secp256k1`). The same method updates that module. `signed` carries `version`, the scheme,
that public key, and one signature of `BLAKE3(u32be(version) || BLAKE3(decompressed wasm))`.
Every scheme signs those 32 bytes. `fn-dsa-1024-v0-4-0` uses `fn_dsa::DOMAIN_NONE` (`b""`)
on that hash, the same domain `run` uses for stdout. An external authorizing key should be
dedicated to approvals. A dedicated `signing_nonce` does not isolate the approval key, because
the caller chooses the nonce after the guest finishes and the guest cannot see it. The guest
must treat every successful output as an approval, or use a separate approval-only program.
The scheme and the public key are immutable. The VK, the sealed signing seed `SS'`, and the decryption keys derived
from `DK'` and that VK stay the same, so new code opens ciphertexts sealed to the old code and
signs with the same public keys. That is the trust shift: an immutable signature commits to one
program; an updatable signature commits to whatever the key holder has approved. An output
signature does not carry a module kind. A fixed program is an immutable VK, checked by hashing the
program binary.

A group uses its own threshold scheme and publishes the one verifying key. The version must
increase, so an old approval cannot be replayed. Publishing the old bytes still takes a new
version and a fresh signature. Version `0xffffffff` freezes updates. There is no separate freeze
field, and the code hash is not stored.

`module_metadata` is an uncertified query. For an updatable module it returns the version, the
signature scheme, the public key, and the signature.

## Writing a guest

- **The program is the policy.** A guest signs whatever it prints, under the key for its VK, the
  scheme, and the caller's `signing_nonce`, to any caller who can feed it input.
- **Commit to every input.** The output must commit to every input the guest relies on, and policy
  checks (such as fee and destinations) must run on the data being hashed.
- **Fix the sighash type in the program.** Never read the sighash type from input, or a caller can
  request `ANYONECANPAY|NONE`.
- **Take the public key `P` as input.** A guest cannot embed its own public key because `P` depends
  on the VK and on the caller's `signing_nonce`. For an immutable module the VK is `BLAKE3(wasm)`.
- **Use Taproot script path with a NUMS internal key.** Taproot key path is out of scope for v0;
  use a provably unspendable NUMS internal key (no key path) and put the BIP-340 key in a
  tapscript leaf.

Deploy derives and seals the module's hedged signing seed once via vetKD and returns only the VK.
`public_keys` and `run` never call vetKD: they mix the stored seed locally with the 32-byte
`signing_nonce` and scheme via BLAKE3-KDF and derive the scheme keys locally. The same module,
scheme, and nonce always yield the same key, and a different nonce yields a different key. Keep
that nonce with the public key. `run` signs with the keys for the nonce on that call. No method
returns a key that is independent of the nonce.

Every call is charged to your identity in USD credits. Anonymous calls are refused.

[`guests/sha256-preimage`](guests/sha256-preimage/src/main.rs) reads a secret on stdin and writes
its 32-byte SHA-256 digest to stdout. A BIP-340, Ed25519, or `fn-dsa-1024-v0-4-0` signature attests that
the guest emitted that digest, which is knowledge of a preimage without revealing it. An ECDSA
signature attests that teeVM ran the guest (identified by its VK) and that its output equals
`committed`, a 32-byte digest the verifier computed in advance from the data it is validating
(for example, a Bitcoin sighash). Verifiers must check the signature against a digest they
computed themselves.

> **Warning: never lock coins to `guests/sha256-preimage`'s keys.** It is a universal Bitcoin
> signer for its own keys: any caller can feed `SHA-256(BIP-143 preimage)` to produce a BIP-143
> sighash, or `SHA-256("TapSighash") ‖ SHA-256("TapSighash") ‖ 0x00 ‖ SigMsg` to produce a
> BIP-341/342 Taproot sighash, and obtain a valid signature under the module's keys.

## Signature schemes

| `SignatureScheme` | Scheme | Public key | Signature |
| --- | --- | --- | --- |
| `Ecdsa_Secp256k1` | ECDSA secp256k1 | 33 bytes | 64 bytes |
| `Schnorr_Secp256k1` | Schnorr BIP-340 secp256k1 | 32 bytes | 64 bytes |
| `Ed25519` | Ed25519 | 32 bytes | 64 bytes |
| `Fn_Dsa_1024_V0_4_0` | `fn-dsa-1024-v0-4-0` (fn-dsa 0.4.0, pre-1.0 draft, not FIPS 206) | 1793 bytes | 1280 bytes |

## Credits

Credits are USD balances kept by a separate ledger canister, one per principal, counted in
microcents (10⁸ is $1.00). You buy them, or a controller of the ledger grants them. To buy, send
USDC or USDT on Ethereum to your address from `deposit_address`, then call `claim_deposits` with the
hashes of those transactions, at most 20, once their blocks are finalized. A claim credits the
transfers in them that were not credited yet, if together they are worth at least $10; a smaller sum
is refused and can be claimed later. A claim that credits nothing costs $0.25 (25,000,000
microcents), including an empty list, a malformed or already-claimed hash, a transfer to someone
else or of another token, and the other results that add no credit. Until a controller configures Ethereum payments, a claim is refused and your balance does not
change. A claim also needs an account that already exists. Without one it is refused, nothing is
stored, and the chain is not read. Once you have an account, a claim that credits nothing costs
$0.25, even when the balance is zero or negative, including an empty list. A claim that credits
something adds that fee back, and the credit is not reduced by it. A claim that credits
anything is not charged, even when some of its hashes add nothing, and the
credit is not reduced by the fee. An anonymous caller is refused and not charged. Each base unit of
either token is a microdollar and buys exactly 100 microcents, and each deposit is credited once. teeVM charges each call once. `deploy` and `prepare` are charged after the request is checked and before the
work. Every `deploy` call is charged, including a repeat deploy of the same bytes (which validates
and returns the same VK without calling vetKD again). `public_keys` reserves the maximum instruction
price ($10.00) before deriving keys, then credits back down to the greater of the $0.01 floor
(`public_key`) and the instruction term. `run` charges the maximum run price before the guest starts,
and after signing finishes (or decryption / guest output checks fail) credits back what that price
did not use:

| Method | Price |
| --- | --- |
| `deploy` | $0.70 plus $1.00 per MB (10⁶ bytes) of raw Wasm, prorated per byte |
| `prepare` | $0.01 |
| `public_keys` | `max($0.01, ceil(instructions × 25,000 / 1,000,000))` microcents from `performance_counter(0)` after key derivation and Falcon-1024 attestation signing ($10.00 reservation, unused part credited back; attestation signing uses ~128M instructions on wasm32, so calls bill ~$0.033 for EC/Ed25519 schemes and ~$0.14 when Falcon-1024 key derivation is included) |
| `run` | $0.10 plus `ceil(instructions × 25,000 / 1,000,000)` microcents ($0.000250 per million instructions). The count is `performance_counter(0)` after key derivation and signing (or on decryption / guest output failure). The charge taken first is both terms at 40 billion instructions, $10.10, and the rest is credited back |

The `prices` query returns these prices. They are constants in the build: no call changes them, and
only a new build can. A deploy, `public_keys`, or run price is a `u64` count of microcents. The product of the
numerator and the instruction count is computed in 128 bits, then divided, before that `u64` is
returned. The ledger still refuses an amount that does not fit in an `i64` when it converts `Nat`. The $0.25 pointless-claim fee is a constant in the same way. It is not part
of `prices`, because teeVM does not charge it. teeVM does not read the balance before a charge.
`balance_of` shows your balance to you, the ledger's controllers, and teeVM,
and to nobody else, because a run's charge reveals how many instructions your call had used. Two paid
calls from you may overlap. `deploy`, `prepare`, `public_keys`, and `run` ask the ledger to
`charge` without reading the balance first. The ledger refuses that charge when it would leave the
balance below zero, and writes nothing. A pointless-claim fee still applies from zero or below.
A run charges its $10.10 reservation through `charge` before it decrypts the input or compiles the
module. The ledger accepts the debit when the balance after it is zero or above, and then
decryption and the guest run, including when that balance is zero. It refuses the debit when the
result would be negative: nothing is written, the input is not decrypted, the module is not
loaded, and the run stops.
After signing completes (or if decryption or guest output checks fail), the unused part is credited
back. If the guest hits the instruction limit or traps, `run` settles with the whole reservation
used, so there is no credit and the reservation is released. A request that fails its
pre-charge checks (such as bad arguments or a missing module) is not
charged. An input that does not decrypt is charged and the unused part of the reservation is
refunded (base fee plus instructions used), stopping free HPKE work at teeVM's cost. A module that
does not validate is charged the deploy fee and is not stored. A guest that returns and then fails,
for example a non-zero exit or a wrong-length ECDSA output, is charged for the instructions the
call had used.

## What you are trusting

teeVM is only as confidential as the subnet it runs on. Keys come from ICP's
[vetKeys](https://internetcomputer.org/docs/building-apps/network-features/vetkeys/introduction),
but the canister decrypts them in its own memory to sign. Private inputs and keys therefore
stay private only if the subnet's nodes keep canister memory sealed in trusted execution
environments. On an ordinary subnet, a node operator could read them. Mainnet creation places
teeVM and the ledger on the public confidential subnet
`re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`. You also trust the canister
code. A BIP-340, Ed25519, or `fn-dsa-1024-v0-4-0` signature attests that this code produced this output.
An ECDSA signature attests that teeVM ran the guest (identified by its VK) and that its output
equals `committed`, a 32-byte digest the verifier computed in advance from the data it is
validating (for example, a Bitcoin sighash). Verifiers must check the signature against a digest
they computed themselves.
None of these is a mathematical proof of execution.

Every key also depends on S, a 32-byte hedge secret that the operator generates offline and
provisions once after install. A discrete-log break on BLS12-381, the curve behind vetKeys, does
not reveal the keys without S. Until S is provisioned, `attestation_key`, `deploy`, `prepare`,
`public_keys`, and `run` return `NotReady` and charge nothing. The `public_keys` attestation is only as good as the canister code, the SEV-SNP subnet, the vetKD
threshold key, S, and the canister's controller set, which can upgrade the code. The attestation
key identifies canister + S, not code (upgrades and same-S reinstalls keep the same pinned key),
so verifiers must verify `module_hash` and the controller set before trusting `attestation_key()`
and re-check `module_hash` on each release. `DK₀` and `AS₀` derive from the same canister vetKey
under separate HKDF-SHA256 domains (both still require S, but leaking that vetKey exposes both
halves). Rotating S requires a reinstall and changes the pinned attestation key (along with all
module keys). ECDSA, BIP-340, and Ed25519 signatures stay
elliptic-curve. `fn-dsa-1024-v0-4-0` is post-quantum. [DESIGN.md](DESIGN.md) lists what the hedge
covers and the residual risk it accepts.

## Quick start

You need Rust (the pinned toolchain in `rust-toolchain.toml` installs itself) and the
[`icp` CLI](https://github.com/dfinity/icp-cli).

```bash
./scripts/test.sh                 # unit tests and end-to-end tests on PocketIC with real vetKD
icp network start -d && icp deploy  # local deployment of teeVM and its ledger, with the test vetKD key
icp canister call ledger grant "(record { account = principal \"$(icp identity principal)\"; amount = 1_100_000_000 })"  # $11
./scripts/deploy.sh               # mainnet: both canisters, production vetKD key, public confidential subnet
```

`scripts/deploy.sh` runs `icp deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`.
That creates teeVM and the ledger on the public confidential subnet when they are not recorded yet.
The ones already deployed are `tacke-5iaaa-aaaay-aae4q-cai` (teeVM) and `thdmq-qqaaa-aaaay-aae4a-cai`
(ledger), both on that subnet, in
[`.icp/data/mappings/production.ids.json`](.icp/data/mappings/production.ids.json). With those IDs,
`./scripts/deploy.sh` upgrades them and keeps stable memory. Stop teeVM and wait until it is
stopped, so no run is in flight, then upgrade the ledger, then teeVM
(`icp canister stop -e production teevm`, then `./scripts/deploy.sh ledger`, then
`./scripts/deploy.sh teevm`). The teeVM on mainnet charges after the guest. This ledger's `charge`
rejects a negative balance, so a live old teeVM can finish a run and then have the debit refused:
the caller gets `BillingFailed` instead of the result, and teeVM is unpaid. A live teeVM must not
call that debit until the upgrade that charges before the guest. A run does not check that
`settle` exists first. Upgrading teeVM alone leaves the older ledger, whose `charge` still applies
below zero and cannot settle the unused part, so the whole reservation stays. `--subnet` applies when a canister is
created. A canister that already exists stays on its subnet. The script keeps this subnet and the
`production` environment fixed, refuses another subnet, engine, or environment, always refuses
reinstalling the ledger, checks the deployed `teevm` canister's Candid metadata before upgrading,
refuses an in-place upgrade of an incompatible pre-hedge or pre-nonce `teevm` canister (requiring
`./scripts/deploy.sh --mode reinstall teevm`), and refuses reinstalling a `teevm` canister that
already uses the current format. `icp.yaml` has no subnet field, and `icp deploy` without `--subnet` selects an
application subnet on its own. Local `icp deploy` targets the local network.

After install, locally or on mainnet, the operator provisions S once. Generate it offline with
`scripts/hedge-provision gen` and keep offline backups. Read the provisioning key with a certified
`provisioning_key` update call from a controller, seal S with `scripts/hedge-provision seal`, and
send the result to `provision`. Confirm the check value from `provision` and `hedge_status` with
`scripts/hedge-provision verify`. Prefer `hedge_status` to re-sending S, since each re-send is
another recorded ingress of S. Never put S in `icp.yaml`, environment variables, or CI. Rotating
S requires a reinstall. Deploying this build over an existing pre-nonce or pre-hedge canister
is unsupported; run `./scripts/deploy.sh --mode reinstall teevm`, provision S, and deploy modules.
The steps are in [IMPLEMENTATION.md](IMPLEMENTATION.md), in the section "Operator steps".

The ledger's Ethereum RPC URL may contain an API key. `payment_config` returns that URL only to a
controller. Anonymous callers and everyone else get `Unauthorized`. Outcall errors name the host.
The deployed ledger is upgraded with `./scripts/deploy.sh ledger`, which keeps stable memory. Do
not reinstall. The steps are in [IMPLEMENTATION.md](IMPLEMENTATION.md), in the section "The RPC URL".

`icp deploy` tells each canister the other's ID. The interfaces are in
[`src/teevm/teevm.did`](src/teevm/teevm.did) and [`src/ledger/ledger.did`](src/ledger/ledger.did).

## Learn more

- [DESIGN.md](DESIGN.md): how the pieces fit together, the key hierarchy, and the trust model.
- [IMPLEMENTATION.md](IMPLEMENTATION.md): the decisions that are not obvious from the code,
  including platform limits for vetKeys and `fn-dsa-1024-v0-4-0`.

This is a first iteration. USDC and USDT are taken at $1.00, a controller withdraws them from deposit
addresses by hand with `withdraw`, and modules cannot be removed. See the limits in
IMPLEMENTATION.md before relying on it.
