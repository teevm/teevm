# teeVM design

## Goal

Give a caller signatures over the raw stdout of a Wasm module M. BIP-340, Ed25519, and
`fn-dsa-1024-v0-4-0` attest that module M, given some private input, printed output O,
and anyone can check them against
M's public key, including directly on Bitcoin for Taproot script-path spends. An ECDSA signature
attests that teeVM ran the guest (identified by its VK) and that its output equals `committed`,
a 32-byte digest the verifier computed in advance from the data it is validating (for example, a
Bitcoin sighash). Verifiers must check the signature against a digest they computed themselves.
That is how SegWit v0 (P2WPKH, P2WSH) spends are checked. Each signature
must be:

- **Bound to the VK.** An immutable module's VK is BLAKE3 of its Wasm, so two programs never share
  a key. An updatable module's VK is its signing public key, so approved revisions keep that key.
  Either way the key stays across calls and canister upgrades.
- **Private.** The private input travels encrypted and is decrypted only inside the canister.
- **Verifiable.** ECDSA secp256k1, BIP-340 Schnorr, and Ed25519 use those standards.
  `fn-dsa-1024-v0-4-0` verifies with fn-dsa 0.4.0 (a pre-1.0 FN-DSA draft; round-3 Falcon
  verifiers reject it, and it is not FIPS 206).
  A run names one or more schemes and signs its stdout once for each.

Each call is charged to the caller's identity in USD credits, which callers buy with USDC or USDT
on Ethereum.

Non-goals for this iteration: other payment assets, a price oracle, refunds and automatic sweeps of
purchased tokens, removing modules, filesystem or network access for guests, and zero-knowledge
proofs. `public_keys` and `run` credit back the unused part of their reservations; that is not a
refund of a purchase.

## Parts

```
             deploy / prepare / public_keys / run (Candid)
  client ───────────────────────────────────▶ ┌──────────── teeVM canister ────────────┐
                                              │  API layer        lib.rs, api.rs        │
                                              │  Billing          billing.rs            │
                                              │  Guest runtime    Wasmi + WASI preview 1│
                                              │  Key material     secrets.rs, signing.rs│
                                              │  Stable storage   modules + sealed seed │
                                              └──────┬───────────────────────┬──────────┘
                                                     │ charge                │ vetkd_derive_key
                                                     ▼                       ▼
                                          ledger canister          ICP management canister
                                          (USD credits)            (vetKD)
```

`src/hedge` (package `teevm-hedge`) is the hedge plumbing shared with the signer canister in
`src/signer`. Both seal S with the same HPKE envelope, store the same 33-byte record payload, and
mix a vetKD seed with S by `BLAKE3-KDF(domain, seed || S)`. teeVM keeps its stable-structures cell
and its Candid service. The signer keeps its own stable page, its own Candid service, and its
FN-DSA domain `teevm/signer/v0/fn-dsa-1024-v0-4-0/hedge`. Scheme key generation stays in each
canister.

- **API layer.** Four paid update methods: `deploy`, `prepare`, `public_keys`, and `run`. Their
  prices are constants in the build, and the `prices` query returns them. One free public certified
  query, `attestation_key`, returns the canister-wide Falcon-1024 verifying key and its IC
  state-tree certificate. Three free update
  methods, `provisioning_key`, `provision`, and `hedge_status`, take the operator's hedge secret S.
  Only controllers can call them.
- **Billing.** Each paid call is charged to the caller's principal through a separate ledger
  canister. Raw `deploy` and `prepare` are charged in one ledger call that checks the balance and
  debits it together; a gzipped `deploy` debits `deploy_base` before decompression and the
  remaining raw-byte fee after. `public_keys` debits a $10.00 reservation before deriving keys and
  credits back down to the greater of $0.01 and the instruction term. `run` debits the maximum run
  price before decrypting and compiling the module, and after key derivation and signing (or after
  decryption or guest output checks fail) credits back whatever that price did not use. That debit
  is refused when it would leave the balance below zero: nothing is written and the work does not
  start.
  The ledger keeps one balance per account. teeVM debits that balance, and so does any canister
  principal a ledger controller adds with `authorize_charger`. `revoke_charger` removes a principal
  from that set and stops new charges from it. teeVM stays authorized by the canister setting
  `PUBLIC_CANISTER_ID:teevm` even when it is not in the set. The signer this deployment authorizes
  is `7rqb7-fqaaa-aaaay-aafsa-cai`. A controller calls `authorize_charger` with that id after this
  ledger is deployed, and before the signer can charge credits.
  A successful `charge` by charger C for account U adds the debited amount to Reserved(C, U),
  what C has charged U and has not settled yet. `settle` from C takes `{ account, reserved, used }`
  with `used <= reserved` and `reserved <= Reserved(C, U)`. It credits `reserved - used` to U,
  and skips that credit when the difference is zero. It then lowers Reserved(C, U) by `reserved`,
  the whole reservation. `used == reserved` is allowed, and that is how a call that spent its
  whole charge releases the reservation. If either check fails, nothing is written. Another
  charger cannot settle that reservation. `revoke_charger` leaves Reserved(C, U) in place. C can
  still settle up to that open reservation, and any credit goes only to U. An open reservation
  includes a charge whose `settle` never ran, such as a trap before it: C can return that whole
  charge by settling with `used` = 0. C cannot open a new charge or settle another charger's
  reservation. Authorizing C again continues from the same reserved amount.
  The balance check and the debit are still one step.
  `authorize_charger` is the power to debit any account down to zero. It is not a power to withdraw
  tokens. Authorize only a canister that is fully trusted, and preferably one that is immutable or
  blackholed. The intended chargers are teeVM and that signer.
  A charge of zero, or one that would leave the balance below zero, writes nothing. A zero charge
  does not return the balance.
  Anonymous callers and
  callers without credits are
  refused. Controllers of the ledger grant credits, and callers buy them with USDC or USDT, which
  the ledger reads through Ethereum JSON-RPC over HTTPS outcalls. Payments go to per-caller deposit
  addresses under the ledger's threshold ECDSA key, and each base unit buys 100 microcents. A claim
  names the transactions that paid, and credits their new finalized transfers if together they are
  worth at least $10. A controller withdraws the tokens with transactions the ledger signs with that
  key.
- **Guest runtime.** Wasmi, an interpreter, runs the guest inside the canister with a minimal WASI
  preview 1 host: stdin, stdout, arguments, clocks frozen at time 0, and randomness. There is no
  filesystem, network, or environment, and every replica computes the same result.
- **Key material.** Every key combines a vetKey with S. vetKD is the ICP service that derives
  secret keys for a canister from a subnet-held master key. S is a 32-byte secret that the
  operator generates offline and provisions once after install.
- **Stable storage.** Deployed modules, their sealed signing seeds, S, and the canister-wide
  attestation key (verifying key and sealed secret key). This is the source of truth and survives
  upgrades.

## Keys

```
S = the operator's 32-byte hedge secret, written once to stable memory

vetKD master key (subnet)
├─ vetKey("teevm:decryption-key", "v0")  (one canister-wide vetKD call)
│     ├─ DK₀ = derive_symmetric_key("teevm/v0/decryption-key")
│     │     └─ DK' = BLAKE3-KDF("teevm/v0/decryption-key", DK₀ ‖ S)  ──▶  canister decryption key (heap only)
│     │           ├─ input key pair for (VK, nonce)       prepare / run
│     │           ├─ at-rest key                          seals each module's SS' and the attestation secret key
│     │           └─ guest randomness seed for (VK, private input)
│     └─ AS₀ = derive_symmetric_key("teevm/v0/attestation-key")
│           └─ AS' = BLAKE3-KDF("teevm/v0/signing-seed", AS₀ ‖ S)  (zeroized once sealed)
│                 └─ Falcon-1024 (fn-dsa 0.4.0) attestation key pair  ──▶  pk + sealed sk in stable memory
│                       └─ signs public_keys responses under context "teevm/v0/public-keys"
└─ vetKey("teevm:signing-key", "v0/<VK hex>")  ──▶  SS₀  (derived once at deploy)
      └─ SS' = BLAKE3-KDF("teevm/v0/signing-seed", SS₀ ‖ S)  ──▶  stored sealed under DK'
            └─ SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' ‖ signing_nonce ‖ scheme)
                  ──▶  derived locally in public_keys / run (no vetKD)
```

- **S, the hedge secret.** `DK₀` and `SS₀` are the 32-byte values teeVM takes from each vetKey.
  teeVM combines each with S, so every key depends on both vetKD and S. `deploy` derives `SS'`
  once per module via vetKD and stores it sealed under `DK'`. `public_keys` and `run` never call
  vetKD; they unseal `SS'` and mix `signing_nonce` and `scheme` locally via BLAKE3-KDF. Nothing
  else below `DK'` and `SS'` changes. The operator chooses S, and it is not drawn from `raw_rand`. While S is unset,
  `init` and `post_upgrade` schedule a timer to draw an ephemeral provisioning key pair. The key
  pair lives on the heap only, is never written to stable memory, and the key pair that opened S
  is dropped when `provision` succeeds. After S is set, a later controller call to
  `provisioning_key` may draw a new heap-only key pair (at most one at a time, never from a timer)
  so a re-provision can be checked: `provision` opens it, compares against the stored S in
  constant time, and returns `Ok` with the stored check value on a match or `InvalidArgument`
  otherwise. A new key cannot open earlier `provision` ciphertexts, because the HPKE `info` binds
  the provisioning key's hash. Prefer `hedge_status` to re-sending S, since each re-send is
  another recorded ingress of S. A reinstall that provisions the same S reproduces the same keys
  and the same Bitcoin addresses. A different S gives different keys, so rotating S requires a
  reinstall.
- **Readiness.** teeVM is ready only when it holds both `DK₀` and S. Until then, `deploy`,
  `prepare`, `public_keys`, and `run` return `NotReady` before any charge. `public_keys` is gated
  too, so it never derives a signing key before S is set. Deploy this build by a fresh install (or
  reinstall), then provision S, then deploy modules; upgrading an older pre-nonce or pre-hedge
  canister in place is unsupported. IMPLEMENTATION.md has the details.
- The **canister decryption key** `DK'` combines `DK₀`, which is fetched from vetKD right after
  install or upgrade, with S. It is held only in memory. It is never logged or written to stable
  memory. vetKD returns the same `DK₀` for the same canister every time and S stays in stable
  memory, so an upgrade loses nothing. The decryption key is cached on the
  heap for the life of the process, including while the guest runs. It derives every HPKE input
  key and seals each module's hedged signing seed `SS'` for stable memory. Signing seeds are not
  derived from `DK'`: each module's `SS'` comes from its own vetKD derivation and S, and `DK'`
  only encrypts `SS'` at rest. So a leak of `DK'`, with no code execution, exposes the private
  inputs of any (VK, nonce) whose ciphertext the attacker has seen, past or future, and the signing
  seed of any module whose sealed blob is also readable. The running module's blob is on the heap
  during the run. Code execution
  inside the canister gets everything: it can read stable memory, request any vetKD derivation
  for this canister, and call the ledger as teeVM. Unsealing the module's signing seed only after
  the guest commits keeps plaintext signing secrets out of memory during the run, which helps
  against partial or windowed leaks. It does not protect against a guest escape. The structural fix
  is a guest canister that holds no keys
  ([issue #27](https://github.com/teevm/teevm/issues/27), "Run the guest in a canister that holds no keys", not part of this build).

- **Signing keys** come from one vetKey per module, derived once at `deploy` on the path
  `v0/<wasm_hash>`. vetKD only produces BLS-based key material, so `deploy` turns that vetKey
  into a 32-byte seed `SS₀`, combines it with S into `SS'`, and stores `SS'` sealed under `DK'`.
  `deploy` returns only the VK and no public keys. `public_keys` and `run` never call vetKD or
  `vetkd_public_key`. `public_keys` draws one ICP consensus `raw_rand` after its charge returns
  and before any signing secret is unsealed. `run` draws that tape only after decryption, the
  guest, and the output checks succeed, and only when the request includes `Schnorr_Secp256k1` or
  `Fn_Dsa_1024_V0_4_0`. A request whose schemes are only `Ecdsa_Secp256k1` and `Ed25519` does not.
  A failed decryption, a rejected output, or a guest trap does not. Both methods drop the tape
  before the refund await. They unseal `SS'` locally, mix the caller's 32-byte
  `signing_nonce` and `<scheme>` (`ecdsa-secp256k1`, `schnorr-secp256k1`, `ed25519`, or
  `fn-dsa-1024-v0-4-0`) via `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' ‖ signing_nonce ‖ scheme)`,
  derive the scheme key pair locally (including local fn-dsa 0.4.0 keygen), use it, and drop the
  secret. Each scheme has one official string (`SignatureScheme::id`), derived from the variant
  name by replacing `_` with `-` and lowercasing, used for error messages, derivation labels, and
  attestation wire ids. Scheme separation lives
  in that local derivation, not in per-call vetKD paths. The same module, scheme, and nonce always
  yield the same key. A different nonce yields a different key. No method returns a
  nonce-independent public key. `signing_nonce` is a public label that any caller can use; not
  binding it to the caller is intentional, because a signature under a nonce-derived key attests
  that this module produced this stdout, not who asked for it.
- **Input keys** are post-quantum hybrid HPKE (`MLKEM1024-P384`) key pairs derived from the
  decryption key, the VK, and the nonce. They do not depend on the caller, and they are never
  stored. `prepare` returns the 1665-byte public half, and `run` recomputes the private half,
  decrypts, and drops it before the guest starts. The HPKE `info` also binds the caller's
  principal, so a ciphertext opens only for that principal.

## Flows

No paid method reads the caller's balance. `charge` is the only gate: before the work for
`deploy`, `prepare`, and `public_keys`, and before decrypting and compiling for `run`. Every `charge`
is refused when it would leave the balance below zero, and then nothing is written. A charge that
leaves zero still proceeds. A pointless claim can still leave the balance below zero. A run's price
is the base plus the instructions the call has executed through decryption, guest execution, key
derivation, and signing; the charge taken first is the most that count can be, and the difference
is credited back. `public_keys` likewise reserves the maximum instruction price ($10.00) and
credits back down to the greater of $0.01 and the instruction term.
IMPLEMENTATION.md lists what is checked before the charge.

**deploy(wasm, vk, signed) → VK.** One method covers an immutable deploy, a first updatable deploy,
and an update of an updatable module. `wasm` may be raw Wasm or gzipped (magic `0x1f 0x8b`). For
raw Wasm, charge the deploy price once; for gzipped input, charge `deploy_base` ($0.70) before
streaming-decompressing up to 10 MiB (`MAX_DECOMPRESSED_WASM_BYTES`) and then charge the remaining
raw-byte fee. Corrupt, truncated, trailing-garbage, or oversized gzip returns `InvalidModule` with
`deploy_base` kept charged, and an insufficient balance for the second charge returns
`BillingFailed` with `deploy_base` kept charged. Then validate that the raw bytes are a WASI
preview 1 command module: valid Wasm, only WASI imports with correct signatures, and `_start` and
`memory` exports. An invalid module stays charged and is not stored.

`signed` null is an immutable deploy. `vk` must be BLAKE3 of the decompressed Wasm. If the module
is new, call vetKD once, hedge the seed with S into `SS'`, seal `SS'` under `DK'`, and store the
raw module and sealed seed under that hash. Deploy returns only the VK and no public keys. Every
call is charged (the same raw-byte total for raw or gzipped input). Deploying the same module
again validates it and returns the same VK without calling vetKD again. If that VK is already an
updatable module, deploy returns `InvalidArgument` and does not replace it.

`signed` `Some { version, signature_scheme, public_key, signature }` with no module at `vk` is
the first updatable deploy. `signature_scheme` is any supported scheme. `public_key` is one
verifying key for that scheme. A group uses its own threshold scheme and publishes that one key.
`vk` must equal `BLAKE3(scheme_id || public_key)`, where `scheme_id` is the UTF-8 scheme string,
checked before the charge. `signature_scheme` and `public_key` are immutable. `version` is a `u32`
of at least 1. Every scheme signs `BLAKE3(u32be(version) || BLAKE3(decompressed wasm))`.
`fn-dsa-1024-v0-4-0` uses `fn_dsa::DOMAIN_NONE` (`b""`) on that hash, the same domain `run` uses
for stdout. An external authorizing key should be dedicated to approvals. A dedicated
`signing_nonce` does not isolate the approval key, because the caller chooses the nonce after
the guest finishes and the guest cannot see it. The guest must treat every successful output as
an approval, or use a separate approval-only program. The stored record is
`(version, signature_scheme, public_key, signature, wasm)` plus the sealed signing seed derived
once from the VK. `code_hash` is not stored. If `vk` is already an immutable module, deploy is
rejected, and the reverse is rejected too.

The same `Some` on an existing updatable module is an update. `signature_scheme` and `public_key`
must equal the stored pair. `version` must be strictly greater than the stored version, so an old
approval cannot be
replayed. `version` `0xffffffff` freezes the module: no later version is greater, and there is no
separate freeze field. `wasm` is required: it is validated like deploy, charged the deploy price,
and replaces the bytes. Keeping the program means sending the current Wasm again. The new signature
replaces the stored one in one stable write. The sealed signing seed stays, so `SS'`, `DK'` input
keys, and stdout keys for this VK stay the same. The scheme and public key, and therefore the VK,
do not change.

An updatable VK is a trust shift. An immutable VK commits to exact Wasm and is checked by hashing
the program binary. An updatable VK commits to one signing key: whoever holds it can approve new
Wasm, and that Wasm decrypts ciphertexts sealed to the same VK and signs with the same keys. An
output signature does not carry a module kind. `module_metadata` is advisory and uncertified: a
single node answers it and can lie. The version counter blocks replay of an old authorization. It
does not stop the key holder from signing old bytes as a new version.

`module_metadata(vk)` returns `Immutable`, or
`Updatable { version, signature_scheme, public_key, signature }`.

**attestation_key() → { public_key, certificate } (query).** Returns the canister-wide 1793-byte
`fn-dsa-1024-v0-4-0` verifying key that signs `public_keys` attestations together with the IC
state-tree `certificate` (`data_certificate()`) certifying
`/canister/<canister_id>/certified_data = SHA-256("teevm/v0/certified-attestation-key" || public_key)`.
Served as an uncharged query so anonymous callers cannot burn canister cycles on repeated reads.
Returns `NotReady` until S is provisioned and the key has been derived during hedging (never starts
vetKD). Derived once from the existing `vetKey("teevm:decryption-key", "v0")` output (under
HKDF-SHA256 domain `"teevm/v0/attestation-key"`, no extra vetKD call), hedged with S, expanded into
the Falcon-1024 key pair, sealed under `DK'`, stored in stable memory, and committed to
`certified_data` in the same step that hedges `DK'` (dropping `AS'` immediately); survives
upgrades (re-certified in `post_upgrade`), same-S reinstall reproduces it, and rotating S via
reinstall changes it. Verifiers check `certificate` against the IC root key and verify the
canister's `module_hash` and controller set before trusting `public_key`.

**public_keys(VK, signing_nonce, schemes) → { keys, attestation }.**

`signing_nonce` is 32 bytes. Any other length is `InvalidArgument` (`signing_nonce must be 32
bytes, got <n>`) before a key is derived, and the caller is not charged. `schemes` is a set of at
least one scheme (`BTreeSet<SignatureScheme>`, encoded in Candid as `vec SignatureScheme`; wire
order does not matter and repeated wire entries deduplicate). `keys` in the result is a map from
each requested scheme to its public key for that nonce (`BTreeMap<SignatureScheme, ByteBuf>`,
encoded in Candid as `vec record { SignatureScheme; blob }`). The same module, scheme, and nonce
always yield the same key. A different nonce yields a different key.

A scheme this build does not define fails while the request is decoded, and the caller is not
charged. An empty set is `InvalidArgument` (`schemes must name at least one`) before any signing
key is derived, and the caller is not charged. Otherwise
load the module and the stored attestation key. If no module is stored under the VK, return an
error. Then reserve the maximum instruction price ($10.00, the instruction term at 40 billion
instructions) with `charge`, draw one 32-byte consensus `raw_rand` (no signing secret is live
across that await), unseal `SS'` locally, mix `signing_nonce` and each scheme via
BLAKE3-KDF, generate each requested public key locally, drop `SS'`, unseal the canister's
Falcon-1024 attestation secret key locally, sign `vk (32) || signing_nonce (32) ||
u8(len(canister_id)) || canister_id || u8(key_count) || (u8(len(scheme_id)) || scheme_id || u16be(key_len) ||
key_bytes)...`, and map entries in ascending UTF-8 byte order of `scheme_id` (`ecdsa-secp256k1`,
`ed25519`, `fn-dsa-1024-v0-4-0`, `schnorr-secp256k1`) under FN-DSA context `teevm/v0/public-keys`, mixing that call's Falcon `aux_rand` into the
signing seed, drop the secret and the tape, read
`performance_counter(0)`, credit back the unused part of the reservation down to the greater of
$0.01 (`public_key`) and the instruction term, and return `{ keys, attestation }`. Because
Falcon-1024 attestation signing takes ~128 million instructions on wasm32, every call bills its
instruction term above the $0.01 floor. A `raw_rand` failure credits the unused reservation
and returns `KeyDerivationFailed`. If derivation or attestation signing traps, the reservation
stands. `public_keys` does not run a guest, so it does not use `exec_guest`. After the charge the
work is one `raw_rand`, unsealing fixed seeds, deriving at most the four schemes, and signing one
short attestation. That work cannot loop on caller input. It is the same order as the signing gap
in `run`, under about 1 billion instructions, and under the 40 billion instruction message limit.
A panic there can still leave the reservation. This change adds no backstop for it. The keys do
not depend on the tape. A repeated call returns the same keys and a fresh attestation.

**prepare(VK, nonce) → encryption key.** Derive the post-quantum hybrid input key pair and return
the 1665-byte public key. If no module is stored under the VK, return an error that still carries
the key. That lets a client encrypt its input before the module lands. The key is the same for every
caller. The client seals with its own principal in the HPKE `info`, and `run` opens with the
caller's principal, so the principal that seals must be the principal that runs. The binding is the
immediate caller of `run`. A shared proxy or wallet canister is that caller for every user behind
it, so those users can submit each other's ciphertexts. Seal to the principal that actually calls
`run`.

**run(VK, nonce, encrypted input, schemes, signing_nonce, committed?) → output, signatures.**

`schemes` is a set of at least one scheme (`BTreeSet<SignatureScheme>`, encoded in Candid as
`vec SignatureScheme`; wire order does not matter and repeated wire entries deduplicate).
`signatures` in the result is a map from each requested scheme to its signature over the guest's
raw stdout (`BTreeMap<SignatureScheme, ByteBuf>`, encoded in Candid as
`vec record { SignatureScheme; blob }`).

1. A scheme this build does not define fails while the request is decoded, before the guest
   starts, and the caller is not charged. An empty set is `InvalidArgument` (`schemes must name
   at least one`) before the guest starts, and the caller is not charged. All four distinct schemes
   fit well inside the remaining 1 MiB beside a full 1 MiB stdout under the 2 MiB response limit.
   `signing_nonce` must be 32 bytes
   (`signing_nonce must be 32 bytes, got <n>`); any other length is `InvalidArgument` before the
   guest starts and is not charged. It is not the prepare nonce and it is not the guest PRNG seed.
   `committed` is optional except when `schemes` includes `Ecdsa_Secp256k1`, which requires it
   (`committed is required for ecdsa-secp256k1`), requires it to be exactly 32 bytes
   (`committed must be 32 bytes for ecdsa-secp256k1, got <n>`), and rejects a digest that is zero
   modulo the secp256k1 order (`committed must not be zero modulo the secp256k1 order for
   ecdsa-secp256k1`). That is 32 zero bytes or the order's own 32-byte encoding. For other
   schemes, if `committed` is present it may be up to the 1 MiB stdout limit (`committed must be
   at most 1048576 bytes, got <n>`), including those two encodings. A missing ECDSA value, an
   invalid length, or a digest that is zero modulo the order is `InvalidArgument` before the guest
   starts and is not charged. `committed` is
   not passed to the guest: not stdin, not argv, and not the guest seed. Otherwise load the module.
   A missing module does not start the guest.
2. Two paid calls from the same caller may overlap. Do not read the balance, and do not probe
   for `settle`. Stop teeVM and wait until no run is in flight before upgrading the ledger, then
   upgrade teeVM. The previous teeVM charges after the guest, so it must not call this debit while
   it is still live. Charge the maximum run price before
   decrypting the private input or compiling the module. The price is $10.10, the $0.10 base plus the
   instruction term for 40 billion instructions, which is the most `performance_counter(0)` can
   show for that message execution. There is no separate balance check and no separate $5 minimum. The charge
   is `charge`: the ledger
   accepts it when the balance after it is zero or above, including a balance of zero, and refuses
   it when the result would be negative. A refusal writes nothing and does not decrypt the input
   or compile the module.
   The charge is an await. The execution that starts when it returns decrypts the input and
   calls `exec_guest` on this canister. It does not run the guest. The priced count is the sum
   of that execution, the `exec_guest` message, and the execution that signs. A request that
   includes `Schnorr_Secp256k1` or `Fn_Dsa_1024_V0_4_0` also adds the execution after `raw_rand`.
   `deploy`, `public_keys`, and `run` return that price as a `u64`. The product of the numerator and the instruction
   count is computed in 128 bits first. If that price does not fit in a
   64-bit balance, refuse the run with no charge and do not start the guest. The ledger checks that
   again where it converts the amount from `Nat` to `i64`. Do not decrypt or start the
   guest unless the charge succeeds.
   After the charge succeeds, open the ciphertext once for this caller. A failure credits the unused
   reservation and returns `DecryptionFailed` without calling `raw_rand` or `exec_guest`. Charging
   before decrypting stops callers from forcing free HPKE work at teeVM's cost. The call drops its
   `DK'` handle before `exec_guest`. The plaintext is an argument of that self-call, and the
   `Zeroizing` host copy is dropped before the await. An await checkpoints the Wasm heap, including
   live `Zeroizing` buffers, so that host copy is gone before the await. The candid bytes are freed
   when the call is enqueued. The copy that remains is the self-call argument. It crosses only
   teeVM's own message queue, on the same SEV subnet, and it does not leave that subnet. teeVM
   does not log the private input or stdout. The resident `DK'` cache stays on the heap. Signing
   secrets are unsealed only in `run`, only after `exec_guest` has returned a committed stdout,
   and the tape is dropped before `settle`. The P-384 basepoint table is built once per Wasm instance.
   On PocketIC, `performance_counter(0)` after the charge await is 107,326,452 instructions for the
   first `prepare` after install and 107,327,423 for the first `prepare` after an upgrade.
   A later `prepare` costs 28,360,829 to 28,389,415 instructions. A decrypt that fails does not
   start the guest and does not call `raw_rand`.
   If the ciphertext does not decrypt (including one sealed for a different principal), read
   `performance_counter(0)`, settle the reservation with `used` equal to that price, and return
   `DecryptionFailed`; the caller pays the base fee plus the
   instructions used, not the full reservation. Otherwise `run` calls `exec_guest` on itself and
   waits with no deadline. `exec_guest` is omitted from `teevm.did`. Its first act is to trap
   unless `msg_caller()` is `canister_self()`. It loads the module, runs `_start` with the private
   input on stdin and `argv = ["guest"]`, and returns the stdout together with that message's
   `performance_counter(0)`. The host copy of stdin is wiped when the guest context is dropped.
   The copy `fd_read` writes into Wasmi linear memory is not wiped, because Wasmi does not zero
   that memory when the store is dropped. Wasmi fuel stays off. The subnet instruction limit
   bounds `exec_guest`, not the `run` message.
   The wait is unbounded. A guest is allowed to run until the instruction limit, and a deadline
   can return reject code `SysUnknown` while `exec_guest` is still running. `run` would then have
   no stdout. `run` does not retry the self-call. If the self-call is rejected, for a trap, a
   panic, the instruction limit, a failure to enqueue the call, or `SysUnknown`, `run` settles
   once with `used` equal to the reservation and returns `GuestFailed`. The caller pays the whole
   cap, and the reservation is released. A guest trap takes this path, because `exec_guest`
   rejects the call instead of returning the trap. If loading the module fails (`InvalidModule`),
   the self-call returns and `run` settles the reservation as fully used, so nothing is credited
   and the reservation is released.
3. If `exec_guest` returns, check the exit status, output size, and `committed`. A non-zero exit
   (`GuestFailed`), more than 1 MiB of stdout (`OutputTooLarge`), `Ecdsa_Secp256k1` with stdout
   not equal to 32 bytes, an ECDSA digest that is zero modulo the secp256k1 order, or a
   `committed` value that does not equal stdout (`InvalidOutput`) rejects the run before `SS'`
   is unsealed and before `raw_rand`. No signing key is derived and no signatures are returned.
   The price is the sum of the instructions `run` used before the self-call, the count
   `exec_guest` returned, and the instructions `run` has used since the reply. The caller pays
   the base fee plus that sum, and a sum above the reservation credits nothing.
4. `run` unseals `SS'` only after that committed stdout exists. `exec_guest` never receives the
   sealed seed. A request whose schemes are only `Ecdsa_Secp256k1` and `Ed25519` unseals `SS'`
   in the execution after `exec_guest` and does not call `raw_rand`. A request that includes
   `Schnorr_Secp256k1` or `Fn_Dsa_1024_V0_4_0` adds the instructions used since `exec_guest`
   returned, then draws one consensus `raw_rand`. A failure there credits the unused reservation,
   including the guest execution, and returns `KeyDerivationFailed`. After the tape returns,
   `run` unseals `SS'`. Either way, mix `signing_nonce` and each scheme via BLAKE3-KDF, derive
   the scheme key pair locally, and sign. Each hedged scheme uses its `aux_rand` from that tape.
   ECDSA and Ed25519 ignore `aux_rand`. Drop the secrets and the tape before `settle`. An
   internal unseal or signing failure settles the reservation as fully used, so nothing is
   credited. Signing still runs in `run` and can trap before `settle`, which leaves the
   reservation in place. That work is key derivation and signing for the defined schemes, about
   1 billion instructions. This change adds no backstop for it. The settle prices the dispatch
   execution, the `exec_guest` execution, and the signing execution together. A sum above the
   reservation credits nothing and still releases it. A settle that fails leaves the reservation
   in place, and the run still returns its result. Return the raw stdout and the signatures.

The same principal may submit a ciphertext again. teeVM does not record nonces and does not
expire keys: a consumed-nonce table would grow with every run, and dropping old entries would
make those ciphertexts replayable again. The guest is a function of the module and the input,
so the second run prints the same stdout. ECDSA and Ed25519 sign that stdout deterministically,
so those signatures match. Falcon and BIP-340 mix a fresh `aux_rand`, so those signatures differ
and both verify. Replicas of one call return the same bytes. A hedged call shares one tape.
Another principal
cannot use that ciphertext. Their `run` opens with their own principal, and the HPKE `info` does
not match.

## Signatures

ECDSA, BIP-340, and Ed25519 sign stdout with no domain string. The only separation between two
of those signatures is the key, bound to `(VK, scheme, signing_nonce)`. `fn-dsa-1024-v0-4-0`
signs stdout under `fn_dsa::DOMAIN_NONE` (`b""`). Stdout is signed as is. ECDSA is rejected unless
stdout is exactly 32 bytes and those bytes are the caller's `committed`. A `committed` that is
zero modulo the secp256k1 order, 32 zero bytes or the order's 32-byte encoding, is
`InvalidArgument` before the guest starts when the schemes include ECDSA. The same stdout is
rejected before signing. Non-ECDSA schemes may omit `committed` and then sign raw stdout of any
length up to the existing limit; whenever `committed` is provided for any scheme, stdout must
equal `committed` or the run fails with `InvalidOutput`.

Shaping the signed bytes is the guest program's job: for a Bitcoin spend, the guest computes and
writes the exact 32-byte sighash (with no trailing newline). Each module's hedged signing seed
comes from vetKD once at `deploy` on path `v0/<VK hex>`, and `public_keys` and `run` mix
`signing_nonce` and the scheme label locally. `signing_nonce` is a public label that anyone can
use; not binding it to the caller is intentional, because a signature attests that this module
produced this stdout, not who asked for it.

What each scheme does with raw `stdout`:

| Scheme | Signed bytes | How to check |
| --- | --- | --- |
| ECDSA secp256k1 | `stdout` as a 32-byte prehash (no extra SHA-256), RFC 6979, low-S; rejected unless `stdout` is 32 bytes and equals the request's `committed`. A `committed` that is zero modulo the secp256k1 order (32 zero bytes or the order's 32-byte encoding) is `InvalidArgument` before the guest starts, and that stdout is rejected before signing | An ECDSA signature attests that teeVM ran the guest (identified by its VK) and that its output equals `committed`, a 32-byte digest the verifier computed in advance from the data it is validating (for example, a Bitcoin sighash). Verifiers must check the signature against a digest they computed themselves. For Bitcoin, check compact `r ‖ s` against the computed sighash (DER-encode and append the sighash-type byte for BIP-143 P2WPKH / P2WSH). |
| BIP-340 | raw `stdout` of any length, auxiliary randomness from this call's consensus tape | `verify_raw(stdout)` (or place the 64-byte signature directly in a Bitcoin Taproot script-path witness when `stdout` is a 32-byte BIP-341/342 sighash). |
| Ed25519 | raw `stdout` of any length, pure Ed25519 | Verify `stdout`, not Ed25519ph. |
| `fn-dsa-1024-v0-4-0` | raw `stdout` of any length, `fn_dsa::DOMAIN_NONE` (`b""`), hedged with this call's `aux_rand` | fn-dsa 0.4.0, degree 1024, `HASH_ID_RAW`. Pre-1.0 FN-DSA draft; not round-3 Falcon and not FIPS 206. FIPS 206 will be a separate scheme with separate keys. 1793-byte public key, header `0x0A`. 1280-byte signature, header `0x3A`, then a 40-byte nonce and a zero-padded compressed polynomial. `mu` is SHAKE256(`SHAKE256(public key)` ‖ `0x00` ‖ `0x00` ‖ message). The second `0x00` is the empty context length. |

The module vetKD path is `v0/<VK hex>`, and the hedge label stays `teevm/v0/signing-seed`.
`public_keys` and `run` mix `signing_nonce` and the scheme name locally under
`teevm/v0/signing-nonce`, so a key is never fixed for the module and scheme alone. An ECDSA
signature attests that teeVM ran the guest (identified by its VK) and that its output equals
`committed`, a 32-byte digest the verifier computed in advance from the data it is validating
(for example, a Bitcoin sighash). Verifiers must check the signature against a digest they
computed themselves.

### Guest rules

- **The program is the policy.** A guest signs whatever it prints, under its own
  `(VK, scheme, signing_nonce)` key, to any caller who can feed it input.
- **Commit to every input.** The output must commit to every input the guest relies on, and policy
  checks (such as fee and destinations) must run on the data being hashed.
- **Fix the sighash type in the program.** Never take the sighash type from input, or a caller
  could request `ANYONECANPAY|NONE`.
- **Take the public key `P` as input.** A guest cannot embed its own public key because `P` depends
  on `VK = BLAKE3(wasm)` and on `signing_nonce`.
- **Taproot key path is out of scope for v0.** Use the Taproot script path with a provably
  unspendable NUMS internal key (e.g. BIP-341 `lift_x(0x50929b74...3ac0)`) and no key path, placing
  the BIP-340 key in a tapscript leaf.
- **Future changes to signed semantics require new derivation labels (`v1/`).** Because a raw
  signature over `h` is also valid in any other protocol that signs `h`, changing what gets signed
  must use new derivation labels (`v1/` and a new signing-seed domain).
- **Never lock coins to `guests/sha256-preimage`'s keys.** Because it prints `SHA-256(stdin)` for
  arbitrary input, it is a universal Bitcoin signer for its own keys: a caller can pass
  `SHA-256(BIP-143 preimage)` for SegWit v0 or `tag ‖ tag ‖ 0x00 ‖ SigMsg` (with
  `tag = SHA-256("TapSighash")`) for Taproot.

## Storage

Stable memory holds these structures:

- **Modules:** a map from VK to a versioned enum, encoded as CBOR. Today the only variant is
  `V0`: the Wasm bytes and the module's sealed hedged signing seed `SS'`. `deploy` derives and
  stores `sealed_signing_seed` once per module.
- **Config:** the vetKD key name chosen at install.
- **Hedge record:** memory 3, written once per install. It is unset or holds S. Only a reinstall
  clears the record.
- **Attestation key:** memory 4, derived once when `AS₀` is hedged with S (dropping `AS'`
  immediately) and stored as CBOR (`Unset` or `V0` with the 1793-byte Falcon-1024 verifying key and
  its sealed secret key). Survives canister upgrades; cleared on reinstall.

Used nonces are not stored. See the note under `run` for why the same caller may replay a
ciphertext, and why another caller cannot.

New layouts are added as new enum variants, so old entries keep decoding. The ledger canister
keeps its own stable memory: one balance per principal, the payment configuration, every deposit
it has credited, the set of authorized charger canisters, and Reserved(C, U) for each charger and
account. The ledger stays upgradable. An upgrade keeps those records. Chargers and
reservations are stored apart from the retired scan accounts and admitted runs, so those old
records do not become chargers. Memory 6 holds the reservations. Mainnet's ledger is still the
pre-charger module (hash `b1691897…`) and has no rows there, so this upgrade does not migrate them.

## Trust model

| Party | Can they read inputs or keys? | Why |
| --- | --- | --- |
| Callers and the public | No | Inputs are encrypted to the canister; keys never leave it. |
| A node operator on a confidential subnet | No | Canister memory is sealed in the TEE. |
| A node operator on an ordinary subnet | **Yes** | The canister decrypts vetKeys in its own memory. |
| The canister's controllers | Yes, by upgrading the code | A signature attests the code, so controllers must be trusted. |

Mainnet creation places teeVM and the ledger on the public confidential subnet
`re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`, through `scripts/deploy.sh`.
That choice applies when a canister is created. A canister that already exists stays on its subnet.

The ledger's controllers can create credits, which buy work but no access to inputs or keys. Whoever
pays for a run learns how many instructions the call executed (including decryption, guest
execution, key derivation, and signing), so a
guest whose running time depends on its private input reveals that much to the payer. Only the
account, the ledger's controllers, and teeVM
can read a balance. An authorized charger learns a balance from the result of `charge` or
`settle`. teeVM and each authorized charger trust the ledger to debit and settle correctly,
and the ledger trusts them to charge only for calls they serve. A ledger controller chooses the
chargers other than teeVM. When it sells credits, the ledger also trusts the Ethereum RPC
endpoint it is configured with, and takes USDC and USDT at $1.00. The ledger's controllers can
withdraw every deposited token to any address.

Consensus stops a minority of replicas from changing a run's result. A leaked signing key would
let anyone sign anything, though, so the signatures' integrity also rests on the TEEs.

vetKeys come from the subnet's vetKD master key, a threshold BLS12-381 pairing-based key. Only
DFINITY can replace it. A discrete-log break on BLS12-381 is passive and offline. An attacker
with that break needs only the public master key to compute every vetKey, and from them `DK₀` and
every `SS₀`. S is the hedge
against that break. teeVM mixes S into every key, so the break alone yields no input key, at-rest
key, guest seed, or signing key. The combining step is BLAKE3-KDF, treated as a dual PRF. Its output
stays pseudorandom while either half is secret. That argument is heuristic. IMPLEMENTATION.md has
the details.

S changes no other trust assumption. Controllers can still upgrade the code to leak S or any key,
and they can read S from stable memory and from snapshots. The TEEs still guard canister memory.
An attacker who forges a subnet-certified reply at provisioning time can substitute their own
provisioning key and read S. That is an active attack at one moment. The hedge targets the passive
break.

One residual risk is accepted. The ephemeral provisioning key comes from `raw_rand`, which a
threshold BLS VRF seeds. A BLS12-381 break that also yields the random beacon secret can recompute
that key. An attacker who also recorded the `provision` ingress message then recovers S, and the
hedge is lost. To narrow that risk, the operator provisions S once, preferably through a boundary node
that uses hybrid post-quantum TLS.

The hedge protects keys, not the signature schemes. ECDSA, BIP-340, and Ed25519 signatures stay
elliptic-curve. A discrete-log break on their curves forges them from the public key, whatever S
is. `fn-dsa-1024-v0-4-0` is post-quantum.

The `public_keys` attestation lets an offline verifier pin the canister principal and one
canister-wide Falcon-1024 verifying key (`attestation_key()`, after checking the canister's
`module_hash` and controller set) and check that teeVM derived a given map of nonce-scoped keys for
`(vk, signing_nonce, canister_id)`. That attestation is only as good as the canister code,
the SEV-SNP subnet, the vetKD threshold key, S, and the canister's controller set (which can
upgrade the code). The attestation key identifies canister + S, not code: it survives upgrades and
a same-S reinstall reproduces it, so a bad upgrade keeps the same pin; verifiers must re-check
`module_hash` and the controller set on every release and verify that `keys` contains the schemes
they expect.
Because `DK₀` and `AS₀` derive from the single `vetKey("teevm:decryption-key", "v0")` output under
separate HKDF-SHA256 domains (`teevm/v0/decryption-key` and `teevm/v0/attestation-key`), S is still
required for both, but a compromise of that one vetKey (together with S) exposes both `DK'` and
`AS'`. Rotating S requires a reinstall and changes the pinned attestation key.

## Signer billing

The signer canister `7rqb7-fqaaa-aaaay-aafsa-cai` has no code installed and is not blackholed, so
`charge` and `settle` are not frozen. `Error` still has exactly these seven variants:
`Unauthorized`, `InvalidArgument`, `NoAccount`, `NotAccepted`, `PaymentFailed`, `NothingToClaim`,
and `PurchaseTooSmall`. A signer decodes replies with its own copy of those types. Adding a
variant makes the decode fail. Billing fails safe, and a refund that was due is not paid. A new
error needs a new method or a new type, not a new variant on this enum.

`credit_unused` is removed. The signer repo still calls it, and that repo is not changed here.
On its main branch the call sites are:

- `src/payment.rs`, `credit_unused`, which calls the ledger method `credit_unused` with
  `ChargeRequest { account, amount }`. `Receipt::refund` calls it with the full charged amount.
- `src/lib.rs`, `sign` and `fn_dsa_public_key`, which call `receipt.refund()` only when the
  result is an error. A successful credit payment drops the receipt and leaves the whole charge
  reserved.
- `tests/credits-ledger/src/lib.rs`, the test ledger's `credit_unused`.

The next signer build should settle a successful credit payment with `used` equal to the charged
amount, and settle a failed one with `used` equal to zero. The signer falls back to the cycles
ledger through ICRC-2.

The mainnet ledger is still the pre-charger module (hash `b1691897…`). It stored no reservations,
so this upgrade does not migrate memory 6. Stop teeVM and let in-flight runs finish before this
upgrade. Later ledger upgrades keep the charger set and the reservations. Those records live in
stable memories 5 and 6, and the ledger has no upgrade hook that rewrites them.

teeVM keeps an in-flight run's cap in its heap while it waits for the ledger. Upgrading teeVM
during that call drops the cap, so `settle` is not sent. Stop teeVM before upgrading it.

## Limits

The main limits come from the platform. Ingress messages are limited to 2 MiB, which bounds
compressed module size and input size; gzipped modules may decompress up to 10 MiB. A single
message is limited to 40 billion instructions. That bounds each execution after an await.
`public_keys` does key derivation and attestation signing in the execution after `raw_rand`.
A `run` that does not draw `raw_rand` does decryption, guest work, key derivation, and signing
in the execution after `charge`. A hedged `run` splits guest work and signing around `raw_rand`
and prices the sum. The reservation is still one execution. vetKD calls cost cycles. fn-dsa 0.4.0 is
not FIPS 206. IMPLEMENTATION.md has the details.
