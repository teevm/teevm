# teeVM design

## Parts

```
             deploy / prepare / public_keys / run (Candid)
  client ───────────────────────────────────▶ ┌──────────── teeVM canister ────────────┐
                                              │  API layer        lib.rs, api.rs        │
                                              │  Billing          billing.rs            │
                                              │  Guest runtime    Program canisters     │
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

- **API layer.** Four update methods for callers (`deploy`, `prepare`, `public_keys`, and `run`,
  with `prepare` folded into `run` at a default price of `$0.00`). Their active prices live in
  stable memory, are returned by the `prices` query, and can be updated by controllers via
  `set_prices`. One free public certified query, `attestation_key`, returns the canister-wide
  Falcon-1024 verifying key and its IC state-tree certificate. Three free update methods,
  `provisioning_key`, `provision`, and `hedge_status`, take the operator's hedge secret S. Only
  controllers can call them. One free uncertified query, `module_metadata`, reports whether a
  deployed VK is immutable or updatable and returns the stored developer signature record for an
  updatable module.
- **Billing.** Paid methods charge the authenticated caller's principal through the separate ledger
  canister before doing paid work (skipping the ledger when a method's configured price is `0`,
  such as default `prepare`). `deploy` reserves `deploy_base + byte_fee` and settles spent on
  success or caller-caused rejection, refunding the full reservation on platform-side install/create
  failures. Variable-cost methods (`public_keys` and `run`) reserve their cap up front and settle
  back to actual usage. The ledger holds one USD balance per principal, accepts charges from teeVM
  and controller-authorized charger canisters, tracks open reservations per `(charger, account)`,
  credits verified Ethereum USDC and USDT deposits, and lets controllers grant credits or withdraw
  deposited tokens.
- **Guest runtime.** Each deployed WASI preview 1 module is transformed with a WASI shim and
  installed in a dedicated program canister on teeVM's confidential subnet (see
  `docs/guest-program-canisters.md`). The shim provides stdin, stdout, fixed `argv`, zero-frozen
  clocks, and deterministic seeded randomness so every replica computes identical output, while
  holding no keys.
- **Key material.** Every canister key combines an ICP vetKD secret with the operator's 32-byte
  hedge secret `S`.
- **Stable storage.** Persists deployed modules, their sealed signing seeds, `S`, the canister
  attestation key, and controller-configured prices across upgrades.

## Keys

```
S = operator's 32-byte hedge secret in stable memory

vetKD master key (subnet)
├─ canister decryption vetKey (fetched once per canister lifecycle)
│     ├─ DK' (combined with S, heap only)
│     │     ├─ per-(VK, prepare nonce) HPKE input key pair         prepare / run
│     │     ├─ at-rest key                                         seals SS' and attestation sk
│     │     └─ guest PRNG seed for (VK, private input)             run
│     └─ AS' (combined with S, zeroized once sealed)
│           └─ canister-wide Falcon-1024 attestation key pair      attestation_key / public_keys
└─ per-module signing vetKey (fetched once per VK at deploy)
      └─ SS' (combined with S, stored sealed under DK')
            └─ SK (mixed locally with signing_nonce and scheme)    public_keys / run
```

- **Hedge secret `S` and readiness.** `S` is generated offline by the operator and provisioned once
  over HPKE to a heap-only provisioning key pair. Paid calls require both `DK₀` and `S` (except
  updating an existing updatable module, which keeps its stored seed). `attestation_key` requires
  `S` and a stored attestation key, so after an upgrade it serves the certified key before `DK₀`
  finishes fetching. Reinstalling with the same `S` reproduces all keys, while rotating `S`
  requires a reinstall and produces new keys.
- **Canister decryption key `DK'`.** Held only on the heap of teeVM, never in program canisters. It
  derives input HPKE keys on demand, seals each module's signing seed and the attestation secret
  key for stable memory, and seeds guest randomness. Unsealing a module's signing seed only after
  guest execution commits also keeps plaintext signing secrets off teeVM's heap while the guest
  runs.
- **Module signing keys.** `deploy` derives one hedged signing seed `SS'` per module VK via vetKD and
  stores it sealed under `DK'`. `public_keys` and `run` unseal `SS'` locally and mix a caller's
  32-byte `signing_nonce` and scheme identifier to derive each scheme key pair. Any caller can use
  any `signing_nonce`, because a signature attests that this module produced this stdout rather than
  who requested the run.
- **Input encryption keys.** `prepare` derives a hybrid HPKE public key from `DK'`, the module VK,
  and a caller-chosen prepare `nonce`. `run` recomputes the private key, binds decryption to the
  immediate caller principal, decrypts the private input, and drops the key before starting the
  guest.

## Flows

**`deploy(wasm, vk, signed)` and `module_metadata(vk)`.** One method deploys an immutable module
(`signed` null), deploys a new developer-signed updatable module (`signed` set with no module at
`vk`), or updates an existing updatable module (`signed` set on an existing updatable `vk`).
`deploy` charges through the ledger, decompresses gzipped input when present, and validates that the
Wasm is a WASI preview 1 command module. For an immutable module, `vk` is the BLAKE3 hash of the
decompressed Wasm. For an updatable module, `vk` is bound to the developer's scheme and verifying
key, and `deploy` verifies the developer's signature. A null `previous_hash` means that signature
covers the version and the program hash. A replacement also covers the previous program hash, and
omitting it is rejected. On the first deploy for a `vk`, `deploy` derives and seals `SS'`
once via vetKD and stores the module. Updating an updatable module requires a `version` that is not
lower than the stored version, under the same immutable `(signature_scheme, public_key)`, and the
hash of the Wasm stored at that VK. An equal version replaces the Wasm and the signature record and
keeps `SS'`, input keys, and stdout signing keys. The README states the signature format, including
why a null previous hash and a present one cover different bytes, and why `run` does not pin an
updatable build. Deploying version `0xffffffff`
freezes the module. A frozen module rejects every later replacement, including a new deploy of that
version (an exact repeat of the stored signed deploy remains idempotent). `deploy` returns `vk`. `module_metadata(vk)` is an uncertified query that returns
`Immutable` or `Updatable { version, signature_scheme, public_key, previous_hash, signature }`.

**`attestation_key()`.** Returns the canister-wide Falcon-1024 verifying key and its IC state-tree
certificate as an uncharged query. Verifiers authenticate the certificate against the IC root key
and check the canister's `module_hash` and controllers before pinning the verifying key.

**`public_keys(vk, signing_nonce, schemes)`.** Validates arguments and module presence, reserves the
maximum instruction price on the ledger, draws one consensus `raw_rand`, derives the requested
nonce-scoped public keys locally from `SS'`, signs the canonical key list with the canister's
attestation key, settles the reservation down to actual instructions used, and returns
`{ keys, attestation }`.

**`prepare(vk, nonce)`.** Requires an authenticated caller, charges `prices.prepare` when non-zero
(default `$0.00`, skipping the ledger), and returns the hybrid HPKE public key for `(vk, nonce)`.
When no module is stored at `vk`, `prepare` returns `ModuleNotFound` together with the encryption
key so clients can seal input before deployment.

**`run(vk, nonce, encrypted_input, schemes, signing_nonce, committed?)`.** Validates arguments and
checks that the module exists with a deployed program canister, then reserves `prices.run_reservation`
(default `$1.00`) on the ledger. After the reservation succeeds, `run` decrypts the private input for
the immediate caller and calls `exec` on the module's program canister. If decryption fails, `run`
settles `prices.run_base` (`$0.10`, clamped to the reservation) for spam deterrence and returns
`DecryptionFailed`. If the program canister call is rejected (from a trap or the subnet instruction
limit), `run` infers burned guest instructions from the program canister's cycle delta, replenishes
the program canister's spent cycles, settles `prices.run(inferred).min(reserved)`, and returns
`GuestFailed` (or settles `used = 0` and tops up one run on a `SysTransient` reject where the guest
never ran). When `exec` returns, `run` checks exit status, stdout length, and `committed` before
touching `SS'`. For requests including a hedged scheme (`Schnorr_Secp256k1` or
`Fn_Dsa_1024_V0_4_0`), `run` draws one consensus `raw_rand`. `run` then unseals `SS'`, derives the
requested `(signing_nonce, scheme)` keys locally, signs raw stdout, drops all secrets, settles the
reservation against the guest instructions reported by `exec` (capped at `reserved`), and returns
`{ committed, signatures }`.

## Signatures

BIP-340, Ed25519, and `fn-dsa-1024-v0-4-0` sign the guest's raw stdout and attest that module `VK`
emitted those bytes. ECDSA secp256k1 signs raw stdout as a 32-byte prehash and requires the caller
to pass `committed` in the request. An ECDSA signature attests that teeVM ran module `VK` and that
its stdout matched `committed`, a 32-byte digest the verifier computed itself (such as a Bitcoin
SegWit v0 sighash). When `committed` is provided for any scheme, `run` requires stdout to equal
`committed` before signing.

### Guest rules

- **The program is the policy.** A guest signs whatever it prints under `(VK, scheme, signing_nonce)`
  for any caller who supplies input.
- **Commit to every input.** The printed output must bind every input the guest depends on, and all
  policy checks (such as amounts and destinations) must run over the exact data being hashed.
- **Hardcode the sighash type.** Fix the sighash type inside the guest so callers cannot select
  `ANYONECANPAY|NONE`.
- **Pass the public key `P` as input.** A guest's public key depends on its VK and `signing_nonce`,
  so it cannot embed `P`.
- **Use Taproot script path with a NUMS internal key.** Place the BIP-340 key in a tapscript leaf
  with a provably unspendable NUMS internal key (such as BIP-341 `lift_x(0x50929b74...3ac0)`).
- **Version semantic changes with `v1/` labels.** Because raw signatures over a message verify in
  any protocol signing the same bytes, changing signed semantics requires new derivation labels.
- **Lock no funds to `guests/sha256-preimage`.** Because it prints `SHA-256(stdin)` for arbitrary
  input, callers can feed it Bitcoin BIP-143 or BIP-341/342 sighash preimages to obtain valid
  signatures under its keys.

## Trust model

| Party | Can read inputs or keys? | Reason |
| --- | --- | --- |
| Callers and the public | No | Inputs travel encrypted to the canister, and secret keys stay inside it. |
| Node operator on a confidential subnet | No | Canister memory stays sealed in the TEE. |
| Node operator on an ordinary subnet | **Yes** | The canister decrypts vetKeys inside its own memory. |
| Canister controllers | Yes, by upgrading the code | Controllers control canister code and can read stable memory and snapshots. |

- **Subnet placement.** Mainnet teeVM, the ledger, and the signer run on ICP's public confidential
  subnet. Consensus prevents a minority of replicas from altering results, while signature
  confidentiality rests on the subnet TEEs.
- **Billing and ledger trust.** Ledger controllers can grant credits, configure authorized chargers,
  and withdraw deposited tokens. Each authorized charger can debit any account down to zero. For
  Ethereum purchases, the ledger trusts its configured RPC endpoint and values USDC and USDT at
  $1.00. The payer of a `run` observes its instruction count, so a guest with input-dependent control
  flow leaks timing through the charge.
- **Caller binding on proxies.** Private-input HPKE binds the immediate caller principal of `run`.
  Users sharing a proxy or wallet canister share that caller principal and can submit each other's
  ciphertexts.
- **Hedge secret `S`.** vetKeys come from a subnet BLS12-381 master key. Mixing `S` into every key
  protects against an offline passive discrete-log break on BLS12-381. One residual risk remains.
  The ephemeral provisioning key comes from `raw_rand` (seeded by a threshold BLS VRF), so a
  BLS12-381 break that also recovers the random beacon secret and has a recorded `provision` ingress
  recovers `S`. Provisioning `S` once over hybrid post-quantum TLS narrows that exposure.
- **Signature schemes.** ECDSA, BIP-340, and Ed25519 remain elliptic-curve schemes. `fn-dsa-1024-v0-4-0`
  is post-quantum.
- **Attestation key scope.** The canister attestation key identifies `(canister_id, vetkd_key_name, S)`
  and survives upgrades and same-`S` reinstalls. Verifiers must verify `module_hash` and the
  controller set via certified IC state on every release before trusting attested keys.
- **Immutable versus updatable VK.** An immutable VK commits to exact Wasm checked by comparing `vk`
  against `BLAKE3(wasm)`. An updatable VK commits to one developer signing key. The developer who
  holds that key can replace the Wasm at an equal or higher version. That Wasm decrypts ciphertexts
  sealed to `vk` and signs stdout with the same keys. The README states the version rule and what a
  client should pin.

## Signer billing

The signer charges the teeVM credit ledger and nothing else. There is no cycles-ledger path, no
ICRC-2 transfer, no attached-cycles acceptance, and no refund queue. `sign` takes `scheme`,
`identifier`, and `digest`. `fn_dsa_public_key` takes an identifier blob. `InitArgs` is the credit
ledger principal and the optional origin list. That Candid interface freezes at the first install:
a later change to those argument types is not a plain upgrade.

`charge` reserves the price for `msg_caller` before Schnorr or vetKD. `settle` runs once after the
call. Success passes `used` equal to the reserved price. Failure passes `used` of 0, which credits
the reservation back. A failed `settle` leaves the reservation in place. A trap after `charge`
returns and before `settle` runs strands that reservation; nothing else clears it.

The signer canister `7rqb7-fqaaa-aaaay-aafsa-cai` is live on mainnet (`v0.3.0`, `3c84df33`, module
hash `0xbc7af66b2ff1e5dd7cc720af487954769dde754e3de9980719e18bb1790ec3b1`) with `InitArgs`, `charge`,
and `settle` in production; raising its freezing threshold from `2,592,000` seconds to
`315,360,000` seconds and blackholing are still pending. `Error` has these seven variants:
`Unauthorized`, `InvalidArgument`, `NoAccount`, `NotAccepted`, `PaymentFailed`, `NothingToClaim`,
and `PurchaseTooSmall`. The signer decodes replies with its own copy of those types. Adding a
variant makes the decode fail. A new error needs a new method or a new type, not a new variant on
this enum.

The mainnet ledger (`thdmq-qqaaa-aaaay-aae4a-cai`) runs the charger-enabled module and has
authorized `7rqb7-fqaaa-aaaay-aafsa-cai` as a charger. Ledger upgrades keep the charger set and
open reservations in stable memories 5 and 6, and the ledger has no upgrade hook that rewrites
them. Stop teeVM and let in-flight runs finish before upgrading the ledger.

teeVM keeps an in-flight run's cap in its heap while it waits for the ledger. Upgrading teeVM
during that call drops the cap, so `settle` is not sent. Stop teeVM before upgrading it. Live
mainnet `teevm`, `ledger`, and `signer` are upgraded in place (`--mode upgrade`) and never
reinstalled; only per-program canisters may be reinstalled on updatable program updates.
