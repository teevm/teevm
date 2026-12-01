# teeVM design

## Goal

Give a caller a signed statement of the form "module M, given some private input and public input
P, printed output O", which anyone can check against M's public key. The statement must be:

- **Bound to the module.** Each Wasm module gets its own keys. Two modules never share a key, and
  the same module keeps its keys across calls and canister upgrades.
- **Private.** The private input travels encrypted and is decrypted only inside the canister.
- **Verifiable with standard tools.** Signatures use ECDSA secp256k1, BIP-340 Schnorr, Ed25519, or
  Falcon-1024. A run names one or more schemes and signs its stdout once for each.

Each call is charged to the caller's identity in USD credits, which callers buy with USDC or USDT
on Ethereum.

Non-goals for this iteration: other payment assets, a price oracle, refunds and automatic sweeps of
purchased tokens, removing modules, filesystem or network access for guests, and zero-knowledge
proofs. A run does credit back the unused part of its reservation; that is not a refund of a
purchase.

## Parts

```
             deploy / prepare / public_keys / run (Candid)
  client ───────────────────────────────────▶ ┌──────────── teeVM canister ────────────┐
                                              │  API layer        lib.rs, api.rs        │
                                              │  Billing          billing.rs            │
                                              │  Guest runtime    Wasmi + WASI preview 1│
                                              │  Key material     secrets.rs, signing.rs│
                                              │  Stable storage   modules + sealed keys │
                                              └──────┬───────────────────────┬──────────┘
                                                     │ charge                │ vetkd_derive_key
                                                     ▼                       ▼
                                          ledger canister          ICP management canister
                                          (USD credits)            (vetKD)
```

- **API layer.** Four paid update methods: `deploy`, `prepare`, `public_keys`, and `run`. Their
  prices are constants in the build, and the `prices` query returns them.
- **Billing.** Each paid call is charged to the caller's principal through a separate ledger
  canister. `deploy`, `prepare`, and `public_keys` are charged in one ledger call that checks the
  balance and debits it together. `run` debits the maximum run price before compiling the module,
  and after the guest returns credits back whatever that price did not use. That debit is refused
  when it would leave the balance below zero: nothing is written and the guest does not start.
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
- **Key material.** Every key comes from vetKD, the ICP service that derives secret keys for
  a canister from a subnet-held master key.
- **Stable storage.** Deployed modules and their encrypted signing keys. This is the source of
  truth and survives upgrades.

## Keys

```
vetKD master key (subnet)
├─ vetKey("teevm:decryption-key", "v0")  ──▶  canister decryption key   (heap only)
│     ├─ input key pair for (VK, nonce)       prepare / run
│     ├─ at-rest key                          encrypts signing keys in stable memory
│     └─ guest randomness seed for (VK, private input, public input)
└─ vetKey("teevm:signing-key", "v0/<VK hex>/<scheme>")  ──▶  one signing key per module and scheme
```

- The **canister decryption key** is fetched from vetKD right after install or upgrade and held
  only in memory. It is never logged or written to stable memory. vetKD returns the same key for
  the same canister every time, so an upgrade loses nothing.
- **Signing keys** come from separate vetKeys, one per derivation path
  `v0/<wasm_hash>/<scheme>`. `<scheme>` is the `SignatureScheme` variant name in
  lowercase with `-` for `_`: `ecdsa-secp256k1`, `schnorr-secp256k1`, `ed25519`, or
  `falcon-1024`. vetKD only produces BLS-based key material, so the canister turns each vetKey
  into a seed and generates the scheme's key pair from it. `deploy` derives every scheme's
  key, stores the secret encrypted under the decryption key, and stores the public key in the
  clear. `run` signs with that stored key.
- **Input keys** are HPKE key pairs derived from the decryption key, the VK, and the nonce. They
  are never stored. `prepare` returns the public half, and `run` recomputes the private half.

## Flows

No paid method reads the caller's balance. `charge` is the only gate: before the work for
`deploy`, `prepare`, and `public_keys`, and before the compile for `run`. Every `charge`
is refused when it would leave the balance below zero, and then nothing is written. A charge that
leaves zero still proceeds. A pointless claim can still leave the balance below zero. A run's price is
the base plus the instructions the call has executed when the guest returns, and the charge taken
first is the most that count can be. The difference is credited back.
IMPLEMENTATION.md lists what is checked before the charge.

**deploy(wasm) → VK, public keys.** Charge the deploy price, then validate that the bytes are a WASI
preview 1 command module: valid Wasm, only WASI imports with correct signatures, and `_start` and
`memory` exports. An invalid module stays charged and is not stored. Hash a valid module with
BLAKE3 and store it under the hash. Derive a signing key for every scheme and return the VK
with each public key. Deploying the same bytes again returns the same VK and keys, and is charged
once.

**public_keys(VK, schemes) → public keys.**

`schemes` is a list of at least one scheme. The public keys in the result follow it: one stored
public key per entry. Each scheme may appear only once.

A scheme this build does not define fails while the request is decoded, and the caller is not
charged. An empty list is `InvalidArgument` (`schemes must name at least one`) before any signing
key is read, and the caller is not charged. A repeated scheme is `InvalidArgument` (`scheme <path>
is repeated`, where `<path>` is `ecdsa-secp256k1`, `schnorr-secp256k1`, `ed25519`, or
`falcon-1024`) before any signing key is read, and the caller is not charged. Otherwise load the
module. If no module is stored under the VK, return an error. If an upgrade is still filling a
requested slot an older canister left empty, return `NotReady`. Then charge $0.01 once and return
the keys in request order. The price is the call: several schemes cost the same as one.

**prepare(VK, nonce) → encryption key.** Derive the input key pair and return the public key. If
no module is stored under the VK, return an error that still carries the key. That lets a
client encrypt its input before the module lands.

**run(VK, nonce, encrypted input, public input?, schemes) → output, signatures.**

`schemes` is a list of at least one scheme. The signatures in the result follow it: one signature
per entry, over the same stdout. Each scheme may appear only once.

1. A scheme this build does not define fails while the request is decoded, before the guest
   starts, and the caller is not charged. An empty list is `InvalidArgument` (`schemes must name
   at least one`) before the guest starts, and the caller is not charged. A repeated scheme is
   `InvalidArgument` (`scheme <path> is repeated`) before the guest starts, and the caller is not
   charged. A list whose signatures cannot sit beside a full stdout under the 2 MiB response limit
   is `InvalidArgument`, and it is not charged either.
   Otherwise load the module and open each requested signing key. A missing or unreadable key
   returns `NotReady` or `KeyDerivationFailed` and does not start the guest. Then decrypt the
   private input with the key pair for (VK, nonce).
2. Two paid calls from the same caller may overlap. Do not read the balance, and do not probe
   for `credit_unused`. Stop teeVM and wait until no run is in flight before upgrading the ledger, then
   upgrade teeVM. The previous teeVM charges after the guest, so it must not call this debit while
   it is still live. Charge the maximum run price before
   compiling the module. The price is $10.10, the $0.10 base plus the
   instruction term for 40 billion instructions, which is the most `performance_counter(0)` can
   show after the guest. There is no separate balance check and no separate $5 minimum. The charge
   is `charge`: the ledger
   accepts it when the balance after it is zero or above, including a balance of zero, and refuses
   it when the result would be negative. A refusal writes nothing and does not compile the module.
   The charge is an await, so that counter then counts the execution that loads and runs the guest.
   `deploy` and `run` return that price as a `u64`. The product of the numerator and the instruction
   count is computed in 128 bits first. If that price does not fit in a
   64-bit balance, refuse the run with no charge and do not start the guest. The ledger checks that
   again where it converts the amount from `Nat` to `i64`. Do not start the
   guest unless the charge succeeds. Run `_start` with the private input on stdin and the public
   input (still hex) as the only argument. The subnet instruction limit bounds the guest. If the
   guest returns, read `performance_counter(0)` and credit back the reservation above
   the price of that count. A credit that fails leaves the reservation charged, and the run still
   returns its result. If the guest hits the instruction limit or the message traps or panics, that
   read never happens, so there is no credit. A non-zero exit, a Wasm trap, or oversized output
   fails the run after the count is read, and the caller pays for the instructions used.
3. If a public input was given, check that stdout equals its decoded bytes exactly.
4. Sign stdout for each requested scheme, in that order. Return the output and the signatures.

## Storage

Stable memory holds two structures:

- **Modules:** a map from VK to a versioned enum, encoded as CBOR. Today the only variant is
  `V0`: the Wasm bytes plus one slot per signature scheme. A slot holds the public key and the
  encrypted secret key. `deploy` writes every slot once, and a stored slot never changes. An upgrade
  fills slots that an older canister left empty.
- **Config:** the vetKD key name chosen at install.

New layouts are added as new enum variants, so old entries keep decoding. The ledger canister
keeps its own stable memory: one balance per principal, the payment configuration, and every deposit
it has credited.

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
pays for a run learns how many instructions the call had executed when the guest returned, so a
guest whose running time depends on its private input reveals that much to the payer. Only the
account, the ledger's controllers, and teeVM
can read a balance. teeVM trusts the ledger to charge correctly, and the ledger trusts teeVM to
charge only for calls it serves. When it sells credits, the ledger also trusts the Ethereum RPC
endpoint it is configured with, and takes USDC and USDT at $1.00. The ledger's controllers can
withdraw every deposited token to any address.

Consensus stops a minority of replicas from changing a run's result. A leaked signing key would
let anyone sign anything, though, so the signatures' integrity also rests on the TEEs.

## Limits

The main limits come from the platform. Ingress messages are limited to 2 MiB, which bounds
module and input size. A single message is limited to 40 billion instructions, which bounds guest
work and is what a run's price is measured in. vetKD calls cost cycles. FN-DSA is not yet a final
standard. IMPLEMENTATION.md has the
details.
