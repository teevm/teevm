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
  the same canister every time, so an upgrade loses nothing. The decryption key is cached on the
  heap for the life of the process, including while the guest runs. It derives every HPKE input
  key and encrypts the stored signing secrets. Signing keys are not derived from it. Each comes
  from its own vetKD result, and this key only seals it for stable memory. So a leak of this key,
  with no code execution, exposes: (a) the private inputs of any (VK, nonce) whose ciphertext the
  attacker has seen, past or future; and (b) the signing secrets of any module whose sealed blob
  is also readable. The running module's blob is on the heap during the run. Code execution
  inside the canister gets everything: it can read stable memory, request any vetKD derivation
  for this canister, and call the ledger as teeVM. Unsealing signing keys only after the guest
  commits keeps plaintext secrets out of memory during the run, which helps against partial or
  windowed leaks. It does not protect against a guest escape. The structural fix is a guest
  canister that holds no keys
  ([issue #27](https://github.com/teevm/teevm/issues/27), "Run the guest in a canister that holds no keys", not part of this build).

- **Signing keys** come from separate vetKeys, one per derivation path
  `v0/<wasm_hash>/<scheme>`. `<scheme>` is the `SignatureScheme` variant name in
  lowercase with `-` for `_`: `ecdsa-secp256k1`, `schnorr-secp256k1`, `ed25519`, or
  `falcon-1024`. vetKD only produces BLS-based key material, so the canister turns each vetKey
  into a seed and generates the scheme's key pair from it. `deploy` derives every scheme's
  key, stores the secret encrypted under the decryption key, and stores the public key in the
  clear. `run` signs with that stored key.
- **Input keys** are HPKE key pairs derived from the decryption key, the VK, and the nonce. They
  do not depend on the caller, and they are never stored. `prepare` returns the public half, and
  `run` recomputes the private half, decrypts, and drops it before the guest starts. The HPKE
  `info` also binds the caller's principal, so a ciphertext opens only for that principal.

## Flows

No paid method reads the caller's balance. `charge` is the only gate: before the work for
`deploy`, `prepare`, and `public_keys`, and before decrypting and compiling for `run`. Every `charge`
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
client encrypt its input before the module lands. The key is the same for every caller. The
client seals with its own principal in the HPKE `info`, and `run` opens with the caller's
principal, so the principal that seals must be the principal that runs. The binding is the
immediate caller of `run`. A shared proxy or wallet canister is that caller for every user
behind it, so those users can submit each other's ciphertexts. Seal to the principal that
actually calls `run`.

**run(VK, nonce, encrypted input, public input?, schemes) → output, signatures.**

`schemes` is a list of at least one scheme. The signatures in the result follow it: one signature
per entry, over the same statement. Each scheme may appear only once.

1. A scheme this build does not define fails while the request is decoded, before the guest
   starts, and the caller is not charged. An empty list is `InvalidArgument` (`schemes must name
   at least one`) before the guest starts, and the caller is not charged. A repeated scheme is
   `InvalidArgument` (`scheme <path> is repeated`) before the guest starts, and the caller is not
   charged. A list whose signatures cannot sit beside a full stdout under the 2 MiB response limit
   is `InvalidArgument`, and it is not charged either.
   Otherwise load the module. A requested signing-key slot that is missing returns `NotReady` or
   `KeyDerivationFailed` and does not start the guest. The secret stays sealed. A public input
   arrives as hex and is decoded to bytes at the boundary; non-lowercase hex is rejected as
   `InvalidArgument` (`public_input must be lowercase hex`) before the charge, tying the guest's
   `argv[1]` text to the signed bytes.
2. Two paid calls from the same caller may overlap. Do not read the balance, and do not probe
   for `credit_unused`. Stop teeVM and wait until no run is in flight before upgrading the ledger, then
   upgrade teeVM. The previous teeVM charges after the guest, so it must not call this debit while
   it is still live. Charge the maximum run price before
   decrypting the private input or compiling the module. The price is $10.10, the $0.10 base plus the
   instruction term for 40 billion instructions, which is the most `performance_counter(0)` can
   show after the guest. There is no separate balance check and no separate $5 minimum. The charge
   is `charge`: the ledger
   accepts it when the balance after it is zero or above, including a balance of zero, and refuses
   it when the result would be negative. A refusal writes nothing and does not decrypt the input
   or compile the module.
   The charge is an await, so that counter then counts the execution that decrypts the input,
   loads, and runs the guest.
   `deploy` and `run` return that price as a `u64`. The product of the numerator and the instruction
   count is computed in 128 bits first. If that price does not fit in a
   64-bit balance, refuse the run with no charge and do not start the guest. The ledger checks that
   again where it converts the amount from `Nat` to `i64`. Do not decrypt or start the
   guest unless the charge succeeds.
   After the charge succeeds, open the ciphertext once for this caller. Charging before decrypting
   stops callers from forcing free HPKE work at teeVM's cost, and because the decrypt runs after
   the charge await and the guest context is dropped before the `credit_unused` await, no
   plaintext lives across any await (an await checkpoints the Wasm heap, including live
   `Zeroizing` buffers). If the ciphertext does not decrypt (including one sealed for a different
   principal), read `performance_counter(0)`, credit back the unused part of the reservation via
   `credit_unused`, and return `DecryptionFailed`; the caller pays the base fee plus the
   instructions used, not the full reservation. Otherwise pass the `Zeroizing` plaintext buffer to
   the guest; the host copy is wiped when the guest context is dropped, while the copy `fd_read`
   writes into Wasmi linear memory is not wiped (Wasmi does not zero that memory when the store is
   dropped). The HPKE private key is dropped before the guest starts. Run `_start` with the
   private input on stdin and the public
   input (still hex) as the only argument. The subnet instruction limit bounds the guest. If the
   guest returns, read `performance_counter(0)` and credit back the reservation above
   the price of that count. A credit that fails leaves the reservation charged, and the run still
   returns its result. If the guest hits the instruction limit or the message traps or panics, that
   read never happens, so there is no credit. A decryption failure, a non-zero exit, a Wasm trap,
   or oversized output fails the run after the count is read, and the caller pays for the
   instructions used.
3. If a public input was given, check that stdout equals its decoded bytes exactly. A mismatch
   returns before any signing key is unsealed.
4. Unseal each requested signing key, sign the statement below for each scheme, in request
   order, and drop the secrets. A guest that traps, exits non-zero, or writes too much is
   rejected before any signing key is unsealed. A stored secret that does not unseal fails here,
   after the guest and after the charge. Return the output and the signatures.

The same principal may submit a ciphertext again. teeVM does not record nonces and does not
expire keys: a consumed-nonce table would grow with every run, and dropping old entries would
make those ciphertexts replayable again. The guest is a function of the module and the inputs,
so the second run prints the same stdout and produces the same signatures. Another principal
cannot use that ciphertext. Their `run` opens with their own principal, and the HPKE `info` does
not match.

## Signatures

Every scheme signs the same 32-byte message `m`. A verifier rebuilds it from the VK, the scheme,
the public input, and the stdout. The nonce is not a field. It only selects the HPKE key, it is
not a guest input, and a replay presents the same nonce, so putting it in `m` would not stop
replay. It would also make a verifier depend on a value `run` does not return.

`H` is SHA-256. Lengths are 4-byte big-endian.

```text
public_input_bytes = 0x00                              if no public input was passed
                   = 0x01 || public_input              if one was passed (decoded bytes)

m = H(
    u32be(len) || "teevm/v0/sig" ||
    u32be(len) || scheme_id ||
    u32be(len) || VK ||
    u32be(32)  || H(public_input_bytes) ||
    u32be(32)  || H(stdout)
)
```

`scheme_id` is the path segment: `ecdsa-secp256k1`, `schnorr-secp256k1`, `ed25519`, or
`falcon-1024`. The public-input field is the decoded public-input bytes with a leading presence
byte, not the hex text. At the `run` boundary, `public_input` arrives as hex and is decoded into
those bytes; non-lowercase hex is rejected before the charge. That canonical lowercase-hex check
ties the guest's `argv[1]` text to the signed bytes; it no longer protects `m` itself, because
`AB` and `ab` would hash the same. A verifier hashes the decoded bytes and must check the
`0x00`/`0x01` presence tag, because `(None, S)` and `(Some(S), S)` are different statements.
Absent and empty (`""`, zero bytes) also differ: `0x00` against `0x01`.

What each scheme does with `m`:

| Scheme | Signed bytes | How to check |
| --- | --- | --- |
| ECDSA secp256k1 | SHA-256(`m`), RFC 6979, low-S | Pass `m` to a SHA-256 ECDSA verify. Do not hash `m` first unless the API takes a raw digest. |
| BIP-340 | `m` itself, the 32-byte message | `verify_raw(m)`. Do not hash `m` again. |
| Ed25519 | `m` itself, pure Ed25519 | Verify `m`, not Ed25519ph. |
| Falcon-1024 | `m`, raw, context `teevm/v0/sig` | FN-DSA raw (`HASH_ID_RAW`) with that non-empty context. |

The context is the 12 bytes `teevm/v0/sig`, the same domain string, not the length-prefixed field
inside `m`. Signing keys are unchanged: their derivation paths stay `v0/...`. Only the signed
message changed. A signature from an older build does not verify under this `m`.

## Storage

Stable memory holds two structures:

- **Modules:** a map from VK to a versioned enum, encoded as CBOR. Today the only variant is
  `V0`: the Wasm bytes plus one slot per signature scheme. A slot holds the public key and the
  encrypted secret key. `deploy` writes every slot once, and a stored slot never changes. An upgrade
  fills slots that an older canister left empty.
- **Config:** the vetKD key name chosen at install.

Used nonces are not stored. See the note under `run` for why the same caller may replay a
ciphertext, and why another caller cannot.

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
