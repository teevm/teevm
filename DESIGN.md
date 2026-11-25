# teeVM design

## Goal

Give a caller a signed statement of the form "module M, given some private input and public input
P, printed output O", which anyone can check against M's public key. The statement must be:

- **Bound to the module.** Each Wasm module gets its own keys. Two modules never share a key, and
  the same module keeps its keys across calls and canister upgrades.
- **Private.** The private input travels encrypted and is decrypted only inside the canister.
- **Verifiable with standard tools.** Signatures use ECDSA secp256k1, BIP-340 Schnorr, Ed25519, or
  Falcon-1024, chosen per run.

Every operation is paid in USDC through x402, and a module is stored for as long as its storage
is paid. [docs/design/x402-billing.md](docs/design/x402-billing.md) covers prices, payment, and
storage leases.

Non-goals for this iteration: paying by direct ICP canister calls, filesystem or network access
for guests, and zero-knowledge proofs.

## Parts

```
          HTTP + x402            deploy / prepare / public_key / run / extend_storage (Candid)
  client ────────────▶ x402 gateway ──────────────▶ ┌──────────── teeVM canister ────────────┐
                        │ verify, settle            │  API layer        lib.rs, api.rs        │
                        ▼                           │  Billing          billing.rs            │
                   facilitator ──▶ USDC on Base     │  Guest runtime    Wasmi + WASI preview 1│
                                                    │  Key material     secrets.rs, signing.rs│
                                                    │  Stable storage   modules, keys, leases,│
                                                    │                   payments              │
                                                    └──────────────┬──────────────────────────┘
                                                                   │ vetkd_derive_key
                                                                   ▼
                                                       ICP management canister (vetKD)
```

- **x402 gateway.** An off-chain HTTP service (`gateway/`) that quotes each request, has a
  facilitator verify the payer's USDC authorization, calls the canister under its own principal,
  and settles once the canister has charged the call.
- **API layer.** Five paid update methods: `deploy`, `prepare`, `public_key`, `run`, and
  `extend_storage`, each accepted only from a gateway. Two free queries: `module_status` and
  `payment_status`.
- **Billing.** The rate card, storage leases, and the ledger of consumed payments.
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
└─ vetKey("teevm:signing-key", "v0/<VK hex>/<algorithm>")  ──▶  one signing key per module and algorithm
```

- The **canister decryption key** is fetched from vetKD right after install or upgrade and held
  only in memory. It is never logged or written to stable memory. vetKD returns the same key for
  the same canister every time, so an upgrade loses nothing.
- **Signing keys** come from separate vetKeys, one per derivation path
  `v0/<wasm_hash>/<signing_algo>`. `<signing_algo>` is the `SignatureAlgorithm` variant name in
  lowercase with `-` for `_`: `ecdsa-secp256k1`, `schnorr-secp256k1`, `ed25519`, or
  `falcon-1024`. vetKD only produces BLS-based key material, so the canister turns each vetKey
  into a seed and generates the algorithm's key pair from it. `deploy` derives every algorithm's
  key, stores the secret encrypted under the decryption key, and stores the public key in the
  clear. `run` signs with that stored key.
- **Input keys** are HPKE key pairs derived from the decryption key, the VK, and the nonce. They
  are never stored. `prepare` returns the public half, and `run` recomputes the private half.

## Flows

Each paid flow first checks that the caller is a gateway, that the payment covers the price, and
that the payment was not used for another request. A module whose storage has expired is refused
by `public_key`, `prepare`, and `run`, without charge.

**deploy(wasm) → VK, public keys, expiry.** Validate that the bytes are a WASI preview 1 command
module: valid Wasm, only WASI imports with correct signatures, and `_start` and `memory` exports.
Hash it with BLAKE3 and store it under the hash. Derive a signing key for every algorithm and
return the VK with each public key. The deploy buys 100 days of storage. Deploying the same bytes
again returns the same VK and keys and buys 100 more days.

**public_key(VK, algorithm) → public key.** Return the public key stored for that module and
algorithm, and add a day of storage. If no module is stored under the VK, return an error. If an
upgrade is still filling a slot an older canister left empty, return `NotReady`.

**prepare(VK, nonce) → encryption key, expiry.** Derive the input key pair and return the public
key, adding a day of storage. If no module is stored under the VK yet, the expiry is null. That
lets a client encrypt its input before the module lands.

**run(VK, nonce, encrypted input, public input?, algorithm, fuel limit) → output, signature, fuel
used.**

1. Load the module, then decrypt the private input with the key pair for (VK, nonce).
2. Run `_start` with the private input on stdin and the public input (still hex) as the only
   argument, and with the fuel the caller declared and paid for. A non-zero exit, a trap, running
   out of fuel, or oversized output fails the run. From here on, the run is charged.
3. If a public input was given, check that stdout equals its decoded bytes exactly.
4. Decrypt the module's stored key for the algorithm, sign stdout, and return the output and
   signature. A slot that an upgrade is still filling yields `NotReady`.

**extend_storage(VK, days) → expiry.** Buy more days for a module that has not been deleted. An
expired module is deleted 30 days after its storage runs out; deploying it again restores the
same VK and keys.

## Storage

Stable memory holds these structures:

- **Modules:** a map from VK to a versioned enum, encoded as CBOR. Today the only variant is
  `V0`: the Wasm bytes plus one slot per signature algorithm. A slot holds the public key and the
  encrypted secret key. `deploy` writes every slot once, and a stored slot never changes. An upgrade
  fills slots that an older canister left empty.
- **Leases:** when each module's paid storage runs out, plus an index by expiry for the sweep that
  deletes expired modules.
- **Payments:** the payments the canister consumed, each bound to one request, kept for 7 days.
- **Config:** the vetKD key name chosen at install, and the gateway principals.

New layouts are added as new enum variants, so old entries keep decoding.

## Trust model

| Party | Can they read inputs or keys? | Why |
| --- | --- | --- |
| Callers and the public | No | Inputs are encrypted to the canister; keys never leave it. |
| A node operator on a confidential subnet | No | Canister memory is sealed in the TEE. |
| A node operator on an ordinary subnet | **Yes** | The canister decrypts vetKeys in its own memory. |
| The canister's controllers | Yes, by upgrading the code | A signature attests the code, so controllers must be trusted. |
| The x402 gateway | **Yes, if compromised**, for clients that take the encryption key from it | Over HTTP, keys reach the client through the gateway, and nothing yet authenticates them. See [docs/design/x402-billing.md](docs/design/x402-billing.md#keys-the-gateway-relays). |

Consensus stops a minority of replicas from changing a run's result. A leaked signing key would
let anyone sign anything, though, so the signatures' integrity also rests on the TEEs.

## Limits

The main limits come from the platform. Ingress messages are limited to 2 MiB, which bounds
module and input size. A single message is limited to 40 billion instructions, which bounds guest
work. vetKD calls cost cycles. FN-DSA is not yet a final standard. IMPLEMENTATION.md has the
details. Payment runs only on Base Sepolia for now.
