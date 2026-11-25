# teeVM

teeVM is an Internet Computer canister that runs a program on private input and signs what the
program prints. Run on a confidential (TEE-backed) ICP subnet, it behaves like an emulated zkVM.
You don't get a zero-knowledge proof. You get a signature from a key that exists only inside the
canister and belongs to one exact Wasm module. Anyone holding that module's public key can check
that an output came from that module, without ever seeing the private input.

## How it works

Programs are ordinary command-line programs compiled to WASI preview 1 (`wasm32-wasip1`).

1. **Deploy** the program. teeVM checks that it is a valid WASI command module, stores it, and
   creates a signing key for every supported algorithm. The module's BLAKE3 hash is its **VK**.
   Deploy returns the VK and each algorithm's public key. `public_key` returns one of those keys
   again, and fails if that module is not deployed.
2. **Prepare** a run: send the VK and a fresh 256-bit nonce, and get back an encryption key for
   the private input. This works before the module is deployed, so you can encrypt early.
3. **Run** the program. teeVM decrypts the private input inside the canister and runs the program:

   | The program sees | Comes from |
   | --- | --- |
   | stdin | the decrypted private input |
   | its only argument | the optional public input, as hex |
   | stdout | becomes the **committed output** |
   | every clock | always 0; time never advances |

   If you pass a public input, the program's stdout must equal its decoded bytes, or the run fails.
   teeVM returns the committed output and a signature over it. You pick the signature algorithm
   per run, and verify the signature with the public key from deploy. You also declare how much
   fuel the program may use, and the reply says how much it used.

Signing keys are created when the module is deployed, then kept encrypted. The same module always
signs with the same keys, and a different module can never sign with them. `run` does not create
keys.

[`guests/sha256-preimage`](guests/sha256-preimage/src/main.rs) is a complete example. It reads a
secret on stdin and prints its SHA-256. Running it with the hash as public input yields a
signature that proves knowledge of the preimage without revealing it.

## Paying

Every operation is paid in USDC through [x402](https://www.x402.org/): call the HTTP gateway in
[`gateway/`](gateway/), get a `402 Payment Required` with the price, sign a USDC authorization,
and retry. The canister accepts paid calls only from its gateways. Payment runs on Base Sepolia
only for now.

| Operation | Price |
| --- | --- |
| deploy | $0.70 + $1.00 per MB (10⁶ bytes) of Wasm, with 100 days of storage |
| prepare, public key | $0.01 each, adding a day of storage |
| run | $0.10 + $0.01 per million fuel declared, at most $3.10 |
| extend storage | $0.01 per day, up to 730 days ahead |

An expired module is refused, without charge, until its storage is renewed, and is deleted 30
days after it expires. `module_status` tells you when, for free.
[docs/design/x402-billing.md](docs/design/x402-billing.md) has the details.

## Signature algorithms

| `SignatureAlgorithm` | Algorithm | Public key | Signature |
| --- | --- | --- | --- |
| `Ecdsa_Secp256k1` | ECDSA secp256k1 | 33 bytes | 64 bytes |
| `Schnorr_Secp256k1` | Schnorr BIP-340 secp256k1 | 32 bytes | 64 bytes |
| `Ed25519` | Ed25519 | 32 bytes | 64 bytes |
| `Falcon_1024` | Falcon-1024 (FN-DSA) | 1793 bytes | 1280 bytes |

## What you are trusting

teeVM is only as confidential as the subnet it runs on. Keys come from ICP's
[vetKeys](https://internetcomputer.org/docs/building-apps/network-features/vetkeys/introduction),
but the canister decrypts them in its own memory to sign. Private inputs and keys therefore
stay private only if the subnet's nodes keep canister memory sealed in trusted execution
environments. On an ordinary subnet, a node operator could read them. You also trust the canister
code, since a signature attests "this code produced this output", not a mathematical proof. Over
HTTP, you also trust the x402 gateway to pass the canister's keys on unchanged, until its replies
carry the IC's certificate.

## Quick start

You need Rust (the pinned toolchain in `rust-toolchain.toml` installs itself) and the
[`icp` CLI](https://github.com/dfinity/icp-cli).

```bash
./scripts/test.sh                 # unit tests and end-to-end tests on PocketIC with real vetKD
icp network start -d && icp deploy  # local deployment with the test vetKD key
icp deploy -e production          # mainnet, with the production vetKD key

# The gateway, against the local canister and an in-memory facilitator
TEEVM_CANISTER_ID=<canister id> TEEVM_PAY_TO=<0x address> TEEVM_FACILITATOR=mock \
  cargo run -p teevm-gateway
```

The gateway prints its principal; a controller adds it with the canister's `set_gateways`. The
canister interface is in [`src/teevm/teevm.did`](src/teevm/teevm.did).

## Learn more

- [DESIGN.md](DESIGN.md): how the pieces fit together, the key hierarchy, and the trust model.
- [IMPLEMENTATION.md](IMPLEMENTATION.md): the decisions that are not obvious from the code,
  including platform limits for vetKeys and Falcon.
- [docs/design/x402-billing.md](docs/design/x402-billing.md): prices, x402 payment through the
  gateway, storage leases, and the trust each part needs.

This is an early iteration. Payment works only on Base Sepolia, and the gateway keeps its
settlement records in memory. See the limits in IMPLEMENTATION.md before relying on it.
