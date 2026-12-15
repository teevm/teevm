# teeVM

teeVM is an Internet Computer canister that runs WASI preview 1 (`wasm32-wasip1`) programs on
encrypted private input and signs what the program writes to stdout. On a confidential (TEE-backed)
ICP subnet, anyone holding a program's public key can verify that the program produced an output
without seeing the private input.

## What teeVM provides

- **Immutable and updatable programs.** Deploy a fixed Wasm module identified by its BLAKE3 hash, or
  a developer-signed updatable module identified by the developer's verifying key.
- **Four signature schemes.** Sign program stdout with ECDSA secp256k1, BIP-340 Schnorr, Ed25519, or
  `fn-dsa-1024-v0-4-0` (a pre-1.0 FN-DSA draft).
- **Encrypted private input.** Clients seal private input to a canister-derived hybrid post-quantum
  HPKE key bound to the caller principal and module VK.
- **Attested public keys.** `public_keys` returns nonce-scoped module public keys signed by a
  canister-wide attestation key certified in IC state.
- **USD credit billing.** A companion ledger canister tracks per-principal USD balances funded with
  USDC or USDT on Ethereum or granted by a ledger controller.

## Quick start

Install Rust (the pinned toolchain in `rust-toolchain.toml` installs automatically) and the
[`icp` CLI](https://github.com/dfinity/icp-cli).

```bash
./scripts/test.sh
icp network start -d && icp deploy
icp canister call ledger grant "(record { account = principal \"$(icp identity principal)\"; amount = 1_100_000_000 })"
```

After a fresh `icp deploy`, provision the operator hedge secret `S` before calling paid methods
(see [Provisioning S](IMPLEMENTATION.md#provisioning-s)).

## Documentation and interfaces

- [DESIGN.md](DESIGN.md) covers the building blocks, key hierarchy, call flows, and trust model.
- [IMPLEMENTATION.md](IMPLEMENTATION.md) covers wire formats, cryptographic parameters, billing
  mechanics, stable memory layouts, and operational procedures.
- [`src/teevm/teevm.did`](src/teevm/teevm.did) and [`src/ledger/ledger.did`](src/ledger/ledger.did)
  define the Candid canister interfaces.
- [`guests/sha256-preimage`](guests/sha256-preimage/src/main.rs) is an example WASI guest program.
