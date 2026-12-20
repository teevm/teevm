# teeVM clients

teeVM clients talk to the teeVM canister (`tacke-5iaaa-aaaay-aae4q-cai`) and credit ledger (`thdmq-qqaaa-aaaay-aae4a-cai`) over Internet Computer HTTP, seal private inputs before sending them, and verify run proofs offline against the pinned mainnet Falcon-1024 attestation key.

## Client capabilities

### Deploy immutable and updatable programs

Guest programs are WASI preview 1 command modules (`wasm32-wasip1`), up to 10 MiB decompressed, uploaded raw or gzipped.

- **Immutable programs.** The 32-byte verifying key (`vk`) is `BLAKE3(wasm)` of the uncompressed bytes. Anyone with the Wasm binary can recompute `vk` locally.
- **Updatable programs.** The `vk` is `BLAKE3(scheme_id || developer_public_key)` for one developer verifying key and signature scheme. The first deploy uses version 1 or higher and signs `BLAKE3(u32be(version) || new_hash)`. A replacement signs `BLAKE3(u32be(version) || new_hash || previous_hash)`, where `previous_hash` is `BLAKE3` of the Wasm currently stored at that `vk`. A version equal to the stored version replaces the Wasm, a lower version is rejected, and version `0xffffffff` freezes the module against later changes.

On `main`, [`teevm-core`](rust/teevm-core/README.md), [`teevm-client`](rust/teevm-client/README.md), the [Python client](python/README.md), and the [Go client](go/README.md) build and submit both immutable and developer-signed updatable deploys. [`teevm-wasi-p3`](wasi-p3/README.md) and [`teevm-cli`](cli/README.md) deploy immutable modules only, and can run and verify any already-deployed immutable or updatable `vk`.

### Run programs on private input

A sealed run fetches attested scheme public keys (`public_keys`), fetches an input encryption key (`prepare`) for `(vk, nonce)`, seals the private `stdin` to the immediate caller principal with hybrid HPKE (`MLKEM1024-P384`), invokes `run`, and verifies every requested stdout signature before returning the result.

Paid calls (`deploy`, `prepare`, `public_keys`, and `run`) require a non-anonymous identity with a credit account on the ledger. `prices` and `module_metadata` are uncertified queries.

### Default signing scheme

Every client defaults to `fn-dsa-1024-v0-4-0` (post-quantum Falcon-1024 from `fn-dsa` 0.4.0) with a default `signing_nonce` of 32 zero bytes (`00` repeated 32 times).

Clients also support requesting any non-empty subset of the four schemes:

- `fn-dsa-1024-v0-4-0` signs raw stdout of any length.
- `ed25519` signs raw stdout of any length.
- `schnorr-secp256k1` (BIP-340) signs raw stdout of any length.
- `ecdsa-secp256k1` signs a raw 32-byte non-zero prehash and requires the caller to pass the expected 32-byte stdout digest on the `run` request.

### Verify run proofs offline

Every production client build embeds the mainnet Falcon-1024 attestation verifying key (`MAINNET_ATTESTATION_KEY`, 1793 bytes) for `tacke-5iaaa-aaaay-aae4q-cai` as a compile-time constant (`PINNED_ATTESTATION_KEY`). Online calls (`public_keys` and `run`) verify canister attestations directly against that constant without calling `attestation_key()` at runtime.

Offline verification needs no network access, IC certificate, IC root key, runtime key override, or wall clock. A verifier checks three things:

1. The Falcon-1024 attestation under context `teevm/v0/public-keys` binds `(expected_vk, expected_signing_nonce, canister_id, public_keys)` to the pinned mainnet attestation key. Compute `expected_vk` independently from the known Wasm binary (`BLAKE3(wasm)`) for an immutable program, or from the trusted developer key (`BLAKE3(scheme_id || developer_public_key)`) for an updatable program.
2. Every stdout signature in the proof verifies over `committed` under its attested scheme public key, with no missing or extra schemes.
3. The verified `committed` bytes match your expected outputs and any public inputs the guest commits to stdout. Private `stdin` is never revealed or included in the proof, so any input a verifier needs to bind must be written to stdout by the guest.

Custom canisters, alternative hedge secrets, or PocketIC verify the canister's IC state-tree certificate once during export or test setup and compile a separate build with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<3586-hex-chars>`.

### Full and verify-only variants

Full (`prove`) builds include canister transport, Candid encoding, HPKE sealing, deploy builders, and IC certificate verification. Verify-only builds drop network transport, sealing, deploy builders, Candid, IC certificate, BLS12-381, CBOR checks, and wall-clock dependencies, keeping only pinned-key offline proof verification:

- **Rust.** `teevm-core` with `default-features = false, features = ["verify"]` (or `--no-default-features` for Falcon-1024 only).
- **Python.** `maturin develop --no-default-features`.
- **Go.** `github.com/teevm/teevm/clients/go/verify`.
- **WASI 0.3, JS, and TS.** `teevm-wasi-p3` built for `wasm32-unknown-unknown` with `--no-default-features --features component` (synchronous, zero host imports, no JSPI or WASI shim).

## Trust assumptions

Confidentiality of private inputs and signing keys rests on running teeVM inside an emulated TEE on the ICP confidential subnet, combined with verifying proofs against the build-time pinned mainnet Falcon-1024 attestation key. Canister controllers can upgrade the canister and read canister memory, and an offline operator hedge secret `S` is mixed into every key. See [DESIGN.md](../DESIGN.md#trust-model) for the full trust model.

For updatable programs, `run` takes only `vk` and stdout signatures do not include the Wasm hash. A client cannot pin `run` to one specific build of an updatable module, and `module_metadata` is an uncertified query. Deploy an immutable program when the code must stay fixed.

## Clients in this repository

| Directory | Target and runtime | Capabilities on `main` | When to pick it |
| --- | --- | --- | --- |
| [`clients/rust/teevm-core`](rust/teevm-core/README.md) | Rust (`native`, `wasm32-unknown-unknown`, `wasm32-wasip1`) | Immutable and updatable deploy, sealed run, generic `Transport`, verify-only Cargo features | Pick when you bring your own canister transport, target `wasm32`, or need a Rust verify-only dependency. |
| [`clients/rust/teevm-client`](rust/teevm-client/README.md) | Native Rust (`ic-agent`) | Immutable and updatable deploy, sealed run, PEM and raw keys, offline verification | Pick for native Rust programs calling teeVM over HTTP. |
| [`clients/python`](python/README.md) | Python 3.10+ (PyO3 over `teevm-client` and `teevm-core`) | Immutable and updatable deploy, sealed run, blocking HTTP, verify-only build | Pick for Python applications calling teeVM or verifying proofs offline. |
| [`clients/go`](go/README.md) | Pure Go (`CGO_ENABLED=0`, embedded Wasm via wazero, `net/http`) | Immutable and updatable deploy, sealed run, standalone verify-only subpackage `clients/go/verify` | Pick for Go services calling teeVM or verifying proofs without cgo. Includes the Wasm bridge crate (`clients/go/corewasm`) and PocketIC helper (`clients/go/e2e`). |
| [`clients/wasi-p3`](wasi-p3/README.md) | WASI 0.3 component, Node 26+ and browsers via `jco` (JS and TS), Rust WASI 0.3 | Immutable deploy, sealed run on any deployed `vk`, synchronous zero-import verify-only component | Pick for JavaScript, TypeScript, browser, or WASI 0.3 component hosts, or for browser, Node, Bun, or Worker proof verification. |
| [`clients/cli`](cli/README.md) | WASI 0.3 CLI (`teevm` and `tvm`) run under Wasmtime 46+ | Immutable deploy, sealed run on any deployed `vk`, `icp` identity loading, offline `verify public-keys` and `verify run` | Pick for shell scripts and terminal workflows. |

[`clients/wasi-e2e`](wasi-e2e/Cargo.toml) is the PocketIC end-to-end test harness crate for `teevm-wasi-p3` and `teevm-cli`, not a standalone client library.
