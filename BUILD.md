# Building the canisters

Two hashes matter. The raw hash is the SHA-256 of the release wasm from `cargo build`. The deployed hash is the SHA-256 of the module `icp deploy` installs: that wasm after `ic-wasm` metadata, `ic-wasm shrink --keep-name-section`, and `gzip --no-name`.

`icp.yaml` builds `teevm`, `ledger`, and `signer` with `scripts/build-canister-wasm.sh` and `scripts/finish-canister-wasm.sh`. `scripts/build-canister-wasm.sh` passes `--remap-path-prefix` via `CARGO_ENCODED_RUSTFLAGS` (preserving any existing `CARGO_ENCODED_RUSTFLAGS` or `RUSTFLAGS`) for the rustc sysroot, `CARGO_HOME`, and this repository, mapping them to `/toolchain`, `/cargo`, and `/repo`. `scripts/finish-canister-wasm.sh` applies the same metadata, shrink, and gzip steps as `@dfinity/rust@v3.4.0`. It requires `ic-wasm` 1.0.0. `gzip --no-name` omits the timestamp.

The metadata is `cargo:version` (the output of `cargo --version`), `template:type` = `rust`, and public `candid:service` from the canister's `.did` file. `ic_cdk::export_candid!` also compiles doc comments on the exported candid types and methods into the raw module, so editing one of those comments changes the raw hash. On toolchain `1.100.1` that cargo line is `cargo 1.100.1 (3acc79c0c 2026-11-05)`.

The toolchain is `1.100.1` from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target.

From the repository root:

```bash
scripts/build-canister-wasm.sh -p teevm
sha256sum target/wasm32-unknown-unknown/release/teevm.wasm
scripts/finish-canister-wasm.sh \
  target/wasm32-unknown-unknown/release/teevm.wasm \
  src/teevm/teevm.did \
  teevm-deployed.wasm
sha256sum teevm-deployed.wasm

scripts/build-canister-wasm.sh -p teevm-ledger
sha256sum target/wasm32-unknown-unknown/release/teevm_ledger.wasm
scripts/finish-canister-wasm.sh \
  target/wasm32-unknown-unknown/release/teevm_ledger.wasm \
  src/ledger/ledger.did \
  ledger-deployed.wasm
sha256sum ledger-deployed.wasm

scripts/build-canister-wasm.sh --manifest-path src/signer/Cargo.toml --target-dir target
sha256sum target/wasm32-unknown-unknown/release/signer.wasm
scripts/finish-canister-wasm.sh \
  target/wasm32-unknown-unknown/release/signer.wasm \
  src/signer/signer.did \
  signer-deployed.wasm
sha256sum signer-deployed.wasm
```

The signer is its own Cargo workspace. `src/signer/Cargo.lock` selects its crate versions. A teeVM dependency update does not move that lockfile.

The signer depends on hedge through `src/signer/hedge`, a symlink to `../hedge`, with `path = "hedge"`. A path dependency that leaves the signer workspace puts the absolute checkout path into that crate's metadata, and the signer wasm then differs between directories.

Raw:

- teeVM `963d8c5274251e5333f579ce4f6eeee7390262519a23afc222514931fa555d4e` (6115676 bytes)
- ledger `204e3b055761ea28755d3a675ec6d6e95e3b84cdb67ea40df57da91e2c8cac57` (1696846 bytes)
- signer `454572be4e61c30e90dafa749247c5e77b00fabd0fbc00c57686061938372da5` (1877238 bytes)

Deployed (`ic-wasm` 1.0.0, `gzip --no-name`):

- teeVM `b2c8397d411216039a2ff53c516a22edbe148eb9252e72b7e78189944cc07f45` (1577621 bytes)
- ledger `3ce2423c6cb911eb884194cb1e6a5ff6d2b39b7c9384a0c4d08f2ec6221ea33c` (493860 bytes)
- signer `32fbd4d75f71e0fe9c284c792b6837093d423ab05a9f9fe0215d7b460274fb8e` (574338 bytes)
