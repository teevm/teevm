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

- teeVM `5c2521d930d60d1f2ba6693096fc4facc6c4cbd6a84fe4b16b0b63e6b3906d4a` (4492867 bytes)
- ledger `3aac1ae36c433785d236e80612b9a8bfad3141d5eee85198651d89210a90ee91` (1696849 bytes)
- signer `3acbf64340561b936500ed60add4866d703b1c1e937ab531d5ca8193293472c6` (1881858 bytes)

Deployed (`ic-wasm` 1.0.0, `gzip --no-name`):

- teeVM `25d5adb461a71c7910696b82d959c6a6e99ef073c31cc9452210095f576802c3` (1248704 bytes)
- ledger `f416c5b9d18e6f304bb894658b252ccfa20e3cfbe6720891c8399842b3ad0402` (493861 bytes)
- signer `997c587e063e534df5e25c71fea4ee644f31a807da8fdec33dabf5bdfdea8682` (575280 bytes)
