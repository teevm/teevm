# Building the canisters

Two hashes matter. The raw hash is the SHA-256 of the release wasm from `cargo build`. The deployed hash is the SHA-256 of the module `icp deploy` installs: that wasm after `ic-wasm` metadata, `ic-wasm shrink --keep-name-section`, and `gzip --no-name`.

`icp.yaml` builds `teevm`, `ledger`, and `signer` with `scripts/build-canister-wasm.sh` and `scripts/finish-canister-wasm.sh`. `scripts/build-canister-wasm.sh` passes `--remap-path-prefix` via `CARGO_ENCODED_RUSTFLAGS` (preserving any existing `CARGO_ENCODED_RUSTFLAGS` or `RUSTFLAGS`) for the rustc sysroot, `CARGO_HOME`, and this repository, mapping them to `/toolchain`, `/cargo`, and `/repo`. `scripts/finish-canister-wasm.sh` applies the same metadata, shrink, and gzip steps as `@dfinity/rust@v3.4.0`. It requires `ic-wasm` 1.0.0. `gzip --no-name` omits the timestamp.

The metadata is `cargo:version` (the output of `cargo --version`), `template:type` = `rust`, and public `candid:service` from the canister's `.did` file. `ic_cdk::export_candid!` also compiles doc comments on the exported candid types and methods into the raw module, so editing one of those comments changes the raw hash. On toolchain `1.100.1` that cargo line is `cargo 1.100.1 (3acc79c0c 2026-11-05)`.

The toolchain is `1.100.1` from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target (release deploys use `ic-wasm` 1.0.0 and `icp` 1.3.0).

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

Raw (`v0.3.0`, `3c84df33`):

- teeVM `8f63f96f6616d4a83164ff78c822a467488cb6abff713a47ed78b9ce3b1c86c8` (4613695 bytes)
- ledger `0b32283cf55491405a6fb33b40ec97b9899ccbc3e76c077926083ffc2b53a1af` (1699700 bytes)
- signer `34e825e74a60283b15482e6c511b6586ca39c9ff29332049a90d955afb916b71` (1881079 bytes)

Deployed (`ic-wasm` 1.0.0, `gzip --no-name`):

- teeVM `acb027e39f97bac6addc79ab947485cd28a87cbfdf9c3bff59329712f44bdf31` (1267515 bytes)
- ledger `182167664bc61a576673fb2da2cc37074ce8cb74831f3cab5af3f92388b92203` (494059 bytes; byte-identical across `v0.2.0` and `v0.3.0`)
- signer `bc7af66b2ff1e5dd7cc720af487954769dde754e3de9980719e18bb1790ec3b1` (575290 bytes)
