# Building the canisters

Two hashes matter. The raw hash is the SHA-256 of the release wasm from `cargo build`. The deployed hash is the SHA-256 of the module `icp deploy` installs: that wasm after `ic-wasm` metadata, `ic-wasm shrink --keep-name-section`, and `gzip --no-name`.

teeVM uses the `@dfinity/rust@v3.4.0` recipe with `candid: src/teevm/teevm.did`, `shrink: true`, and `compress: true`. The ledger recipe sets `shrink: true` and `compress: true`, and the recipe extracts its Candid interface. The signer is a separate Cargo workspace, so its entry builds with `--manifest-path` and then runs `scripts/finish-canister-wasm.sh`. That script applies the same metadata, shrink, and gzip as the rust recipe. It requires `ic-wasm` 1.0.0. `gzip --no-name` omits the timestamp.

The metadata is `cargo:version` (the output of `cargo --version`), `template:type` = `rust`, and public `candid:service` from the canister's `.did` file. `ic_cdk::export_candid!` also compiles doc comments on the exported candid types and methods into the raw module, so editing one of those comments changes the raw hash. On toolchain `1.100.0` that cargo line is `cargo 1.100.0 (3acc79c0c 2026-11-05)`.

The toolchain is `1.100.0` from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target.

`.cargo/config.toml` sets `build.rustc-wrapper` to `scripts/rustc-remap.sh`. The wrapper passes `--remap-path-prefix` for the rustc sysroot, `CARGO_HOME`, and this repository. Those three directories become `/toolchain`, `/cargo`, and `/repo`. The same source and toolchain then produce the same wasm bytes on another machine.

From the repository root:

```bash
cargo build --release --locked -p teevm --target wasm32-unknown-unknown
sha256sum target/wasm32-unknown-unknown/release/teevm.wasm
scripts/finish-canister-wasm.sh \
  target/wasm32-unknown-unknown/release/teevm.wasm \
  src/teevm/teevm.did \
  teevm-deployed.wasm
sha256sum teevm-deployed.wasm

cargo build --release --locked --manifest-path src/signer/Cargo.toml --target wasm32-unknown-unknown --target-dir target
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

- teeVM `ee6eff9e6f4a0aa8bf918a47d2d43517eda41eccc3541912c810c852a8f3df46` (4145157 bytes)
- signer `3d7e7b85f3241522306a73b3f78c447f8517e300e182afa8063246443add0ff5` (1878738 bytes)

Deployed (`ic-wasm` 1.0.0, `gzip --no-name`):

- teeVM `7c7d62976ce638b0b5229094ea0047af9b267779ca06a766ebdda90d930c39fe` (1122079 bytes)
- signer `fe9ca34854ceed1d4e842908430b45f066c1d460f14d835e6d8b5adc0b43521c` (574107 bytes)
