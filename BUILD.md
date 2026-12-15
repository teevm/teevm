# Building the canisters

The published module hash is the SHA-256 of the raw release wasm from `cargo build`. It is not the shrunk module that `icp deploy` installs. `icp.yaml` sets `shrink: true` on deploy. That shrink step is outside this hash.

The toolchain is `1.100.0` from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target.

`.cargo/config.toml` sets `build.rustc-wrapper` to `scripts/rustc-remap.sh`. The wrapper passes `--remap-path-prefix` for the rustc sysroot, `CARGO_HOME`, and this repository. Those three directories become `/toolchain`, `/cargo`, and `/repo`. The same source and toolchain then produce the same wasm bytes on another machine.

From the repository root:

```bash
cargo build --release --locked -p teevm --target wasm32-unknown-unknown
sha256sum target/wasm32-unknown-unknown/release/teevm.wasm

cargo build --release --locked --manifest-path src/signer/Cargo.toml --target wasm32-unknown-unknown --target-dir target
sha256sum target/wasm32-unknown-unknown/release/signer.wasm
```

The signer is its own Cargo workspace. `src/signer/Cargo.lock` selects its crate versions. A teeVM dependency update does not move that lockfile.
