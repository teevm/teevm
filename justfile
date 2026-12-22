prefix := env_var_or_default("PREFIX", join(env_var("HOME"), ".local"))

[private]
default:
    @{{just_executable()}} --list

[group: 'build']
build:
    rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip3
    cargo build --release --locked --workspace
    cargo build --release --locked -p teevm-core --no-default-features
    cargo build --release --locked -p teevm-core --no-default-features --features verify
    scripts/build-canister-wasm.sh -p teevm
    scripts/build-canister-wasm.sh -p teevm-ledger
    scripts/build-canister-wasm.sh --manifest-path src/signer/Cargo.toml --target-dir target
    cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
    cargo build --release --locked -p btc-sighash --target wasm32-wasip1
    cargo build --release --locked -p teevm-wasi-p3 --target wasm32-wasip3
    cargo build --release --locked -p teevm-wasi-p3 --no-default-features --features component --target wasm32-unknown-unknown --target-dir target/wasi-verify
    cargo build --release --locked -p teevm-cli --target wasm32-wasip3
    cargo build --release --locked -p falcon-fingerprint
    cargo build --release --locked -p hedge-provision

[group: 'test']
test:
    bash scripts/test.sh
    bash scripts/check-verify-only-deps.sh all
    bash scripts/check-release-hygiene.sh all

[group: 'build']
install prefix=prefix:
    rustup target add wasm32-wasip3
    cargo build --release --locked -p teevm-cli --target wasm32-wasip3
    mkdir -p "{{prefix}}/bin" "{{prefix}}/share/teevm"
    cp target/wasm32-wasip3/release/teevm_cli.wasm "{{prefix}}/share/teevm/teevm_cli.wasm"
    cp clients/cli/teevm "{{prefix}}/bin/teevm"
    chmod 0755 "{{prefix}}/bin/teevm"
    ln -sf teevm "{{prefix}}/bin/tvm"

[group: 'build']
export-attestation-key *args:
    bash scripts/export-attestation-key.sh {{args}}
