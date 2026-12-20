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
    bash scripts/build-go-wasm.sh
    cd clients/go && CGO_ENABLED=0 go build ./...
    cargo build --release --locked --manifest-path clients/go/e2e/Cargo.toml
    cargo build --release --locked -p falcon-fingerprint
    cargo build --release --locked -p hedge-provision
    cargo build --release --locked --manifest-path clients/python/Cargo.toml -p teevm-python-pocket
    status=0; \
    bash clients/python/scripts/ensure-venv.sh || status=$?; \
    if [ "$status" -eq 0 ]; then \
        . clients/python/.venv/bin/activate; \
        pip install -q 'maturin==1.16.0'; \
        cd clients/python && maturin build --release --locked --out dist/full && maturin build --release --locked --no-default-features --out dist/verify; \
    elif [ "$status" -eq 2 ]; then \
        echo "note: skipping Python wheel build (Python >= 3.10 not found; set PYTHON to a Python 3.10+ interpreter)"; \
    else \
        exit "$status"; \
    fi

[group: 'test']
test:
    bash scripts/test.sh
    bash clients/python/scripts/test.sh
    bash scripts/test-go.sh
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
