prefix := env_var_or_default("PREFIX", join(env_var("HOME"), ".local"))

build:
    rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip3
    cargo build --release --locked --workspace
    cargo build --release --locked -p teevm-core --no-default-features
    cargo build --release --locked -p teevm-core --no-default-features --features verify
    cargo build --release --locked -p teevm --target wasm32-unknown-unknown
    cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
    cargo build --release --locked --manifest-path src/signer/Cargo.toml --target wasm32-unknown-unknown --target-dir target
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
    if command -v python3 >/dev/null 2>&1; then \
        python_bin="${PYTHON:-python3}"; \
        if [ ! -x clients/python/.venv/bin/python ]; then \
            "$python_bin" -m venv clients/python/.venv; \
        fi; \
        . clients/python/.venv/bin/activate; \
        pip install -q 'maturin==1.16.0'; \
        cd clients/python && maturin build --release --locked --out dist/full && maturin build --release --locked --no-default-features --out dist/verify; \
    fi

test:
    bash scripts/test.sh
    bash clients/python/scripts/test.sh
    bash scripts/test-go.sh
    bash scripts/check-verify-only-deps.sh all

install prefix=prefix:
    rustup target add wasm32-wasip3
    cargo build --release --locked -p teevm-cli --target wasm32-wasip3
    mkdir -p "{{prefix}}/bin" "{{prefix}}/share/teevm"
    cp target/wasm32-wasip3/release/teevm_cli.wasm "{{prefix}}/share/teevm/teevm_cli.wasm"
    cp clients/cli/teevm "{{prefix}}/bin/teevm"
    chmod 0755 "{{prefix}}/bin/teevm"
    ln -sf teevm "{{prefix}}/bin/tvm"
