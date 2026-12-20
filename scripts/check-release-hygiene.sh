#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

runtime_edges=no-dev,no-build,no-proc-macro

check_no_test_overrides() {
    local label="$1"
    shift
    local tree
    tree=$(cargo tree --locked -e features --edges "$runtime_edges" "$@")
    if printf '%s\n' "$tree" | grep -Eq 'feature "test-overrides"'; then
        echo "error: ${label} enables test-overrides in its release feature graph" >&2
        exit 1
    fi
    echo "ok: ${label} (no test-overrides)"
}

check_core() {
    check_no_test_overrides "teevm-core (default)" -p teevm-core
    check_no_test_overrides "teevm-core (--no-default-features)" -p teevm-core --no-default-features
    check_no_test_overrides "teevm-core (--features verify)" -p teevm-core --no-default-features --features verify
    check_no_test_overrides "teevm-client (default)" -p teevm-client
}

check_wasi() {
    check_no_test_overrides "teevm-wasi-p3 (wasm32-wasip3)" -p teevm-wasi-p3 --target wasm32-wasip3
    check_no_test_overrides "teevm-wasi-p3 (verify-only, wasm32-unknown-unknown)" \
        -p teevm-wasi-p3 --no-default-features --features component --target wasm32-unknown-unknown
    check_no_test_overrides "teevm-cli (wasm32-wasip3)" -p teevm-cli --target wasm32-wasip3
}

check_go_wasm() {
    check_no_test_overrides "teevm-core-wasm (default, wasm32-unknown-unknown)" \
        -p teevm-core-wasm --target wasm32-unknown-unknown
    check_no_test_overrides "teevm-core-wasm (verify-only, wasm32-unknown-unknown)" \
        -p teevm-core-wasm --no-default-features --target wasm32-unknown-unknown
}

check_python() {
    check_no_test_overrides "teevm-python (default)" \
        --manifest-path clients/python/Cargo.toml -p teevm-python
    check_no_test_overrides "teevm-python (verify-only)" \
        --manifest-path clients/python/Cargo.toml -p teevm-python --no-default-features
}

check_scripts() {
    if grep -Eq 'test-overrides|TEEVM_ATTESTATION_KEY' scripts/build-go-wasm.sh; then
        echo "error: scripts/build-go-wasm.sh references test-overrides or TEEVM_ATTESTATION_KEY" >&2
        exit 1
    fi
    local recipe body
    for recipe in build install; do
        body=$(awk -v r="$recipe" '$0 ~ ("^" r "([[:space:]]|:)") {flag=1; next} /^[^[:space:]]/ {flag=0} flag' justfile)
        if [[ -z "$body" ]]; then
            echo "error: justfile recipe ${recipe} was not found by release hygiene check" >&2
            exit 1
        fi
        if printf '%s\n' "$body" | grep -Eq 'test-overrides|TEEVM_ATTESTATION_KEY'; then
            echo "error: justfile ${recipe} recipe references test-overrides or TEEVM_ATTESTATION_KEY" >&2
            exit 1
        fi
    done
    echo "ok: production build recipes omit test-overrides and TEEVM_ATTESTATION_KEY"
}

target="${1:-all}"
case "$target" in
    core) check_core; check_scripts ;;
    wasi) check_wasi ;;
    go-wasm) check_go_wasm ;;
    python) check_python ;;
    all)
        check_core
        check_wasi
        check_go_wasm
        check_python
        check_scripts
        ;;
    *)
        echo "usage: $0 [core|wasi|go-wasm|python|all]" >&2
        exit 2
        ;;
esac
