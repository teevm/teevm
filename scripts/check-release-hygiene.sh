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

check_scripts() {
    local recipe body
    for recipe in build install; do
        body=$(awk -v r="$recipe" '$0 ~ ("^" r "([[:space:]]|:)") {flag=1; next} /^[^[:space:]]/ {flag=0} flag' justfile)
        if [[ -z "$body" ]]; then
            echo "error: justfile recipe ${recipe} was not found by release hygiene check" >&2
            exit 1
        fi
        if printf '%s\n' "$body" | grep -Eq 'test-overrides|TEEVM_ATTESTATION_KEY|TEEVM_DEPOSIT_WATCHER_URL'; then
            echo "error: justfile ${recipe} recipe references test-overrides, TEEVM_ATTESTATION_KEY, or TEEVM_DEPOSIT_WATCHER_URL" >&2
            exit 1
        fi
    done
    echo "ok: production build recipes omit test-overrides, TEEVM_ATTESTATION_KEY, and TEEVM_DEPOSIT_WATCHER_URL"
}

target="${1:-all}"
case "$target" in
    core) check_core; check_scripts ;;
    wasi) check_wasi ;;
    all)
        check_core
        check_wasi
        check_scripts
        ;;
    *)
        echo "usage: $0 [core|wasi|all]" >&2
        exit 2
        ;;
esac
