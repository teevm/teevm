#!/usr/bin/env bash
# Verifies that verify-only builds drop proving, transport, sealing, and runtime dependencies.
set -euo pipefail
cd "$(dirname "$0")/.."

check_cargo_tree() {
    local label="$1"
    local forbidden="$2"
    shift 2
    local tree
    tree=$(cargo tree --locked -e features --edges no-dev,no-build,no-proc-macro "$@")
    local bad=""
    for crate in $forbidden; do
        if printf '%s\n' "$tree" | grep -Eq "(── |^)${crate}( v| feature)"; then
            bad="${bad} ${crate}"
        fi
    done
    if [[ -n "$bad" ]]; then
        echo "error: ${label} still depends on forbidden crates:${bad}" >&2
        exit 1
    fi
    echo "ok: ${label}"
}

check_core() {
    local forbidden="hpke ml-kem candid flate2 serde serde_bytes ic-cbor ic-certificate-verification getrandom rand"
    check_cargo_tree "teevm-core (native, --no-default-features)" "$forbidden" \
        -p teevm-core --no-default-features
    check_cargo_tree "teevm-core (wasm32-unknown-unknown, --no-default-features)" "$forbidden" \
        -p teevm-core --no-default-features --target wasm32-unknown-unknown
}

check_wasi() {
    local forbidden="wasip3 ic-transport-types http http-body-util getrandom candid ciborium hpke ml-kem flate2 serde serde_bytes"
    check_cargo_tree "teevm-wasi-p3 (wasm32-unknown-unknown, verify-only)" "$forbidden" \
        -p teevm-wasi-p3 --no-default-features --features component --target wasm32-unknown-unknown
    check_cargo_tree "teevm-wasi-p3 (wasm32-wasip3, verify-only)" "$forbidden" \
        -p teevm-wasi-p3 --no-default-features --features component --target wasm32-wasip3
}

check_go_wasm() {
    local forbidden="candid ciborium ic-cbor ic-transport-types rand_chacha serde serde_bytes serde_cbor hpke ml-kem flate2 getrandom"
    check_cargo_tree "teevm-core-wasm (wasm32-unknown-unknown, --no-default-features)" "$forbidden" \
        -p teevm-core-wasm --no-default-features --target wasm32-unknown-unknown
}

check_python() {
    local forbidden="teevm-client ic-agent tokio candid hpke ml-kem flate2 serde serde_bytes reqwest hyper getrandom"
    check_cargo_tree "teevm-python (--no-default-features)" "$forbidden" \
        --manifest-path clients/python/Cargo.toml -p teevm-python --no-default-features
}

check_go() {
    local deps
    deps=$(cd clients/go && CGO_ENABLED=0 go list -deps ./verify)
    local bad=""
    for pkg in net/http crypto/tls crypto/rand github.com/teevm/teevm/clients/go; do
        if printf '%s\n' "$deps" | grep -qx "$pkg"; then
            bad="${bad} ${pkg}"
        fi
    done
    if [[ -n "$bad" ]]; then
        echo "error: clients/go/verify still depends on forbidden Go packages:${bad}" >&2
        exit 1
    fi
    echo "ok: clients/go/verify (no net/http, crypto/tls, crypto/rand, or parent client)"
}

target="${1:-all}"
case "$target" in
    core) check_core ;;
    wasi) check_wasi ;;
    go-wasm) check_go_wasm ;;
    python) check_python ;;
    go) check_go ;;
    all)
        check_core
        check_wasi
        check_go_wasm
        check_python
        check_go
        ;;
    *)
        echo "usage: $0 [core|wasi|go-wasm|python|go|all]" >&2
        exit 2
        ;;
esac
