#!/usr/bin/env bash
# Verifies that verify-only builds drop proving, transport, sealing, IC certificate,
# CBOR, BLS12-381, and runtime dependencies.
set -euo pipefail
cd "$(dirname "$0")/.."

runtime_edges=no-dev,no-build,no-proc-macro
ic_cert_crates="ic-cbor ic-certificate-verification ic-certification ic-verify-bls-signature ic-dummy-getrandom-for-wasm"

check_cargo_tree() {
    local label="$1"
    local edges="$2"
    local forbidden="$3"
    shift 3
    local tree
    tree=$(cargo tree --locked -e features --edges "$edges" "$@")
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
    local no_features_forbidden="candid hpke ml-kem flate2 serde serde_bytes ${ic_cert_crates} ed25519-dalek k256 getrandom rand"
    local verify_forbidden="candid hpke ml-kem flate2 serde serde_bytes ${ic_cert_crates} getrandom rand"
    local ic_cert_verify_forbidden="hpke ml-kem flate2"
    local target
    for target in native wasm32-unknown-unknown wasm32-wasip1; do
        local args=(-p teevm-core --no-default-features)
        [[ "$target" == native ]] || args+=(--target "$target")
        check_cargo_tree "teevm-core (${target}, --no-default-features)" "$runtime_edges" \
            "$no_features_forbidden" "${args[@]}"
        check_cargo_tree "teevm-core (${target}, --no-default-features, with dev-dependencies)" all \
            "$no_features_forbidden" "${args[@]}"
    done
    for target in native wasm32-unknown-unknown wasm32-wasip1; do
        local args=(-p teevm-core --no-default-features --features verify)
        [[ "$target" == native ]] || args+=(--target "$target")
        check_cargo_tree "teevm-core (${target}, --features verify)" "$runtime_edges" "$verify_forbidden" "${args[@]}"
    done
    for target in native wasm32-unknown-unknown; do
        local args=(-p teevm-core --no-default-features --features verify,ic-cert)
        [[ "$target" == native ]] || args+=(--target "$target")
        check_cargo_tree "teevm-core (${target}, --features verify,ic-cert)" "$runtime_edges" \
            "$ic_cert_verify_forbidden" "${args[@]}"
    done
}

check_wasi() {
    local forbidden="${ic_cert_crates} wasip3 ic-transport-types http http-body-util ciborium hpke ml-kem flate2"
    check_cargo_tree "teevm-wasi-p3 (wasm32-unknown-unknown, verify-only)" "$runtime_edges" "$forbidden" \
        -p teevm-wasi-p3 --no-default-features --features component --target wasm32-unknown-unknown
    check_cargo_tree "teevm-wasi-p3 (wasm32-wasip3, verify-only)" "$runtime_edges" "$forbidden" \
        -p teevm-wasi-p3 --no-default-features --features component --target wasm32-wasip3
}

check_go_wasm() {
    local forbidden="${ic_cert_crates} ciborium ic-transport-types rand_chacha serde_cbor hpke ml-kem flate2"
    check_cargo_tree "teevm-core-wasm (wasm32-unknown-unknown, --no-default-features)" "$runtime_edges" "$forbidden" \
        -p teevm-core-wasm --no-default-features --target wasm32-unknown-unknown
}

check_python() {
    local forbidden="${ic_cert_crates} teevm-client ic-agent tokio hpke ml-kem flate2 reqwest hyper"
    check_cargo_tree "teevm-python (--no-default-features)" "$runtime_edges" "$forbidden" \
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
    local direct
    direct=$(cd clients/go && CGO_ENABLED=0 go list -f '{{join .Imports "\n"}}' ./verify)
    if printf '%s\n' "$direct" | grep -qx "time"; then
        echo "error: clients/go/verify directly imports wall-clock package time" >&2
        exit 1
    fi
    echo "ok: clients/go/verify (no net/http, crypto/tls, crypto/rand, parent client, or direct time import)"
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
