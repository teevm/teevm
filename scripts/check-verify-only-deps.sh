#!/usr/bin/env bash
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
    local no_features_forbidden="candid hpke ml-kem flate2 lzma-rust2 serde serde_bytes ${ic_cert_crates} ed25519-dalek k256 getrandom rand"
    local verify_forbidden="candid hpke ml-kem flate2 lzma-rust2 serde serde_bytes ${ic_cert_crates} getrandom rand"
    local ic_cert_verify_forbidden="hpke ml-kem flate2 lzma-rust2"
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
    local forbidden="${ic_cert_crates} wasip3 ic-transport-types http http-body-util ciborium hpke ml-kem flate2 lzma-rust2"
    check_cargo_tree "teevm-wasi-p3 (wasm32-unknown-unknown, verify-only)" "$runtime_edges" "$forbidden" \
        -p teevm-wasi-p3 --no-default-features --features component --target wasm32-unknown-unknown
    check_cargo_tree "teevm-wasi-p3 (wasm32-wasip3, verify-only)" "$runtime_edges" "$forbidden" \
        -p teevm-wasi-p3 --no-default-features --features component --target wasm32-wasip3
}

target="${1:-all}"
case "$target" in
    core) check_core ;;
    wasi) check_wasi ;;
    all)
        check_core
        check_wasi
        ;;
    *)
        echo "usage: $0 [core|wasi|all]" >&2
        exit 2
        ;;
esac
