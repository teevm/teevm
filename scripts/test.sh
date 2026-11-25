#!/usr/bin/env bash
# Builds the canisters and the example guest, then runs the unit and PocketIC tests.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --locked -p teevm -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1

# The previous canister, used to upgrade a module that has empty or partial signing-key slots.
legacy_rev=4b260aabc492125b7e061b64a2dc4e5493677425
legacy_wasm="target/wasm32-unknown-unknown/release/teevm-legacy.wasm"
legacy_stamp="target/teevm-legacy.rev"
if [[ ! -f "$legacy_wasm" || "$(cat "$legacy_stamp" 2>/dev/null || true)" != "$legacy_rev" ]]; then
    legacy_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-legacy.XXXXXX")
    cleanup_legacy() {
        git worktree remove --force "$legacy_root/src" 2>/dev/null || true
        rm -rf "$legacy_root"
    }
    trap cleanup_legacy EXIT
    git worktree add --detach "$legacy_root/src" "$legacy_rev"
    cargo build --release --locked --manifest-path "$legacy_root/src/Cargo.toml" -p teevm --target wasm32-unknown-unknown --target-dir "$legacy_root/target"
    mkdir -p "$(dirname "$legacy_wasm")"
    cp "$legacy_root/target/wasm32-unknown-unknown/release/teevm.wasm" "$legacy_wasm"
    printf '%s\n' "$legacy_rev" > "$legacy_stamp"
    cleanup_legacy
    trap - EXIT
fi

cargo test --locked --workspace "$@"
