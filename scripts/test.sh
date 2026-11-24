#!/usr/bin/env bash
# Builds the canister and the example guest, then runs the unit and PocketIC tests.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1

# The previous canister, used to upgrade a module that has empty or partial signing-key slots.
legacy_rev=4b260aabc492125b7e061b64a2dc4e5493677425
legacy_wasm="target/wasm32-unknown-unknown/release/teevm-legacy.wasm"
legacy_stamp="target/teevm-legacy.rev"
if [[ ! -f "$legacy_wasm" || "$(cat "$legacy_stamp" 2>/dev/null || true)" != "$legacy_rev" ]]; then
    if git worktree list --porcelain | grep -q '^worktree /tmp/teevm-legacy-src$'; then
        git worktree remove --force /tmp/teevm-legacy-src
    fi
    rm -rf /tmp/teevm-legacy-src
    git worktree add --detach /tmp/teevm-legacy-src "$legacy_rev"
    cargo build --release --locked --manifest-path /tmp/teevm-legacy-src/Cargo.toml -p teevm --target wasm32-unknown-unknown --target-dir /tmp/teevm-legacy-target
    mkdir -p "$(dirname "$legacy_wasm")"
    cp /tmp/teevm-legacy-target/wasm32-unknown-unknown/release/teevm.wasm "$legacy_wasm"
    printf '%s\n' "$legacy_rev" > "$legacy_stamp"
    git worktree remove --force /tmp/teevm-legacy-src
fi

cargo test --locked --workspace "$@"
