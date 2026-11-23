#!/usr/bin/env bash
# Builds the canister and the example guest, then runs the unit and PocketIC tests.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
cargo test --locked --workspace "$@"
