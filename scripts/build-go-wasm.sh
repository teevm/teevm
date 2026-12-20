#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --locked -p teevm-core-wasm --target wasm32-unknown-unknown
mkdir -p clients/go/internal
cp target/wasm32-unknown-unknown/release/teevm_core_wasm.wasm clients/go/internal/teevm_core.wasm

# A separate target dir keeps the two feature sets from rebuilding each other.
cargo build --release --locked -p teevm-core-wasm --no-default-features --target wasm32-unknown-unknown --target-dir target/go-verify
mkdir -p clients/go/verify/internal
cp target/go-verify/wasm32-unknown-unknown/release/teevm_core_wasm.wasm clients/go/verify/internal/teevm_verify.wasm
