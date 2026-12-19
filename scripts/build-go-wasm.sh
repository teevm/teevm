#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --locked -p teevm-core-wasm --target wasm32-unknown-unknown
mkdir -p clients/go/internal
cp target/wasm32-unknown-unknown/release/teevm_core_wasm.wasm clients/go/internal/teevm_core.wasm
