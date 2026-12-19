#!/usr/bin/env bash
# Builds canisters, the example guest, and the Go wasm guest, then runs Go tests.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
bash scripts/build-go-wasm.sh
cargo build --release --locked --manifest-path clients/go/e2e/Cargo.toml

export TEEVM_WASM="$PWD/target/wasm32-unknown-unknown/release/teevm.wasm"
export TEEVM_LEDGER_WASM="$PWD/target/wasm32-unknown-unknown/release/teevm_ledger.wasm"
export SHA256_PREIMAGE_WASM="$PWD/target/wasm32-wasip1/release/sha256-preimage.wasm"
export TEEVM_GO_E2E="$PWD/clients/go/e2e/target/release/teevm-go-e2e"

(
  cd clients/go
  test -z "$(gofmt -l .)"
  CGO_ENABLED=0 go test ./...
  CGO_ENABLED=0 go test -tags pocketic -timeout 15m -count=1
)
