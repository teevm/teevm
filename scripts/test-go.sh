#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

repo_root="$PWD"
source scripts/pocket-ic-cleanup.sh

cleanup_test_wasm() {
  rm -f "$repo_root/clients/go/internal/teevm_core_test.wasm" "$repo_root/clients/go/verify/internal/teevm_verify_test.wasm"
}
cleanup() {
  local status=$?
  cleanup_test_wasm
  pocket_ic_cleanup
  return "$status"
}
trap cleanup EXIT
trap '_pocket_ic_on_signal INT 130' INT
trap '_pocket_ic_on_signal TERM 143' TERM

cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
bash scripts/build-go-wasm.sh
cargo build --release --locked --manifest-path clients/go/e2e/Cargo.toml

export TEEVM_WASM="$PWD/target/wasm32-unknown-unknown/release/teevm.wasm"
export TEEVM_LEDGER_WASM="$PWD/target/wasm32-unknown-unknown/release/teevm_ledger.wasm"
export SHA256_PREIMAGE_WASM="$PWD/target/wasm32-wasip1/release/sha256-preimage.wasm"
export TEEVM_GO_E2E="$PWD/clients/go/e2e/target/release/teevm-go-e2e"

bash scripts/check-verify-only-deps.sh go
(
  cd clients/go
  test -z "$(gofmt -l .)"
  CGO_ENABLED=0 go test -count=1 ./...
)

vector_key="$(python3 -c 'import json; print(json.load(open("clients/go/testdata/proof-vector.json"))["attestationKey"])')"
TEEVM_ATTESTATION_KEY="$vector_key" cargo build --release --locked -p teevm-core-wasm --features test-overrides --target wasm32-unknown-unknown --target-dir target/go-test
cp target/go-test/wasm32-unknown-unknown/release/teevm_core_wasm.wasm clients/go/internal/teevm_core_test.wasm
TEEVM_ATTESTATION_KEY="$vector_key" cargo build --release --locked -p teevm-core-wasm --no-default-features --features test-overrides --target wasm32-unknown-unknown --target-dir target/go-verify-test
cp target/go-verify-test/wasm32-unknown-unknown/release/teevm_core_wasm.wasm clients/go/verify/internal/teevm_verify_test.wasm
(
  cd clients/go
  CGO_ENABLED=0 go test -tags teevm_test_wasm -count=1 ./...
)
cleanup_test_wasm

pocket_ic_cleanup_init
cd clients/go
pocket_ic_run env CGO_ENABLED=0 go test -tags pocketic -timeout 15m -count=1
