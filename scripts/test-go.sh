#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

restore_mainnet_wasm() {
  bash scripts/build-go-wasm.sh
}
trap restore_mainnet_wasm EXIT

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
  # Mainnet-pinned unit tests (full + verify-only).
  CGO_ENABLED=0 go test -count=1 ./...
)

# Test-vector pinned unit tests (separate build with proof-vector attestation key).
vector_key="$(python3 -c 'import json; print(json.load(open("clients/go/testdata/proof-vector.json"))["attestationKey"])')"
TEEVM_ATTESTATION_KEY="$vector_key" cargo build --release --locked -p teevm-core-wasm --features test-overrides --target wasm32-unknown-unknown --target-dir target/go-test
cp target/go-test/wasm32-unknown-unknown/release/teevm_core_wasm.wasm clients/go/internal/teevm_core.wasm
TEEVM_ATTESTATION_KEY="$vector_key" cargo build --release --locked -p teevm-core-wasm --no-default-features --features test-overrides --target wasm32-unknown-unknown --target-dir target/go-verify-test
cp target/go-verify-test/wasm32-unknown-unknown/release/teevm_core_wasm.wasm clients/go/verify/internal/teevm_verify.wasm
(
  cd clients/go
  CGO_ENABLED=0 go test -count=1 ./...
)

# Restore mainnet Wasm before PocketIC (PocketIC tests mainnet rejection first,
# then builds a separate guest pinned to PocketIC's verified attestation key).
bash scripts/build-go-wasm.sh
(
  cd clients/go
  CGO_ENABLED=0 go test -tags pocketic -timeout 15m -count=1
)
