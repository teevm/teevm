#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$root"

cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
cargo build --locked --manifest-path clients/python/Cargo.toml -p teevm-python-pocket

status=0
bash "$root/clients/python/scripts/ensure-venv.sh" || status=$?
if [[ "$status" -ne 0 ]]; then
    if [[ "$status" -eq 2 ]]; then
        echo "error: Python >= 3.10 is required for Python client tests (set PYTHON to a Python 3.10+ interpreter)" >&2
    fi
    exit "$status"
fi
# shellcheck disable=SC1091
source clients/python/.venv/bin/activate
pip install -q 'maturin==1.16.0' pytest

# 1. Production pinned verify-only wheel (mainnet attestation key baked in).
(
    cd clients/python
    maturin develop --locked --no-default-features
)
python -c 'import teevm; assert not hasattr(teevm, "TeevmClient"); assert not hasattr(teevm, "verify_proof"); assert hasattr(teevm, "verify_pinned_proof")'
pytest "$root/clients/python/tests/test_unit.py"

# 2. Verify-only wheel with deterministic test-vector key baked in via test-overrides.
vector_key=$(python -c 'import json; print(json.load(open("clients/python/tests/proof_vector.json"))["attestation_key"])')
(
    cd clients/python
    TEEVM_ATTESTATION_KEY="$vector_key" maturin develop --locked --no-default-features --features test-overrides
)
pytest "$root/clients/python/tests/test_unit.py"

# 3. Full wheel with test-overrides + PocketIC (which rebuilds with PocketIC's verified key).
(
    cd clients/python
    maturin develop --locked --features test-overrides
)
export TEEVM_PYTHON_POCKET="$root/clients/python/target/debug/teevm-python-pocket"
# shellcheck source=../../../scripts/pocket-ic-cleanup.sh
source "$root/scripts/pocket-ic-cleanup.sh"
pocket_ic_cleanup_enable
pocket_ic_run pytest "$root/clients/python/tests"
