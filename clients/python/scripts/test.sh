#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$root"

cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
cargo build --locked --manifest-path clients/python/Cargo.toml -p teevm-python-pocket

python_bin="${PYTHON:-python3}"
if [[ ! -x clients/python/.venv/bin/python ]]; then
    "$python_bin" -m venv clients/python/.venv
fi
# shellcheck disable=SC1091
source clients/python/.venv/bin/activate
pip install -q 'maturin==1.16.0' pytest
(
    cd clients/python
    maturin develop --locked --no-default-features
)
python -c 'import teevm; assert not hasattr(teevm, "TeevmClient"); assert hasattr(teevm, "verify_proof")'
pytest "$root/clients/python/tests/test_unit.py"
(
    cd clients/python
    maturin develop --locked --features test-overrides
)
export TEEVM_PYTHON_POCKET="$root/clients/python/target/debug/teevm-python-pocket"
pytest "$root/clients/python/tests"
