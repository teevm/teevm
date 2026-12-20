#!/usr/bin/env bash
# Selects the first Python >= 3.10 and ensures clients/python/.venv uses Python >= 3.10.
# Exits 0 when the venv is ready, or 2 when no Python >= 3.10 is installed.
set -euo pipefail

venv_dir="${TEEVM_PYTHON_VENV:-$(cd "$(dirname "$0")/.." && pwd)/.venv}"

is_py310() {
    command -v "$1" >/dev/null 2>&1 &&
        "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null
}

python_bin=""
for candidate in "${PYTHON:-}" python3 python3.13 python3.12 python3.11 python3.10; do
    [[ -n "$candidate" ]] || continue
    if is_py310 "$candidate"; then
        python_bin="$candidate"
        break
    fi
done

if [[ -z "$python_bin" ]]; then
    exit 2
fi

if [[ ! -f "$venv_dir/bin/activate" ]] || ! is_py310 "$venv_dir/bin/python"; then
    rm -rf "$venv_dir"
    "$python_bin" -m venv "$venv_dir"
fi
