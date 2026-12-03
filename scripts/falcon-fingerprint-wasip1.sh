#!/usr/bin/env bash
# Runs falcon-fingerprint's signing_is_deterministic on wasm32-wasip1 under wasmtime.
# Falcon signing uses integer-emulated f64 on wasm32. The golden fingerprint must match the native one.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v wasmtime >/dev/null 2>&1 || {
    echo "wasmtime is required on PATH" >&2
    exit 1
}

exe=$(
    cargo test --locked --lib --target wasm32-wasip1 -p falcon-fingerprint --no-run --message-format=json \
        | python3 -c '
import json, sys
found = None
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    target = msg.get("target") or {}
    if (
        msg.get("reason") == "compiler-artifact"
        and msg.get("profile", {}).get("test")
        and "falcon" in target.get("name", "")
        and msg.get("executable")
    ):
        found = msg["executable"]
if not found:
    sys.exit("cargo did not produce a falcon-fingerprint test executable")
print(found)
'
)

# Linking teevm pulls in ic-cdk's `ic0::*` imports. This test never calls them. An unknown
# import traps instead of refusing to instantiate.
wasmtime run -W unknown-imports-trap=y "$exe" -- --exact signing_is_deterministic
