#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

wasmtime_version=51.0.2
jco_version=1.44.0
node_bin=${TEEVM_NODE:-}
if [[ -z "$node_bin" ]]; then
    if command -v node >/dev/null && node -e 'process.exit(typeof WebAssembly.Suspending === "function" ? 0 : 1)'; then
        node_bin=$(command -v node)
    else
        echo "Node with WebAssembly JSPI is required" >&2
        exit 1
    fi
fi

wasmtime_bin=${TEEVM_WASMTIME:-}
if [[ -z "$wasmtime_bin" ]]; then
    tools="target/tools/wasmtime-$wasmtime_version"
    if [[ ! -x "$tools/wasmtime" ]]; then
        archive=$(mktemp "${TMPDIR:-/tmp}/teevm-wasmtime.XXXXXX")
        curl -fsSL "https://github.com/bytecodealliance/wasmtime/releases/download/v${wasmtime_version}/wasmtime-v${wasmtime_version}-x86_64-linux.tar.xz" -o "$archive"
        mkdir -p "$tools"
        tar -xJf "$archive" -C "$tools" --strip-components=1
        rm -f "$archive"
    fi
    wasmtime_bin="$PWD/$tools/wasmtime"
fi

rustup target add wasm32-wasip3
cargo build --release --locked -p teevm-wasi-p3 --target wasm32-wasip3
cargo build --release --locked -p teevm-cli --target wasm32-wasip3

"$node_bin" "$(dirname "$node_bin")/npm" install --prefix clients/wasi-p3 --no-fund --no-audit
jco="clients/wasi-p3/node_modules/.bin/jco"
"$jco" --version | grep -F "$jco_version"
jco_dir="clients/wasi-p3/dist"
rm -rf "$jco_dir"
"$jco" transpile target/wasm32-wasip3/release/teevm_wasi_p3.wasm -o "$jco_dir" --name teevm

TEEVM_JCO_DIR="$PWD/$jco_dir" "$node_bin" clients/wasi-p3/tests/browser-check.mjs
(
    cd clients/wasi-p3
    npx tsc --strict --noEmit --target es2022 --module nodenext --moduleResolution nodenext js/client.d.ts
)

export TEEVM_WASI_E2E=1
export TEEVM_NODE="$node_bin"
export TEEVM_WASMTIME="$wasmtime_bin"
export TEEVM_CLI_WASM="$PWD/target/wasm32-wasip3/release/teevm_cli.wasm"
export TEEVM_JCO_DIR="$PWD/$jco_dir"
cargo test --locked -p teevm-wasi-e2e --test pocket -- --nocapture
