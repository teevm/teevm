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

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        wasmtime_target=x86_64-linux
        wasmtime_sha256=e612cc8230a5c48671944e35d5f49ebe485c4280ab5caed201ec52b6e5f6ebfe
        ;;
    Linux-aarch64 | Linux-arm64)
        wasmtime_target=aarch64-linux
        wasmtime_sha256=fdf4d72d805860fe370c1f97d4ff92558525f817a58d0f0020add8479bc6f875
        ;;
    Darwin-x86_64)
        wasmtime_target=x86_64-macos
        wasmtime_sha256=510bc1f89269edaeac11f2d030cc90fe72775f8a854eb0b80ac3f82823390d5e
        ;;
    Darwin-arm64)
        wasmtime_target=aarch64-macos
        wasmtime_sha256=69412c86047507c7d450f50e225f2ef5225b1b6488243e028d82e20a7445e601
        ;;
    *) wasmtime_target="" ;;
esac

wasmtime_bin=${TEEVM_WASMTIME:-}
if [[ -z "$wasmtime_bin" ]]; then
    [[ -n "$wasmtime_target" ]] || { echo "no pinned Wasmtime for this platform; set TEEVM_WASMTIME" >&2; exit 1; }
    tools="target/tools/wasmtime-$wasmtime_version-$wasmtime_target"
    if [[ ! -x "$tools/wasmtime" ]]; then
        archive=$(mktemp "${TMPDIR:-/tmp}/teevm-wasmtime.XXXXXX")
        curl -fsSL "https://github.com/bytecodealliance/wasmtime/releases/download/v${wasmtime_version}/wasmtime-v${wasmtime_version}-${wasmtime_target}.tar.xz" -o "$archive"
        if command -v sha256sum >/dev/null; then
            echo "$wasmtime_sha256  $archive" | sha256sum -c --quiet -
        else
            echo "$wasmtime_sha256  $archive" | shasum -a 256 -c --quiet -
        fi
        mkdir -p "$tools"
        tar -xJf "$archive" -C "$tools" --strip-components=1
        rm -f "$archive"
    fi
    wasmtime_bin="$PWD/$tools/wasmtime"
fi

rustup target add wasm32-unknown-unknown wasm32-wasip3
cargo build --release --locked -p teevm-wasi-p3 --target wasm32-wasip3
cargo build --release --locked -p teevm-wasi-p3 --no-default-features --features component --target wasm32-unknown-unknown --target-dir target/wasi-verify
cargo build --release --locked -p teevm-cli --target wasm32-wasip3
cargo build --release --locked -p teevm-wasi-p3 --target wasm32-wasip3 --features test-overrides --target-dir target/wasi-test
cargo build --release --locked -p teevm-cli --target wasm32-wasip3 --features test-overrides --target-dir target/wasi-test

"$node_bin" "$(dirname "$node_bin")/npm" install --prefix clients/wasi-p3 --no-fund --no-audit
jco="clients/wasi-p3/node_modules/.bin/jco"
"$jco" --version | grep -F "$jco_version"

verify_wasm="target/wasi-verify/teevm_verify.wasm"
"$jco" new target/wasi-verify/wasm32-unknown-unknown/release/teevm_wasi_p3.wasm -o "$verify_wasm"
if command -v wasm-tools >/dev/null 2>&1; then
    verify_wit=$(wasm-tools component wit "$verify_wasm")
else
    verify_wit=$("$jco" wit "$verify_wasm")
fi
printf '%s\n' "$verify_wit" | grep -q 'export teevm:verify/verify@0.1.0;'
if printf '%s\n' "$verify_wit" | grep -Eq 'wasi:http|wasi:random|wasi:cli|wasi:clocks|async'; then
    echo "verify-only component imported forbidden WASI or async interface:" >&2
    printf '%s\n' "$verify_wit" >&2
    exit 1
fi

jco_verify_dir="clients/wasi-p3/dist-verify"
rm -rf "$jco_verify_dir"
"$jco" transpile "$verify_wasm" -o "$jco_verify_dir" --name teevm-verify
TEEVM_VERIFY_JCO_DIR="$PWD/$jco_verify_dir" "$node_bin" clients/wasi-p3/tests/verify-node.mjs

# Build a second verify-only component with the deterministic test-vector key baked in.
vector_key=$("$node_bin" -e 'console.log(JSON.parse(require("node:fs").readFileSync("clients/wasi-p3/tests/proof-vector.json","utf8")).attestationKey)')
TEEVM_ATTESTATION_KEY="$vector_key" cargo build --release --locked -p teevm-wasi-p3 --no-default-features --features component,test-overrides --target wasm32-unknown-unknown --target-dir target/wasi-verify-test
verify_test_wasm="target/wasi-verify-test/teevm_verify.wasm"
"$jco" new target/wasi-verify-test/wasm32-unknown-unknown/release/teevm_wasi_p3.wasm -o "$verify_test_wasm"
jco_verify_test_dir="clients/wasi-p3/dist-verify-test"
rm -rf "$jco_verify_test_dir"
"$jco" transpile "$verify_test_wasm" -o "$jco_verify_test_dir" --name teevm-verify
TEEVM_VERIFY_JCO_DIR="$PWD/$jco_verify_test_dir" "$node_bin" clients/wasi-p3/tests/verify-node.mjs
rm -rf "$jco_verify_test_dir"

jco_dir="clients/wasi-p3/dist"
rm -rf "$jco_dir"
"$jco" transpile target/wasm32-wasip3/release/teevm_wasi_p3.wasm -o "$jco_dir" --name teevm

TEEVM_JCO_DIR="$PWD/$jco_dir" TEEVM_VERIFY_JCO_DIR="$PWD/$jco_verify_dir" "$node_bin" clients/wasi-p3/tests/browser-check.mjs
(
    cd clients/wasi-p3
    npx tsc --strict --noEmit --target es2022 --module nodenext --moduleResolution nodenext js/client.d.ts js/verify.d.ts
)

jco_test_dir="clients/wasi-p3/dist-test"
rm -rf "$jco_test_dir"
"$jco" transpile target/wasi-test/wasm32-wasip3/release/teevm_wasi_p3.wasm -o "$jco_test_dir" --name teevm

export TEEVM_WASI_E2E=1
export TEEVM_NODE="$node_bin"
export TEEVM_WASMTIME="$wasmtime_bin"
export TEEVM_CLI_WASM="$PWD/target/wasi-test/wasm32-wasip3/release/teevm_cli.wasm"
export TEEVM_JCO_DIR="$PWD/$jco_test_dir"
case "$wasmtime_bin" in
    */*) export PATH="$(cd "$(dirname "$wasmtime_bin")" && pwd):$PATH" ;;
esac
bash scripts/test-install.sh
source scripts/pocket-ic-cleanup.sh
pocket_ic_cleanup_enable
pocket_ic_run cargo test --locked -p teevm-wasi-e2e --test pocket -- --nocapture
