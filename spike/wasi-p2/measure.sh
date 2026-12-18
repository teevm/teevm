#!/bin/sh
# Rebuild the sha256-preimage guests and print sizes.
# Fuel and validation come from `cargo run --release` in this directory.
# The program-canister image comes from:
#   cargo build --locked -p teevm --features spike-measure --bin spike-measure
#   ./target/debug/spike-measure <wasm> <out>
set -eu
cd "$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)"
rustup target add wasm32-wasip2 >/dev/null
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
cargo build --release --locked -p sha256-preimage --target wasm32-wasip2
python3 spike/wasi-p2/count_lines.py
exec cargo run --release --locked --manifest-path spike/wasi-p2/Cargo.toml -- \
  target/wasm32-wasip1/release/sha256-preimage.wasm \
  target/wasm32-wasip2/release/sha256-preimage.wasm \
  /tmp/p2-extract
