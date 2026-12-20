#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
sysroot=$(rustc --print sysroot)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
remap="--remap-path-prefix=$sysroot=/toolchain --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$repo=/repo"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$remap"

exec cargo build --release --locked --target wasm32-unknown-unknown "$@"
