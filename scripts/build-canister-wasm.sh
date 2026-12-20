#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
sysroot=$(rustc --print sysroot)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
sep=$(printf '\037')

if [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
    encoded=$CARGO_ENCODED_RUSTFLAGS
elif [ -n "${RUSTFLAGS:-}" ]; then
    encoded=
    set -f
    for flag in $RUSTFLAGS; do
        encoded="${encoded:+$encoded$sep}$flag"
    done
    set +f
else
    encoded=
fi

export CARGO_ENCODED_RUSTFLAGS="${encoded:+$encoded$sep}--remap-path-prefix=$sysroot=/toolchain${sep}--remap-path-prefix=$cargo_home=/cargo${sep}--remap-path-prefix=$repo=/repo"

exec cargo build --release --locked --target wasm32-unknown-unknown "$@"
