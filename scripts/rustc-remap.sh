#!/bin/sh
set -eu
tool=$1
shift

script_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
repo=$(CDPATH= cd -- "$script_dir/.." && pwd)
cargo_home=${CARGO_HOME:-$HOME/.cargo}

case "$tool" in
    *clippy-driver)
        real_rustc=$1
        shift
        sysroot=$("$real_rustc" --print sysroot)
        exec "$tool" "$real_rustc" \
            --remap-path-prefix "$sysroot=/toolchain" \
            --remap-path-prefix "$cargo_home=/cargo" \
            --remap-path-prefix "$repo=/repo" \
            "$@"
        ;;
    *)
        sysroot=$("$tool" --print sysroot)
        exec "$tool" \
            --remap-path-prefix "$sysroot=/toolchain" \
            --remap-path-prefix "$cargo_home=/cargo" \
            --remap-path-prefix "$repo=/repo" \
            "$@"
        ;;
esac
