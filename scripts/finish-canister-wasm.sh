#!/bin/sh
# Metadata, shrink, and gzip, in the same order as @dfinity/rust@v3.4.0.
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: finish-canister-wasm.sh <input.wasm> <candid.did> <output>" >&2
    exit 1
fi
input=$1
candid=$2
output=$3
version=$(ic-wasm --version)
if [ "$version" != "ic-wasm 1.0.0" ]; then
    echo "ic-wasm 1.0.0 required, found: $version" >&2
    exit 1
fi
command -v gzip >/dev/null
cp "$input" "$output"
ic-wasm "$output" -o "$output" metadata "cargo:version" -d "$(cargo --version)" --keep-name-section
ic-wasm "$output" -o "$output" metadata "template:type" -d "rust" --keep-name-section
ic-wasm "$output" -o "$output" metadata "candid:service" -f "$candid" -v public --keep-name-section
ic-wasm "$output" -o "$output" shrink --keep-name-section
gzip --no-name -c "$output" > "$output.tmp"
mv "$output.tmp" "$output"
