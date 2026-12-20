#!/usr/bin/env bash
# Queries attestation_key from the deployed teeVM canister, verifies its IC state-tree
# certificate against the IC root key and canister id, and prints or writes the verified
# pinned Falcon-1024 attestation key.
#
# Run after a reinstall that rotates the attestation key or changes canister ids:
#   ./scripts/export-attestation-key.sh --write
# See `./scripts/export-attestation-key.sh --help` for offline verification and custom endpoint flags.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
if [[ -z "${RUSTUP_TOOLCHAIN:-}" ]]; then
    RUSTUP_TOOLCHAIN=$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$repo_root/rust-toolchain.toml")
    export RUSTUP_TOOLCHAIN
fi
exec cargo run --quiet --locked --manifest-path "$repo_root/Cargo.toml" -p teevm-client --example export_attestation_key -- "$@"
