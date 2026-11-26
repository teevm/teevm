#!/usr/bin/env bash
# Builds the canisters and the example guest, then runs the unit and PocketIC tests.
set -euo pipefail
cd "$(dirname "$0")/.."

# One canister per build, as `icp deploy` builds them: in one build, Cargo unifies the canisters'
# dependency features, which can hide a canister that does not build alone.
cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1

# The previous canister, used to upgrade a module that has empty or partial signing-key slots.
legacy_rev=4b260aabc492125b7e061b64a2dc4e5493677425
legacy_wasm="target/wasm32-unknown-unknown/release/teevm-legacy.wasm"
legacy_stamp="target/teevm-legacy.rev"
if [[ ! -f "$legacy_wasm" || "$(cat "$legacy_stamp" 2>/dev/null || true)" != "$legacy_rev" ]]; then
    legacy_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-legacy.XXXXXX")
    cleanup_legacy() {
        git worktree remove --force "$legacy_root/src" 2>/dev/null || true
        rm -rf "$legacy_root"
    }
    trap cleanup_legacy EXIT
    git worktree add --detach "$legacy_root/src" "$legacy_rev"
    cargo build --release --locked --manifest-path "$legacy_root/src/Cargo.toml" -p teevm --target wasm32-unknown-unknown --target-dir "$legacy_root/target"
    mkdir -p "$(dirname "$legacy_wasm")"
    cp "$legacy_root/target/wasm32-unknown-unknown/release/teevm.wasm" "$legacy_wasm"
    printf '%s\n' "$legacy_rev" > "$legacy_stamp"
    cleanup_legacy
    trap - EXIT
fi

# Local chains for the credit purchase tests: a regtest bitcoind and an anvil Ethereum devnet.
# Set BITCOIND_BIN and ANVIL_BIN to use your own builds instead.
bitcoin_version=27.0
foundry_version=1.10.0
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        bitcoin_platform=x86_64-linux-gnu bitcoin_sha256=2a6974c5486f528793c79d42694b5987401e4a43c97f62b1383abf35bcee44a8
        foundry_platform=linux_amd64 foundry_sha256=90729233bd9a683b872783ae2e3217fb56876fa2a3c37185f13e39dca8525041 ;;
    Linux-aarch64 | Linux-arm64)
        bitcoin_platform=aarch64-linux-gnu bitcoin_sha256=cb35e250ae9d0328aa90e7aad0b877ed692597420a1092e8ab1a5dd756209722
        foundry_platform=linux_arm64 foundry_sha256=1ab8802cd11919914ee36ac57c6ca19b27a4b9b0a749f6fe2b9771f78fc83ec0 ;;
    Darwin-x86_64)
        bitcoin_platform=x86_64-apple-darwin bitcoin_sha256=e1efd8c4605b2aabc876da93b6eee2bedd868ce7d1f02b0220c1001f903b3e2c
        foundry_platform=darwin_amd64 foundry_sha256=2eb2cec0fac81589761342753dc9829504e303730724798cf34f26155dff6492 ;;
    Darwin-arm64)
        bitcoin_platform=arm64-apple-darwin bitcoin_sha256=1d9d9b837297a73fc7a3b1cfed376644e3fa25c4e1672fbc143d5946cb52431d
        foundry_platform=darwin_arm64 foundry_sha256=884b2c0c1e5d73f903897a496e7516814fe68b27d2b7df1088e60e4a5ba9ef1a ;;
    *) bitcoin_platform="" foundry_platform="" ;;
esac

# Downloads a release archive, checks its SHA-256, and extracts one file from it into $2.
fetch_tool() {
    local url=$1 directory=$2 sha256=$3 member=$4 strip=$5 archive
    if [[ -x "$directory/$(basename "$member")" ]]; then
        return
    fi
    archive=$(mktemp "${TMPDIR:-/tmp}/teevm-tool.XXXXXX")
    curl -fsSL "$url" -o "$archive"
    if command -v sha256sum >/dev/null; then
        echo "$sha256  $archive" | sha256sum -c --quiet -
    else
        echo "$sha256  $archive" | shasum -a 256 -c --quiet -
    fi
    mkdir -p "$directory"
    tar -xzf "$archive" -C "$directory" --strip-components "$strip" "$member"
    rm -f "$archive"
}

if [[ -z "${BITCOIND_BIN:-}" ]]; then
    [[ -n "$bitcoin_platform" ]] || { echo "no pinned bitcoind for this platform; set BITCOIND_BIN" >&2; exit 1; }
    fetch_tool "https://bitcoincore.org/bin/bitcoin-core-$bitcoin_version/bitcoin-$bitcoin_version-$bitcoin_platform.tar.gz" \
        "target/tools/bitcoin-$bitcoin_version" "$bitcoin_sha256" "bitcoin-$bitcoin_version/bin/bitcoind" 2
    export BITCOIND_BIN="$PWD/target/tools/bitcoin-$bitcoin_version/bitcoind"
fi
if [[ -z "${ANVIL_BIN:-}" ]]; then
    [[ -n "$foundry_platform" ]] || { echo "no pinned anvil for this platform; set ANVIL_BIN" >&2; exit 1; }
    fetch_tool "https://github.com/foundry-rs/foundry/releases/download/v$foundry_version/foundry_v${foundry_version}_$foundry_platform.tar.gz" \
        "target/tools/foundry-$foundry_version" "$foundry_sha256" anvil 0
    export ANVIL_BIN="$PWD/target/tools/foundry-$foundry_version/anvil"
fi

cargo test --locked --workspace "$@"
