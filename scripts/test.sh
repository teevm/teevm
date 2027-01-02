#!/usr/bin/env bash
# Builds the canisters and the example guest, then runs the unit and PocketIC tests.
set -euo pipefail
cd "$(dirname "$0")/.."

# One canister per build, as `icp deploy` builds them: in one build, Cargo unifies the canisters'
# dependency features, which can hide a canister that does not build alone.
cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked --manifest-path src/signer/Cargo.toml --target wasm32-unknown-unknown --target-dir target
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
cargo build --release --locked -p btc-sighash --target wasm32-wasip1

# The ledger at 8719e40, so an upgrade test can install that build, write an account and an empty
# payment config, and then upgrade to this one.
ledger_base_rev=8719e404df1b66de72976938e0f80080abdf6e35
ledger_base_wasm="target/wasm32-unknown-unknown/release/teevm_ledger_8719e40.wasm"
ledger_base_stamp="target/teevm-ledger-8719e40.rev"
if [[ ! -f "$ledger_base_wasm" || "$(cat "$ledger_base_stamp" 2>/dev/null || true)" != "$ledger_base_rev" ]]; then
    ledger_base_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-ledger-base.XXXXXX")
    cleanup_ledger_base() {
        git worktree remove --force "$ledger_base_root/src" 2>/dev/null || true
        rm -rf "$ledger_base_root"
    }
    trap cleanup_ledger_base EXIT
    git worktree add --detach "$ledger_base_root/src" "$ledger_base_rev"
    cargo build --release --locked --manifest-path "$ledger_base_root/src/Cargo.toml" -p teevm-ledger --target wasm32-unknown-unknown --target-dir "$ledger_base_root/target"
    mkdir -p "$(dirname "$ledger_base_wasm")"
    cp "$ledger_base_root/target/wasm32-unknown-unknown/release/teevm_ledger.wasm" "$ledger_base_wasm"
    printf '%s\n' "$ledger_base_rev" > "$ledger_base_stamp"
    cleanup_ledger_base
    trap - EXIT
fi
export TEEVM_LEDGER_BASE_WASM="$PWD/$ledger_base_wasm"

# The ledger at f6c57a6, so an upgrade test can populate balances, payment config, credited
# deposits, authorized chargers, and open reservations, then upgrade to this build.
ledger_f6c57a6_rev=f6c57a605dbfed6b5fd98928cd73bc5133eff843
ledger_f6c57a6_wasm="target/wasm32-unknown-unknown/release/teevm_ledger_f6c57a6.wasm"
ledger_f6c57a6_stamp="target/teevm-ledger-f6c57a6.rev"
if [[ ! -f "$ledger_f6c57a6_wasm" || "$(cat "$ledger_f6c57a6_stamp" 2>/dev/null || true)" != "$ledger_f6c57a6_rev" ]]; then
    ledger_f6c57a6_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-ledger-f6c57a6.XXXXXX")
    cleanup_ledger_f6c57a6() {
        git worktree remove --force "$ledger_f6c57a6_root/src" 2>/dev/null || true
        rm -rf "$ledger_f6c57a6_root"
    }
    trap cleanup_ledger_f6c57a6 EXIT
    git worktree add --detach "$ledger_f6c57a6_root/src" "$ledger_f6c57a6_rev"
    cargo build --release --locked --manifest-path "$ledger_f6c57a6_root/src/Cargo.toml" -p teevm-ledger --target wasm32-unknown-unknown --target-dir "$ledger_f6c57a6_root/target"
    mkdir -p "$(dirname "$ledger_f6c57a6_wasm")"
    cp "$ledger_f6c57a6_root/target/wasm32-unknown-unknown/release/teevm_ledger.wasm" "$ledger_f6c57a6_wasm"
    printf '%s\n' "$ledger_f6c57a6_rev" > "$ledger_f6c57a6_stamp"
    cleanup_ledger_f6c57a6
    trap - EXIT
fi
export TEEVM_LEDGER_F6C57A6_WASM="$PWD/$ledger_f6c57a6_wasm"

# The ledger at 5c01d36 (main with Memory 7 rate limit and withdraw_eth, prior to Base USDC), so
# upgrade tests can install that build with Ethereum config, claimed deposits, and rate-limit state,
# then upgrade.
ledger_5c01d36_rev=5c01d36435bf0a62d50b46423ce590bb6a187e37
ledger_5c01d36_wasm="target/wasm32-unknown-unknown/release/teevm_ledger_5c01d36.wasm"
ledger_5c01d36_stamp="target/teevm-ledger-5c01d36.rev"
if [[ ! -f "$ledger_5c01d36_wasm" || "$(cat "$ledger_5c01d36_stamp" 2>/dev/null || true)" != "$ledger_5c01d36_rev" ]]; then
    ledger_5c01d36_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-ledger-5c01d36.XXXXXX")
    cleanup_ledger_5c01d36() {
        git worktree remove --force "$ledger_5c01d36_root/src" 2>/dev/null || true
        rm -rf "$ledger_5c01d36_root"
    }
    trap cleanup_ledger_5c01d36 EXIT
    git worktree add --detach "$ledger_5c01d36_root/src" "$ledger_5c01d36_rev"
    cargo build --release --locked --manifest-path "$ledger_5c01d36_root/src/Cargo.toml" -p teevm-ledger --target wasm32-unknown-unknown --target-dir "$ledger_5c01d36_root/target"
    mkdir -p "$(dirname "$ledger_5c01d36_wasm")"
    cp "$ledger_5c01d36_root/target/wasm32-unknown-unknown/release/teevm_ledger.wasm" "$ledger_5c01d36_wasm"
    printf '%s\n' "$ledger_5c01d36_rev" > "$ledger_5c01d36_stamp"
    cleanup_ledger_5c01d36
    trap - EXIT
fi
export TEEVM_LEDGER_5C01D36_WASM="$PWD/$ledger_5c01d36_wasm"

# The ledger at c15fc01 (main with Base USDC, Memory 8 and Memory 9, prior to deposit watcher
# support), so upgrade tests can install that build with Ethereum and Base state, then upgrade.
ledger_c15fc01_rev=c15fc01bafa11c4c9846a920af0c1b8322f8cd44
ledger_c15fc01_wasm="target/wasm32-unknown-unknown/release/teevm_ledger_c15fc01.wasm"
ledger_c15fc01_stamp="target/teevm-ledger-c15fc01.rev"
if [[ ! -f "$ledger_c15fc01_wasm" || "$(cat "$ledger_c15fc01_stamp" 2>/dev/null || true)" != "$ledger_c15fc01_rev" ]]; then
    ledger_c15fc01_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-ledger-c15fc01.XXXXXX")
    cleanup_ledger_c15fc01() {
        git worktree remove --force "$ledger_c15fc01_root/src" 2>/dev/null || true
        rm -rf "$ledger_c15fc01_root"
    }
    trap cleanup_ledger_c15fc01 EXIT
    git worktree add --detach "$ledger_c15fc01_root/src" "$ledger_c15fc01_rev"
    cargo build --release --locked --manifest-path "$ledger_c15fc01_root/src/Cargo.toml" -p teevm-ledger --target wasm32-unknown-unknown --target-dir "$ledger_c15fc01_root/target"
    mkdir -p "$(dirname "$ledger_c15fc01_wasm")"
    cp "$ledger_c15fc01_root/target/wasm32-unknown-unknown/release/teevm_ledger.wasm" "$ledger_c15fc01_wasm"
    printf '%s\n' "$ledger_c15fc01_rev" > "$ledger_c15fc01_stamp"
    cleanup_ledger_c15fc01
    trap - EXIT
fi
export TEEVM_LEDGER_C15FC01_WASM="$PWD/$ledger_c15fc01_wasm"

# The ledger at 6352d58 (main with claimer Memory 10 and credited-tx cache Memory 11, prior to
# delegated-claim GCRA Memory 12), so upgrade tests can verify a clean upgrade from main.
ledger_6352d58_rev=6352d585d87a21cf1f9c183bef4fbf35eb98a6b8
ledger_6352d58_wasm="target/wasm32-unknown-unknown/release/teevm_ledger_6352d58.wasm"
ledger_6352d58_stamp="target/teevm-ledger-6352d58.rev"
if [[ ! -f "$ledger_6352d58_wasm" || "$(cat "$ledger_6352d58_stamp" 2>/dev/null || true)" != "$ledger_6352d58_rev" ]]; then
    ledger_6352d58_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-ledger-6352d58.XXXXXX")
    cleanup_ledger_6352d58() {
        git worktree remove --force "$ledger_6352d58_root/src" 2>/dev/null || true
        rm -rf "$ledger_6352d58_root"
    }
    trap cleanup_ledger_6352d58 EXIT
    git worktree add --detach "$ledger_6352d58_root/src" "$ledger_6352d58_rev"
    cargo build --release --locked --manifest-path "$ledger_6352d58_root/src/Cargo.toml" -p teevm-ledger --target wasm32-unknown-unknown --target-dir "$ledger_6352d58_root/target"
    mkdir -p "$(dirname "$ledger_6352d58_wasm")"
    cp "$ledger_6352d58_root/target/wasm32-unknown-unknown/release/teevm_ledger.wasm" "$ledger_6352d58_wasm"
    printf '%s\n' "$ledger_6352d58_rev" > "$ledger_6352d58_stamp"
    cleanup_ledger_6352d58
    trap - EXIT
fi
export TEEVM_LEDGER_6352D58_WASM="$PWD/$ledger_6352d58_wasm"

# The ledger at 7398de5 (v0.5.0 on main, prior to deposit history, deposit address registry, and
# accounts listing), so upgrade tests can verify a clean upgrade from main.
ledger_7398de5_rev=7398de51a39dbda3437311fad72779416eae4576
ledger_7398de5_wasm="target/wasm32-unknown-unknown/release/teevm_ledger_7398de5.wasm"
ledger_7398de5_stamp="target/teevm-ledger-7398de5.rev"
if [[ ! -f "$ledger_7398de5_wasm" || "$(cat "$ledger_7398de5_stamp" 2>/dev/null || true)" != "$ledger_7398de5_rev" ]]; then
    ledger_7398de5_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-ledger-7398de5.XXXXXX")
    cleanup_ledger_7398de5() {
        git worktree remove --force "$ledger_7398de5_root/src" 2>/dev/null || true
        rm -rf "$ledger_7398de5_root"
    }
    trap cleanup_ledger_7398de5 EXIT
    git worktree add --detach "$ledger_7398de5_root/src" "$ledger_7398de5_rev"
    cargo build --release --locked --manifest-path "$ledger_7398de5_root/src/Cargo.toml" -p teevm-ledger --target wasm32-unknown-unknown --target-dir "$ledger_7398de5_root/target"
    mkdir -p "$(dirname "$ledger_7398de5_wasm")"
    cp "$ledger_7398de5_root/target/wasm32-unknown-unknown/release/teevm_ledger.wasm" "$ledger_7398de5_wasm"
    printf '%s\n' "$ledger_7398de5_rev" > "$ledger_7398de5_stamp"
    cleanup_ledger_7398de5
    trap - EXIT
fi
export TEEVM_LEDGER_7398DE5_WASM="$PWD/$ledger_7398de5_wasm"

# teeVM at c320f92, so an upgrade test can install that build.
prior_rev=c320f923582aad5d2c74b808114de1e267aa80ec
prior_wasm="target/wasm32-unknown-unknown/release/teevm_c320f92.wasm"
prior_stamp="target/teevm-c320f92.rev"
if [[ ! -f "$prior_wasm" || "$(cat "$prior_stamp" 2>/dev/null || true)" != "$prior_rev" ]]; then
    prior_root=$(mktemp -d "${TMPDIR:-/tmp}/teevm-c320f92.XXXXXX")
    cleanup_prior() {
        git worktree remove --force "$prior_root/src" 2>/dev/null || true
        rm -rf "$prior_root"
    }
    trap cleanup_prior EXIT
    git worktree add --detach "$prior_root/src" "$prior_rev"
    cargo build --release --locked --manifest-path "$prior_root/src/Cargo.toml" -p teevm --target wasm32-unknown-unknown --target-dir "$prior_root/target"
    mkdir -p "$(dirname "$prior_wasm")"
    cp "$prior_root/target/wasm32-unknown-unknown/release/teevm.wasm" "$prior_wasm"
    printf '%s\n' "$prior_rev" > "$prior_stamp"
    cleanup_prior
    trap - EXIT
fi
export TEEVM_C320F92_WASM="$PWD/$prior_wasm"

# An anvil Ethereum devnet for the credit purchase tests. Set ANVIL_BIN to use your own build.
foundry_version=1.10.0
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) foundry_platform=linux_amd64 foundry_sha256=90729233bd9a683b872783ae2e3217fb56876fa2a3c37185f13e39dca8525041 ;;
    Linux-aarch64 | Linux-arm64) foundry_platform=linux_arm64 foundry_sha256=1ab8802cd11919914ee36ac57c6ca19b27a4b9b0a749f6fe2b9771f78fc83ec0 ;;
    Darwin-x86_64) foundry_platform=darwin_amd64 foundry_sha256=2eb2cec0fac81589761342753dc9829504e303730724798cf34f26155dff6492 ;;
    Darwin-arm64) foundry_platform=darwin_arm64 foundry_sha256=884b2c0c1e5d73f903897a496e7516814fe68b27d2b7df1088e60e4a5ba9ef1a ;;
    *) foundry_platform="" ;;
esac
if [[ -z "${ANVIL_BIN:-}" ]]; then
    [[ -n "$foundry_platform" ]] || { echo "no pinned anvil for this platform; set ANVIL_BIN" >&2; exit 1; }
    tools="target/tools/foundry-$foundry_version"
    if [[ ! -x "$tools/anvil" ]]; then
        archive=$(mktemp "${TMPDIR:-/tmp}/teevm-foundry.XXXXXX")
        curl -fsSL "https://github.com/foundry-rs/foundry/releases/download/v$foundry_version/foundry_v${foundry_version}_$foundry_platform.tar.gz" -o "$archive"
        if command -v sha256sum >/dev/null; then
            echo "$foundry_sha256  $archive" | sha256sum -c --quiet -
        else
            echo "$foundry_sha256  $archive" | shasum -a 256 -c --quiet -
        fi
        mkdir -p "$tools"
        tar -xzf "$archive" -C "$tools" anvil
        rm -f "$archive"
    fi
    export ANVIL_BIN="$PWD/$tools/anvil"
fi

source scripts/pocket-ic-cleanup.sh
pocket_ic_cleanup_enable

if [[ ! -d workers/deposit-watcher/node_modules ]]; then
    npm ci --prefix workers/deposit-watcher --no-fund --no-audit
fi

bash scripts/test-pocket-ic-cleanup.sh
bash scripts/test-deploy-guards.sh
pocket_ic_run cargo test --locked --workspace "$@"
cargo test --locked -p teevm-core --no-default-features "$@"
cargo test --locked -p teevm-core --no-default-features --features verify "$@"
cargo test --locked -p teevm-core --no-default-features --features verify,ic-cert "$@"
cargo test --locked -p teevm-wasi-p3 --no-default-features "$@"
vector_key="$(python3 -c 'import json; print(json.load(open("clients/wasi-p3/tests/proof-vector.json"))["attestationKey"])')"
TEEVM_ATTESTATION_KEY="$vector_key" cargo test --locked -p teevm-core --no-default-features --features test-overrides "$@"
TEEVM_ATTESTATION_KEY="$vector_key" cargo test --locked -p teevm-core --no-default-features --features verify,test-overrides "$@"
TEEVM_ATTESTATION_KEY="$vector_key" cargo test --locked -p teevm-core --features test-overrides "$@"
TEEVM_ATTESTATION_KEY="$vector_key" cargo test --locked -p teevm-wasi-p3 --no-default-features --features test-overrides "$@"
TEEVM_ATTESTATION_KEY="$vector_key" cargo test --locked -p teevm-wasi-p3 --features test-overrides "$@"
pocket_ic_run cargo test --locked -p teevm-client --features test-overrides "$@"
pocket_ic_run cargo test --locked --manifest-path src/signer/Cargo.toml --target-dir target "$@"
pocket_ic_run bash scripts/test-wasi.sh
