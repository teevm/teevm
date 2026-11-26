---
title: A canister can build with the workspace and fail alone on getrandom
date: 2026-11-25
category: build-errors
module: ledger canister wasm32 build
problem_type: build_error
component: tooling
symptoms:
  - "`cargo build -p teevm-ledger --target wasm32-unknown-unknown` fails inside getrandom 0.2.17: the wasm*-unknown-unknown targets are not supported by default"
  - "`cargo check -p teevm -p teevm-ledger --target wasm32-unknown-unknown` passes on the same tree"
root_cause: config_error
resolution_type: dependency_update
severity: medium
tags: [getrandom, wasm32, cargo-features, k256, canister-build]
---

# A canister can build with the workspace and fail alone on getrandom

## Problem

The ledger canister gained `k256` with `features = ["arithmetic", "std"]` to turn threshold ECDSA
public keys into Ethereum addresses. Built alone for `wasm32-unknown-unknown`, which is how
`icp deploy` builds each canister, it stopped compiling. Built in one Cargo invocation with teeVM,
which is how `scripts/test.sh` built the canisters at the time, it compiled, so the tests would not
have noticed.

## Symptoms

- `cargo build -p teevm-ledger --target wasm32-unknown-unknown` fails in `getrandom` 0.2.17 with
  "the wasm*-unknown-unknown targets are not supported by default".
- The same tree passes `cargo check -p teevm -p teevm-ledger --target wasm32-unknown-unknown`.

## Solution

Find what pulls `getrandom` in:

```bash
cargo tree -p teevm-ledger --target wasm32-unknown-unknown -e normal -i getrandom@0.2.17
```

Here it was `k256` → `elliptic-curve` → `rand_core` 0.6, whose `std` feature enables `getrandom`.
Two changes fixed it (`src/ledger/Cargo.toml`, `src/ledger/src/lib.rs`):

- Drop `std` from `k256`. Decompressing a SEC1 point needs only `arithmetic`.
- Link the same always-failing `getrandom` backend that teeVM links, so a canister never reads OS
  randomness, whatever its dependencies enable:

```toml
[target.'cfg(target_family = "wasm")'.dependencies]
ic-dummy-getrandom-for-wasm = "0.1.0"
```

```rust
#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;
```

`scripts/test.sh` now builds each canister in its own `cargo build`, so a canister that does not build
alone fails the script.

## Why This Works

`getrandom` 0.2 refuses to compile for `wasm32-unknown-unknown` unless its `custom` or `js` feature
is on. teeVM depends on `ic-dummy-getrandom-for-wasm`, which turns on `custom` and registers a
backend that always fails. When teeVM and the ledger are built in one invocation, Cargo builds one
`getrandom` with the union of both packages' features, so the ledger compiled because of teeVM's
dependency, not its own. Built alone, it had no backend.

## Prevention

- After changing a canister's dependencies, build that canister alone for wasm32, or run
  `scripts/test.sh`, which does.
