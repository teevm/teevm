---
title: Wasmi auto-dispatch is safe because Wasmtime supports tail calls
date: 2026-11-23
category: runtime
tags: [wasmi, icp, canister, wasm32, tail-calls]
---

## Decision

Wasmi 2 has a tail-call dispatcher and a portable loop. `auto-dispatch` uses the tail-call
dispatcher when LLVM will emit tail calls, and the loop otherwise. `portable-dispatch` is not
required, and enabling it would override `auto-dispatch` and force the loop on every target.

ICP's Wasm runtime is Wasmtime, which supports tail calls, so `auto-dispatch` is safe. On
`wasm32`, Wasmi treats tail calls as available only when `tail-call` is in
`CARGO_CFG_TARGET_FEATURE`. `.cargo/config.toml` passes `-C target-feature=+tail-call` for
`wasm32-unknown-unknown`. Release builds are optimized and have no debug assertions, so Wasmi
sets `wasmi_use_tail_calls` and selects the tail-call dispatcher.

Selecting that dispatcher is not enough. A handler that returns on a trap path and also
dispatches has two exits. LLVM merges them, and the wasm backend emits `call` plus `return`
instead of `return_call`. Fuel metering sits on that path, so a branch loop grows the canister
stack by one frame per instruction. `third_party/wasmi` is wasmi 2.0.2 with those handlers
changed so the trap and the next instruction share one tail call. The workspace
`[patch.crates-io]` points at that copy.

```toml
wasmi = { version = "2.0.2", default-features = false, features = ["std", "validate", "deterministic", "auto-dispatch", "prefer-btree-collections"] }
```

`prefer-btree-collections` keeps Wasmi on btree maps if hash collections are also enabled.

With neither dispatch feature, Wasmi always uses the tail-call dispatcher, including debug builds
where LLVM does not emit tail calls. That recurses and overflows the stack. `auto-dispatch` falls
back to the loop unless the target supports tail calls, the build is optimized, and debug
assertions are off (`wasmi_use_tail_calls` in Wasmi's `build.rs`).
