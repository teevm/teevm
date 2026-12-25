---
title: Wasmi uses the Wasmi 1.0 switch-loop
date: 2026-11-22
category: runtime
tags: [wasmi, icp, canister, wasm32, dispatch]
---

Historical note: teeVM no longer embeds Wasmi. Deployed guests now run in dedicated per-program
canisters ([`docs/guest-program-canisters.md`](../../guest-program-canisters.md)), and host-side
guest tests run on Wasmtime. What follows is the historical Wasmi dispatch decision.

## Decision

Wasmi 2 can dispatch instructions in several ways. The switch-loop is the one Wasmi 1.0 used.
`portable-dispatch` and `indirect-dispatch` together select it: execution is a loop that matches
on opcodes, and the bytecode stores opcodes rather than function pointers.

`portable-dispatch` by itself is a different loop. It calls a function pointer stored in the
bytecode. Both features are enabled so the canister and the native tests use the switch-loop.

`prefer-btree-collections` keeps Wasmi on btree maps. It does not change dispatch.

```toml
wasmi = { version = "2.0.2", default-features = false, features = ["std", "validate", "deterministic", "portable-dispatch", "indirect-dispatch", "prefer-btree-collections"] }
```
