---
title: Wasmi 2 overflows the stack in wasm32 canisters unless portable-dispatch is enabled
date: 2026-11-22
category: runtime
tags: [wasmi, icp, canister, wasm32, stack-overflow]
---

## Symptom

Guests that ran more than a few thousand instructions crashed the test process with a stack
overflow. Short guests passed, which hid the problem.

## Root cause

Wasmi 2.0 has two instruction dispatchers. With `default-features = false` and neither
`auto-dispatch` nor `portable-dispatch` enabled, it always uses the tail-call dispatcher. That is
only safe when LLVM actually emits tail calls: on targets with tail-call support, with an
optimizing build, and without debug assertions (see `wasmi_use_tail_calls` in Wasmi's
`build.rs`). `wasm32-unknown-unknown` does not enable the `tail-call` target feature, so a canister
build gets plain recursion and overflows the canister stack in production too. Debug test builds
fail the same way on any host.

## Fix

```toml
wasmi = { version = "2.0.2", default-features = false, features = ["std", "validate", "deterministic", "portable-dispatch"] }
```

`portable-dispatch` uses a loop on every target, so the canister and the native tests exercise the
same dispatcher. A tight-loop guest that runs to the fuel limit is a good regression test.
