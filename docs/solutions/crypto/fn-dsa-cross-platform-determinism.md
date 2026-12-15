---
title: fn-dsa 0.4.0 is byte-identical on x86_64 and wasm32, but pin it exactly
date: 2026-11-22
category: crypto
tags: [falcon, fn-dsa, determinism, wasm32, replicated-execution]
---

## Question

Canister replicas must produce identical signatures, and the golden tests run natively. fn-dsa
signs with hardware `f64` on x86_64 and aarch64 but with integer emulation on wasm32. Do the
results differ?

## Finding

They do not. Key generation uses only integer arithmetic, and native signing follows strict
IEEE-754 rounding. With the same seed and an RNG derived from the message, public keys and
signatures were byte-identical on x86_64 and on `wasm32-wasip1` under wasmtime 51. The probe
compiled the real `signing.rs` with `#[path]`.

## Caveats

- fn-dsa before 1.0 does not promise stable keys or signatures across releases. The 2026-07-22
  release targets a "best guess" FN-DSA draft. Pin `fn-dsa = "=0.4.0"`, and keep the golden tests
  `key_derivation_is_stable` and `signing_is_deterministic`.
- fn-dsa signing needs randomness. Derive it from the secret key, the message, and the
  implementation tag `fn-dsa-0.4.0`. Run stdout and signed programs use `fn_dsa::DOMAIN_NONE`
  (`b""`). The `public_keys` attestation context stays `teevm/v0/public-keys`. Never use the OS
  RNG in a canister.
