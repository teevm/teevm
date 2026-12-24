# teevm-hedge

`teevm-hedge` provides the shared hedge secret storage format, hybrid post-quantum HPKE provisioning (`MLKEM1024-P384` / ChaCha20-Poly1305 / HKDF-SHA256), ICP vetKD derivation helpers, and `BLAKE3-KDF` mixing used by teeVM canisters and tooling.

## Features

| Feature | Adds |
| --- | --- |
| default (none) | `HedgeSecret`, `RecordBytes`, `accept`, `check_value`, `kdf`, `ZeroizingChaCha20`, HPKE provisioning (`EphemeralProvisioningKey`, `ProvisioningKey`, `seal_provision`), and vetKD helpers (`verification_key`, `fetch_vetkey`, `symmetric_key`, `raw_rand_32`) |
| `falcon` | Deterministic FN-DSA (Falcon-1024) key generation, signing, and verification in `teevm_hedge::falcon` (`fn-dsa =0.4.0`) |
| `canister` | Controller-gated ICP canister endpoint helpers and `HedgeSlot` / `HedgeState` / `HedgeStatus` / `HedgeError` in `teevm_hedge::canister` |

## Usage

Add `teevm-hedge` to `Cargo.toml` with the features you need:

```toml
[dependencies]
teevm-hedge = { version = "0.3.0", features = ["falcon", "canister"] }
```

## License

Licensed under the [MIT License](LICENSE).
