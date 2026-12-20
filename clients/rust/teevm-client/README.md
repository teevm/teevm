# teevm-client

`teevm-client` is the native teeVM client. It wraps [`teevm-core`](../teevm-core/README.md) with `ic-agent`, PEM and raw-key identities, and the mainnet canister ids.

## When to use this crate

Use `teevm-client` from a native Rust program that talks to teeVM over HTTP. Use `teevm-core` when you need a custom transport, a `wasm32` build, or only the offline checks.

`TeevmClient::mainnet` talks to `https://ic0.app` with the mainnet teeVM canister, the mainnet ledger, the mainnet IC root key, and the pinned mainnet Falcon-1024 attestation key (`AttestationKey::pinned()`). By default, `public_keys` and `run` verify directly against the pinned key without a cold-start `attestation_key()` query and reject unexpected key swaps. Call `with_pinned_attestation_keys(...)` for rotation or `with_ic_certificate_attestation()` to opt into IC-certificate fetching.

## Trust assumptions

A verified result rests on three keys. Skip any one of them and a replica can forge the result.

1. **IC root key.** `TeevmClient::mainnet` pins `RootKey::mainnet()`. `ic-agent` uses that key for replica responses. `attestation_key` checks the IC certificate against the same key.
2. **Subnet certificate.** `attestation_key` verifies the CBOR certificate under the root key. The timestamp must fall within `CERTIFICATE_MAX_AGE` of the client clock. A delegated certificate must list canister ranges that contain the teeVM canister id. Certified data must equal `attestation_key_hash` of the Falcon-1024 key.
3. **teeVM attestation key.** The certified Falcon-1024 key signs `public_keys` replies. `run` then checks stdout signatures under those attested scheme keys. The attestation key identifies the canister, the vetKD key name, and the hedge secret `S`. Controllers can upgrade the canister. Check the certified module hash and the controller set before you pin a key.

`prices` and `module_metadata` are uncertified queries. Treat those replies as hints.

Confidentiality of the private input also needs a confidential ICP subnet. Controllers can read canister memory after an upgrade. The repository [`DESIGN.md`](../../../DESIGN.md#trust-model) states the full trust model.

## Identities

Paid calls need a non-anonymous principal. Load a PKCS#8 PEM, an Ed25519 seed, or a secp256k1 secret. `icp identity new` writes secp256k1 PKCS#8 PEM.

```rust
use teevm_client::{TeevmClient, identity_ed25519, identity_from_pem, identity_secp256k1};

let pem = std::fs::read("identity.pem")?;
let from_pem = identity_from_pem(&pem)?;
let from_seed = identity_ed25519(ed25519_seed);
let from_secp = identity_secp256k1(secp256k1_secret)?;

let client = TeevmClient::mainnet(from_pem)?;
```

`identity_ed25519` and `identity_secp256k1` wipe the secret bytes after they build the identity.

## Deploy

`TeevmClient::deploy` takes uncompressed Wasm and deploys an immutable module.

```rust
let wasm = std::fs::read("guest.wasm")?;
let vk = client.deploy(&wasm).await?;
```

Use `deploy_gzip` to gzip the wire payload. Use `deploy_built` with `updatable_first` or `updatable_replace` for an updatable module.

The caller needs a credit account on the ledger. `ledger_balance` returns that balance in microcents.

## Sealed run

`TeevmClient::run` draws OS randomness, loads attested public keys, prepares, seals the plaintext to the caller, runs the guest, and checks each signature. The default scheme is Falcon-1024. The default signing nonce is 32 zero bytes.

```rust
let ran = client.run(vk, &private_input).await?;
```

`run_with` takes `RunOptions` for `nonce`, `signing_nonce`, `schemes`, and `expected_stdout`. Seal to the principal of this client's identity. That principal is the immediate caller of `run`.

## Offline verification

`attestation_key`, `public_keys`, and `run` already verify their replies. You can repeat all three checks in one call with `verify_proof`, verify against the pinned mainnet key (or a rotation key list) with `verify_pinned_proof`, or run `verify_attestation_key`, `verify_public_keys`, and `verify_stdout` separately with no network. If you only verify proofs offline, depend on `teevm-core` with `default-features = false, features = ["verify"]` (no `ic-cert`, BLS12-381, CBOR, or wall clock); add `ic-cert` only if you also verify IC state-tree certificates.

```rust
use teevm_client::{
    CERTIFICATE_MAX_AGE, Proof, verify_attestation_key, verify_proof, verify_public_keys,
    verify_stdout,
};

let checked = verify_proof(&Proof {
    attestation_key: attestation.public_key(),
    certificate: attestation.certificate(),
    canister_id: teevm,
    root_key: Some(&root_key),
    now_ns,
    max_age_ns: None,
    vk,
    signing_nonce,
    public_keys: ran.public_keys(),
    attestation: ran.attestation(),
    committed: ran.committed(),
    signatures: ran.signatures(),
})?;
let _ = checked.committed();

let verified = verify_attestation_key(
    attestation.public_key(),
    attestation.certificate(),
    &teevm,
    &root_key,
    now_ns,
    CERTIFICATE_MAX_AGE,
)?;

assert!(verify_public_keys(
    verified.public_key(),
    &vk,
    &signing_nonce,
    teevm.as_slice(),
    keys.keys(),
    keys.attestation(),
));

assert!(verify_stdout(
    SignatureScheme::Ed25519,
    &ran.public_keys()[&SignatureScheme::Ed25519],
    ran.committed(),
    &ran.signatures()[&SignatureScheme::Ed25519],
));
```

## PocketIC

PocketIC tests enable the `test-overrides` feature and call `TeevmClient::custom` with the live URL, canister ids, and PocketIC root key. Production builds omit `custom`.
