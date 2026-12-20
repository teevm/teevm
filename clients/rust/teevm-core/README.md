# teevm-core

`teevm-core` is the transport-agnostic teeVM client. It encodes Candid requests, seals a private input, and checks IC certificates, Falcon attestations, and stdout signatures offline.

## When to use this crate

Use `teevm-core` when you already have a canister transport, or when you only need the offline checks. Use [`teevm-client`](../teevm-client/README.md) when you want `ic-agent` on a native host.

The crate compiles for native targets and for `wasm32-unknown-unknown`. `Client` is generic over [`Transport`](src/transport.rs) and [`Clock`](src/transport.rs).

## Trust assumptions

A verified result rests on three keys. Skip any one of them and a replica can forge the result.

1. **IC root key.** [`RootKey`](src/certificate.rs) is the DER BLS12-381 public key of the Internet Computer. Mainnet uses [`MAINNET_ROOT_KEY`](src/certificate.rs). A local network uses that network's root key. [`verify_attestation_key`](src/certificate.rs) checks the certificate signature against this key.
2. **Subnet certificate.** The IC certificate is a CBOR state-tree proof. The client checks that the certificate verifies under the root key. The timestamp must fall within [`CERTIFICATE_MAX_AGE`](src/certificate.rs) of [`Clock::unix_time_ns`](src/transport.rs). A delegated certificate must list canister ranges that contain the teeVM canister id. `/canister/<canister_id>/certified_data` must equal [`attestation_key_hash`](src/signature.rs) of the Falcon-1024 key.
3. **teeVM attestation key.** The certified Falcon-1024 key signs `public_keys` replies under context `teevm/v0/public-keys`. Stdout signatures then verify under those attested scheme keys. The attestation key identifies the canister, the vetKD key name, and the hedge secret `S`. Controllers can upgrade the canister. Check the certified module hash and the controller set before you pin a key.

[`Client::prices`](src/client.rs) and [`Client::module_metadata`](src/client.rs) are uncertified queries. Treat those replies as hints.

Confidentiality of the private input also needs a confidential ICP subnet. Controllers can read canister memory after an upgrade. The repository [`DESIGN.md`](../../../DESIGN.md#trust-model) states the full trust model.

## Identifiers

`Vk`, `Nonce`, and `SigningNonce` parse from 32 bytes or 64 hex characters.

```rust
use teevm_core::Vk;

let vk = Vk::parse_id("ab".repeat(32))?;
```

## Deploy an immutable module

`Client::deploy` takes uncompressed Wasm. The VK is BLAKE3 of those bytes. `Client::deploy_gzip` gzips the wire payload. The VK stays the hash of the uncompressed bytes.

```rust
let wasm = std::fs::read("guest.wasm")?;
let vk = client.deploy(&wasm).await?;
```

`Client::deploy` reads `module_metadata`, checks the request against stored metadata, then calls `deploy`. It returns the VK only when the canister reply matches the expected VK.

## Deploy or replace an updatable module

An updatable VK is BLAKE3 of `scheme_id || public_key`. The first deploy signs `signed_message(version, module_hash, None)`. A replacement signs `signed_message(version, new_hash, Some(previous_hash))`. `previous_hash` is BLAKE3 of the Wasm stored at that VK.

```rust
use teevm_core::{SignatureScheme, module_hash, signed_message, updatable_first, updatable_replace};

let hash = module_hash(&wasm);
let first_sig = developer_sign(&signed_message(1, &hash, None));
let first = updatable_first(&wasm, 1, SignatureScheme::Ed25519, &public_key, &first_sig, false)?;
client.deploy_built(&first).await?;

let wasm2 = std::fs::read("guest-v2.wasm")?;
let hash2 = module_hash(&wasm2);
let replace_sig = developer_sign(&signed_message(2, &hash2, Some(&hash)));
let replace = updatable_replace(
    &wasm2,
    2,
    SignatureScheme::Ed25519,
    &public_key,
    &replace_sig,
    hash,
    false,
)?;
client.deploy_built(&replace).await?;
```

Version `0` is rejected. A version lower than the stored version is rejected. An equal version replaces the Wasm. Version `u32::MAX` freezes the module. An exact repeat of the stored signed deploy is accepted, including after a freeze.

## Run with a sealed input

`Client::run` draws a prepare nonce from `rng`, uses 32 zero bytes as the signing nonce, and requests Falcon-1024. It loads attested public keys, calls `prepare`, seals `plaintext` to the caller, calls `run`, then checks each requested signature over stdout.

```rust
let ran = client.run(vk, &private_input, &mut rng).await?;
```

`Client::run_with` takes [`RunOptions`](src/client.rs) for `nonce`, `signing_nonce`, `schemes`, and `expected_stdout`. Seal to the principal that will call `run`. A proxy canister is that caller for every user behind it. `expected_stdout` matches `RunRequest.committed`. Omit it unless the scheme set includes ECDSA. ECDSA requires `Some` of 32 bytes that are not zero modulo the secp256k1 order. When `expected_stdout` is `Some`, it must be at most [`STDOUT_LIMIT`](src/client.rs) bytes.

You can also call [`prepare`](src/client.rs) and [`seal`](src/seal.rs) yourself. The canister can return an encryption key before the module is deployed. `Client::prepare` then returns `ClientError::Prepare`. Match that error and read `PrepareError::encryption_key`.

## Verify offline

These checks need no network. Fetch the attestation key and certificate once, then verify later replies against them.

### Features

If you only verify proofs, turn off default features and enable `verify`:

```toml
teevm-core = { version = "0.1.0", default-features = false, features = ["verify"] }
```

That build drops `Client`, `Transport`, `Clock`, `seal`, the deploy builders, the Candid types, and IC certificate verification (`ic-certificate-verification`, `ic-cbor`, BLS12-381, and wall-clock checks). The verify-only builds of the WASI component, the Python package, and the Go wasm guest use this feature set and verify against [`PINNED_ATTESTATION_KEY`](src/pinned.rs) (or caller-supplied key lists). Enable `ic-cert` as well if you need IC state-tree certificate checks.

| Features | Adds | Pulls in |
| --- | --- | --- |
| none (`default-features = false`) | Falcon-1024 `public_keys` attestations and stdout signatures, `MAINNET_ATTESTATION_KEY`, `PINNED_ATTESTATION_KEY`, `AttestationKey`, `verify_pinned_proof`, `verify_proof_with_attestation_key`, `verify_public_keys_any`, `attestation_key_hash`, and the deploy digests | `blake3`, `fn-dsa`, `ic_principal`, `sha2`, `thiserror` |
| `ed25519` | Ed25519 stdout and deploy signatures | `ed25519-dalek` |
| `secp256k1` | ECDSA and BIP-340 Schnorr stdout and deploy signatures | `k256` |
| `verify` | `ed25519` and `secp256k1` (all four stdout schemes, no `ic-cert`) | the two rows above |
| `ic-cert` | `RootKey`, `verify_certificate`, `verify_attestation_key`, `Proof`, and `verify_proof` | `ic-cbor`, `ic-certificate-verification`, `ic-certification`, `ic-verify-bls-signature` |
| `prove` (default) | `verify`, `ic-cert`, plus `Client`, `AttestationPolicy`, `seal`, the deploy builders, and the Candid types | `candid`, `hpke`, `ml-kem`, `flate2`, `serde`, `serde_bytes` |
| `test-overrides` | Compile-time `TEEVM_ATTESTATION_KEY` override for `PINNED_ATTESTATION_KEY` | none |

The builds with no features and with `verify` compile for native targets, `wasm32-unknown-unknown`, and `wasm32-wasip1`.

A scheme whose feature is off fails closed. `verify_stdout`, `verify_deploy`, and `public_key_decodes` return false for that scheme. `verify_proof`, `verify_pinned_proof`, and `verify_proof_with_attestation_key` return `VerificationFailure::UnsupportedScheme` when `public_keys` holds that scheme.

### Verify a whole run

Use [`verify_proof`](src/proof.rs) to run all three checks in order from the IC root key to the stdout signatures. Setting `root_key: None` uses [`RootKey::mainnet`](src/certificate.rs). Setting `max_age_ns: None` uses [`CERTIFICATE_MAX_AGE`](src/certificate.rs).

```rust
use teevm_core::{Proof, verify_proof};

let verified = verify_proof(&Proof {
    attestation_key: &public_key,
    certificate: &certificate,
    canister_id: teevm_canister_id,
    root_key: None,
    now_ns,
    max_age_ns: None,
    vk,
    signing_nonce,
    public_keys: &keys,
    attestation: &attestation_bytes,
    committed: stdout,
    signatures: &signatures,
})?;
```

### Verify a run under a pinned attestation key

[`verify_pinned_proof`](src/proof.rs) skips the IC certificate, IC root key, and wall-clock checks. Setting `canister_id: None` selects `tacke-5iaaa-aaaay-aae4q-cai`, and setting `attestation_keys: None` selects [`PINNED_ATTESTATION_KEY`](src/pinned.rs). Pass `attestation_keys: Some(&[&new_key, &old_key])` for runtime override or key rotation.

```rust
use teevm_core::{PinnedRun, verify_pinned_proof};

let verified = verify_pinned_proof(&PinnedRun {
    canister_id: None,
    attestation_keys: None,
    vk,
    signing_nonce,
    public_keys: &keys,
    attestation: &attestation_bytes,
    committed: stdout,
    signatures: &signatures,
})?;
```

[`verify_proof_with_attestation_key`](src/proof.rs) checks a single explicit key and canister id. `verify_proof` runs the IC certificate check and then delegates to it.

### Run the checks separately

You can also run the three checks separately:

```rust
use teevm_core::{
    CERTIFICATE_MAX_AGE, verify_attestation_key, verify_public_keys, verify_stdout,
};

let attestation = verify_attestation_key(
    &public_key,
    &certificate,
    &teevm_canister_id,
    &root_key,
    now_ns,
    CERTIFICATE_MAX_AGE,
)?;

assert!(verify_public_keys(
    attestation.public_key(),
    &vk,
    &signing_nonce,
    teevm_canister_id.as_slice(),
    &keys,
    &attestation_bytes,
));

assert!(verify_stdout(scheme, &scheme_public_key, stdout, signature));
```

`verify_stdout` takes raw stdout. ECDSA treats those bytes as a 32-byte prehash. BIP-340, Ed25519, and `fn-dsa-1024-v0-4-0` accept any length. The caller and `signing_nonce` are not inputs to the stdout signature.

## Custom Clock and Transport

`Client::new` takes any `Transport` and any `Clock`. `Clock::unix_time_ns` is the certificate freshness clock. `Transport::query` and `Transport::update` return the Candid reply bytes. Both calls must already authenticate the replica for that canister and method.

```rust
use candid::Principal;
use teevm_core::{Client, Clock, RootKey, Transport, TransportError};

struct FixedClock;

impl Clock for FixedClock {
    fn unix_time_ns(&self) -> u128 {
        1_700_000_000_000_000_000
    }
}

struct MyTransport {
    caller: Principal,
}

impl Transport for MyTransport {
    fn caller(&self) -> Principal {
        self.caller
    }

    async fn query(
        &self,
        canister: Principal,
        method: &str,
        args: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        // Return the Candid reply for this query.
        let _ = (canister, method, args);
        Err(TransportError::new("query is not wired"))
    }

    async fn update(
        &self,
        canister: Principal,
        method: &str,
        args: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        // Return the Candid reply for this update.
        let _ = (canister, method, args);
        Err(TransportError::new("update is not wired"))
    }
}

let client = Client::new(
    MyTransport { caller },
    FixedClock,
    teevm,
    ledger,
    RootKey::mainnet(),
);
```

`Client::with_certificate_max_age` replaces the five-minute default. `Client::map_clock` swaps the clock and keeps the transport.
