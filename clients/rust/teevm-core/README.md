# teevm-core

`teevm-core` is the transport-agnostic teeVM client. It encodes Candid requests, seals a private input, and checks IC certificates, Falcon attestations, and stdout signatures offline.

## When to use this crate

Use `teevm-core` when you already have a canister transport, or when you only need the offline checks. Use [`teevm-client`](../teevm-client/README.md) when you want `ic-agent` on a native host.

The crate compiles for native targets and for `wasm32-unknown-unknown`. `Client` is generic over [`Transport`](src/transport.rs) and [`Clock`](src/transport.rs).

## Trust assumptions

A verified result rests on three keys. Skip any one of them and a replica can forge the result.

1. **IC root key.** [`RootKey`](src/certificate.rs) is the DER BLS12-381 public key of the Internet Computer. Mainnet uses [`MAINNET_ROOT_KEY`](src/certificate.rs). A local network uses that network's root key. [`verify_attestation_key`](src/certificate.rs) checks the certificate signature against this key.
2. **Subnet certificate.** The IC certificate is a CBOR state-tree proof. The client checks that the certificate verifies under the root key. The timestamp must fall within [`CERTIFICATE_MAX_AGE`](src/certificate.rs) of [`Clock::unix_time_ns`](src/transport.rs). A delegated certificate must list canister ranges that contain the teeVM canister id. `/canister/<canister_id>/certified_data` must equal [`attestation_key_hash`](src/certificate.rs) of the Falcon-1024 key.
3. **teeVM attestation key.** The certified Falcon-1024 key signs `public_keys` replies under context `teevm/v0/public-keys`. Stdout signatures then verify under those attested scheme keys. The attestation key identifies the canister, the vetKD key name, and the hedge secret `S`. Controllers can upgrade the canister. Check the certified module hash and the controller set before you pin a key.

[`Client::prices`](src/client.rs) and [`Client::module_metadata`](src/client.rs) are uncertified queries. Treat those replies as hints.

Confidentiality of the private input also needs a confidential ICP subnet. Controllers can read canister memory after an upgrade. The repository [`DESIGN.md`](../../../DESIGN.md#trust-model) states the full trust model.

## Deploy an immutable module

Build a [`BuiltDeploy`](src/deploy.rs) from the uncompressed Wasm. The VK is BLAKE3 of those bytes. `gzip` wraps the wire payload. The VK stays the hash of the uncompressed bytes.

```rust
use teevm_core::{Client, immutable};

let wasm = std::fs::read("guest.wasm")?;
let built = immutable(&wasm, false)?;
let vk = client.deploy(&built).await?;
assert_eq!(vk.as_bytes(), built.vk().as_bytes());
```

`Client::deploy` reads `module_metadata`, checks the request against stored metadata, then calls `deploy`. It returns the VK only when the canister reply matches `BuiltDeploy::vk`.

## Deploy or replace an updatable module

An updatable VK is BLAKE3 of `scheme_id || public_key`. The first deploy signs `signed_message(version, module_hash, None)`. A replacement signs `signed_message(version, new_hash, Some(previous_hash))`. `previous_hash` is BLAKE3 of the Wasm stored at that VK.

```rust
use teevm_core::{SignatureScheme, module_hash, signed_message, updatable_first, updatable_replace};

let hash = module_hash(&wasm);
let first_sig = developer_sign(&signed_message(1, &hash, None));
let first = updatable_first(&wasm, 1, SignatureScheme::Ed25519, &public_key, &first_sig, false)?;
client.deploy(&first).await?;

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
client.deploy(&replace).await?;
```

Version `0` is rejected. A version lower than the stored version is rejected. An equal version replaces the Wasm. Version `u32::MAX` freezes the module. An exact repeat of the stored signed deploy is accepted, including after a freeze.

## Run with a sealed input

`Client::run` loads attested public keys, calls `prepare`, seals `plaintext` to the caller, calls `run`, then checks each requested signature over stdout. When `expected_stdout` is `Some`, stdout must equal those bytes.

```rust
use std::collections::BTreeSet;
use teevm_core::{Nonce, RunInput, SignatureScheme, SigningNonce};

let ran = client
    .run(
        &RunInput {
            vk,
            nonce: Nonce::new(prepare_nonce),
            signing_nonce: SigningNonce::new(signing_nonce),
            plaintext: private_input.into(),
            schemes: BTreeSet::from([SignatureScheme::Ed25519]),
            expected_stdout: Some(expected),
        },
        &mut rng,
    )
    .await?;
```

Seal to the principal that will call `run`. A proxy canister is that caller for every user behind it. `expected_stdout` matches `RunRequest.committed`. Omit it with `None` unless the scheme set includes ECDSA. ECDSA requires `Some` of 32 bytes that are not zero modulo the secp256k1 order. When `expected_stdout` is `Some`, it must be at most [`STDOUT_LIMIT`](src/client.rs) bytes.

You can also call [`prepare`](src/client.rs) and [`seal`](src/seal.rs) yourself. The canister can return an encryption key before the module is deployed. `Client::prepare` then returns `ClientError::Prepare`. Match that error and read `PrepareError::encryption_key`.

## Verify offline

These checks need no network. Fetch the attestation key and certificate once, then verify later replies against them.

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
