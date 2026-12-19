# teevm-client

`teevm-client` is the native teeVM client. It wraps [`teevm-core`](../teevm-core/README.md) with `ic-agent`, PEM and raw-key identities, and the mainnet canister ids.

## When to use this crate

Use `teevm-client` from a native Rust program that talks to teeVM over HTTP. Use `teevm-core` when you need a custom transport, a `wasm32` build, or only the offline checks.

`TeevmClient::mainnet` talks to `https://ic0.app` with the mainnet teeVM canister, the mainnet ledger, and the mainnet IC root key. `TeevmClient::custom` takes a URL, canister ids, and a `RootKey` for PocketIC or another network.

## Trust assumptions

A verified result rests on three keys. Skip any one of them and a replica can forge the result.

1. **IC root key.** `TeevmClient::mainnet` pins `RootKey::mainnet()`. `TeevmClient::custom` takes the root key you pass. `ic-agent` uses that key for replica responses. `attestation_key` checks the IC certificate against the same key.
2. **Subnet certificate.** `attestation_key` verifies the CBOR certificate under the root key. The timestamp must fall within `CERTIFICATE_MAX_AGE` of the client clock. A delegated certificate must list canister ranges that contain the teeVM canister id. Certified data must equal `attestation_key_hash` of the Falcon-1024 key.
3. **teeVM attestation key.** The certified Falcon-1024 key signs `public_keys` replies. `run` then checks stdout signatures under those attested scheme keys. The attestation key identifies the canister, the vetKD key name, and the hedge secret `S`. Controllers can upgrade the canister. Check the certified module hash and the controller set before you pin a key.

`prices` and `module_metadata` are uncertified queries. Treat those replies as hints.

Confidentiality of the private input also needs a confidential ICP subnet. Controllers can read canister memory after an upgrade. The repository [`DESIGN.md`](../../../DESIGN.md#trust-model) states the full trust model.

## Identities

Paid calls need a non-anonymous principal. Load a `dfx` PEM, an Ed25519 seed, or a secp256k1 secret.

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

Build a deploy with `immutable`, `updatable_first`, or `updatable_replace`, then call `TeevmClient::deploy`.

```rust
use teevm_client::{TeevmClient, immutable};

let wasm = std::fs::read("guest.wasm")?;
let built = immutable(&wasm, false)?;
let vk = client.deploy(&built).await?;
```

The caller needs a credit account on the ledger. `ledger_balance` returns that balance in microcents.

## Sealed run

`TeevmClient::run` draws OS randomness, loads attested public keys, prepares, seals the plaintext to the caller, runs the guest, and checks each signature. When `expected_stdout` is `Some`, stdout must equal those bytes.

```rust
use std::collections::BTreeSet;
use teevm_client::{Nonce, RunInput, SignatureScheme, SigningNonce};

let ran = client
    .run(&RunInput {
        vk,
        nonce: Nonce::new(prepare_nonce),
        signing_nonce: SigningNonce::new(signing_nonce),
        plaintext: private_input.into(),
        schemes: BTreeSet::from([SignatureScheme::Ed25519]),
        expected_stdout: Some(expected),
    })
    .await?;
```

Seal to the principal of this client's identity. That principal is the immediate caller of `run`.

## Offline verification

`attestation_key`, `public_keys`, and `run` already verify their replies. You can repeat the checks later with no network.

```rust
use teevm_client::{
    CERTIFICATE_MAX_AGE, verify_attestation_key, verify_public_keys, verify_stdout,
};

let verified = verify_attestation_key(
    attestation.public_key(),
    &certificate,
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

Fetch `certificate` from a raw `attestation_key` query when you need the bytes. `VerifiedAttestationKey` keeps the public key after the certificate check.

## Custom clock

`TeevmClient` uses `SystemClock` by default. `with_clock` swaps in another `Clock`. Certificate freshness uses `Clock::unix_time_ns`.

```rust
use teevm_client::TeevmClient;
use teevm_core::Clock;

struct FixedClock;

impl Clock for FixedClock {
    fn unix_time_ns(&self) -> u128 {
        1_700_000_000_000_000_000
    }
}

let client = TeevmClient::custom(url, teevm, ledger, root_key, identity)?.with_clock(FixedClock);
```

`teevm-client` does not re-export `Clock`. Depend on `teevm-core` to implement the trait. This crate does not expose a custom `Transport`. Implement `Transport` on `teevm_core::Client` when you need a transport other than `ic-agent`.

## PocketIC

Pass the live PocketIC URL, the installed canister ids, and the PocketIC root key.

```rust
use teevm_client::{RootKey, TeevmClient};

let root = RootKey::from_der(pic_root_key)?;
let client = TeevmClient::custom(url, teevm, ledger, root, identity)?;
```
