# teevm-core

`teevm-core` is the transport-agnostic teeVM client. It encodes Candid requests, seals a private input, and checks Falcon attestations and stdout signatures offline against a single build-time constant.

## When to use this crate

Use `teevm-core` when you already have a canister transport, or when you only need the offline checks. Use [`teevm-client`](../teevm-client/README.md) when you want `ic-agent` on a native host.

The crate compiles for native targets and for `wasm32-unknown-unknown`. `Client` is generic over [`Transport`](src/transport.rs).

## Trust assumptions

A verified result rests on running teeVM on the ICP confidential subnet, plus one Falcon-1024 attestation key baked into the build as [`PINNED_ATTESTATION_KEY`](src/pinned.rs) (bound to the canister at deploy, export, or test-setup time via an IC state-tree certificate under [`RootKey`](src/certificate.rs)).

1. **IC root key (export or setup only).** [`RootKey`](src/certificate.rs) is the DER BLS12-381 public key of the Internet Computer. Mainnet uses [`MAINNET_ROOT_KEY`](src/certificate.rs). A local network uses that network's root key. [`verify_attestation_key`](src/certificate.rs) (behind `ic-cert`) checks the certificate signature against this key when exporting the key or setting up a build.
2. **Subnet certificate (export or setup only).** The IC certificate is a CBOR state-tree proof checked during key export or build setup. The timestamp must fall within [`CERTIFICATE_MAX_AGE`](src/certificate.rs). A delegated certificate must list canister ranges that contain the teeVM canister id. `/canister/<canister_id>/certified_data` must equal [`attestation_key_hash`](src/signature.rs) of the Falcon-1024 key.
3. **teeVM attestation key.** One build-time constant [`PINNED_ATTESTATION_KEY`](src/pinned.rs) verifies `public_keys` replies under context `teevm/v0/public-keys`. Online clients and offline verify-only builds read this constant directly without querying `attestation_key()` at runtime and without runtime key overrides or rotation lists. Stdout signatures then verify under those attested scheme keys. The attestation key identifies the canister, the vetKD key name, and the hedge secret `S`. If a different key is needed (a new mainnet key, a custom canister, a different hedge secret, or PocketIC), make a different build. Controllers can upgrade the canister. Check the certified module hash and the controller set before you pin a key.

[`Client::prices`](src/client.rs) and [`Client::module_metadata`](src/client.rs) are uncertified queries. Treat those replies as hints.

Confidentiality of the private input needs a confidential ICP subnet. Controllers can read canister memory after an upgrade. The repository [`DESIGN.md`](../../../DESIGN.md#trust-model) states the full trust model.

## Identifiers

`Vk`, `Nonce`, and `SigningNonce` parse from 32 bytes or 64 hex characters.

```rust
use teevm_core::Vk;

let vk = Vk::parse_id("ab".repeat(32))?;
```

## Immutable programs

`Client::deploy` takes uncompressed Wasm and binds the VK to `BLAKE3` of those bytes. `Client::deploy_gzip` gzips the wire payload, `Client::deploy_xz` xz-compresses it, and `Client::deploy_auto` accepts raw, gzip, or xz input while keeping the same VK. `Client::deploy` reads `module_metadata`, checks the request against stored metadata, calls `deploy`, and returns the VK only when the canister reply matches the expected VK.

`Client::run` draws a prepare nonce from `rng`, uses `SigningNonce::zeros()` (32 zero bytes), and requests `SignatureScheme::Fn_Dsa_1024_V0_4_0` (Falcon-1024). It loads attested public keys (verified against `PINNED_ATTESTATION_KEY`), calls `prepare`, seals `plaintext` to the caller, calls `run`, and verifies every requested signature over stdout.

To verify the returned proof offline against the pinned mainnet attestation key, compute `expected_vk` locally with `module_hash(&wasm)` rather than trusting an unverified VK, pass it with `SigningNonce::zeros()` to [`verify_pinned_proof`](src/proof.rs), and check `checked.committed()` against your expected output. Setting `canister_id: None` selects `tacke-5iaaa-aaaay-aae4q-cai`. Private `stdin` is never revealed or included in the proof, so any public inputs a verifier needs to check must be written to stdout by the guest and checked in `checked.committed()`.

```rust
use teevm_core::{PinnedRun, SigningNonce, Vk, module_hash, verify_pinned_proof};

let wasm = std::fs::read("guest.wasm")?;
let vk = client.deploy(&wasm).await?;
let ran = client.run(vk, &private_input, &mut rng).await?;

let expected_vk = Vk::new(module_hash(&wasm));
let checked = verify_pinned_proof(&PinnedRun {
    canister_id: None,
    vk: expected_vk,
    signing_nonce: SigningNonce::zeros(),
    public_keys: ran.public_keys(),
    attestation: ran.attestation(),
    committed: ran.committed(),
    signatures: ran.signatures(),
})?;
assert_eq!(checked.committed(), expected_output.as_slice());
```

`Client::run_with` takes [`RunOptions`](src/client.rs) for `nonce`, `signing_nonce`, `schemes`, and `expected_stdout`. Seal to the principal that will call `run`. A proxy canister is that caller for every user behind it. `expected_stdout` matches `RunRequest.committed`. Omit it unless the scheme set includes ECDSA. ECDSA requires `Some` of 32 bytes that are not zero modulo the secp256k1 order. When `expected_stdout` is `Some`, it must be at most [`STDOUT_LIMIT`](src/client.rs) bytes.

You can also call [`Client::prepare`](src/client.rs) and [`seal`](src/seal.rs) yourself. The canister can return an encryption key before the module is deployed. `Client::prepare` then returns `ClientError::Prepare`. Match that error and read `PrepareError::encryption_key`.

## Updatable programs

An updatable VK is `BLAKE3(scheme_id || public_key)`. The first deploy signs `signed_message(version, &hash, None)`. A replacement signs `signed_message(version, &new_hash, Some(&previous_hash))`, where `previous_hash` is `module_hash` of the Wasm stored at that VK.

Version `0` is rejected. A version lower than the stored version is rejected. An equal version replaces the Wasm. Version `u32::MAX` freezes the module. An exact repeat of the stored signed deploy is accepted, including after a freeze.

After deploying version 1 and updating to version 2, call `Client::run` with the updatable VK. Verify the returned proof offline with `verify_pinned_proof`, deriving `expected_vk` independently with `updatable_vk(scheme, &public_key)` from the trusted developer verifying key, and check `checked.committed()` against expected outputs and any guest-committed public inputs.

```rust
use teevm_core::{
    PinnedRun, SignatureScheme, SigningNonce, Vk, module_hash, signed_message,
    updatable_first, updatable_replace, updatable_vk, verify_pinned_proof,
};

let wasm_v1 = std::fs::read("guest-v1.wasm")?;
let hash_v1 = module_hash(&wasm_v1);
let first_sig = developer_sign(&signed_message(1, &hash_v1, None));
let first = updatable_first(&wasm_v1, 1, SignatureScheme::Ed25519, &public_key, &first_sig, false)?;
let vk = client.deploy_built(&first).await?;

let wasm_v2 = std::fs::read("guest-v2.wasm")?;
let hash_v2 = module_hash(&wasm_v2);
let replace_sig = developer_sign(&signed_message(2, &hash_v2, Some(&hash_v1)));
let replace = updatable_replace(
    &wasm_v2,
    2,
    SignatureScheme::Ed25519,
    &public_key,
    &replace_sig,
    hash_v1,
    false,
)?;
let vk = client.deploy_built(&replace).await?;

let ran = client.run(vk, &private_input, &mut rng).await?;

let expected_vk = Vk::new(updatable_vk(SignatureScheme::Ed25519, &public_key));
let checked = verify_pinned_proof(&PinnedRun {
    canister_id: None,
    vk: expected_vk,
    signing_nonce: SigningNonce::zeros(),
    public_keys: ran.public_keys(),
    attestation: ran.attestation(),
    committed: ran.committed(),
    signatures: ran.signatures(),
})?;
assert_eq!(checked.committed(), expected_output.as_slice());
```

`run` takes only the VK, and stdout signatures do not include the Wasm hash. A client cannot pin `run` to one build of an updatable module, and `module_metadata` is an uncertified query. Deploy an immutable program when the code must stay fixed.

## Verify offline

These checks need no network, no IC certificate, no IC root key, and no wall clock.

### Features

If you only verify proofs, turn off default features and enable `verify`:

```toml
teevm-core = { version = "0.4.0", default-features = false, features = ["verify"] }
```

That build drops `Client`, `Transport`, `seal`, the deploy builders, the Candid types, and IC certificate verification (`ic-certificate-verification`, `ic-cbor`, BLS12-381, and wall-clock checks). The verify-only build of the WASI component uses this feature set and verifies against the build-time constant [`PINNED_ATTESTATION_KEY`](src/pinned.rs).

| Features | Adds | Pulls in |
| --- | --- | --- |
| none (`default-features = false`) | Falcon-1024 `public_keys` attestations and stdout signatures, `MAINNET_ATTESTATION_KEY`, `PINNED_ATTESTATION_KEY`, `MAINNET_TEEVM`, `MAINNET_SIGNER`, `verify_pinned_proof`, `verify_public_keys`, `attestation_key_hash`, and the deploy digests | `blake3`, `fn-dsa`, `ic_principal`, `sha2`, `thiserror` |
| `ed25519` | Ed25519 stdout and deploy signatures | `ed25519-dalek` |
| `secp256k1` | ECDSA and BIP-340 Schnorr stdout and deploy signatures | `k256` |
| `verify` | `ed25519` and `secp256k1` (all four stdout schemes, no `ic-cert`) | the two rows above |
| `ic-cert` | `RootKey`, `verify_certificate`, and `verify_attestation_key` (used by IC HTTP transport, key export, build or setup, and the captured mainnet certificate test) | `ic-cbor`, `ic-certificate-verification`, `ic-certification`, `ic-verify-bls-signature` |
| `prove` (default) | `verify`, `ic-cert`, plus `Client`, `SignerClient`, `seal`, the deploy builders, and the Candid types | `candid`, `hpke`, `ml-kem`, `flate2`, `lzma-rust2`, `serde`, `serde_bytes`, `zeroize` |
| `sign` | Falcon-1024 developer key generation and deploy signing (`generate_falcon_keypair`, `sign_deploy_falcon`, and with `prove`, `updatable_sign_falcon`) | `zeroize` |
| `check-guest` | Offline guest Wasm validation and deploy-time canister transformation (`check_guest`, `GuestInfo`, `GuestCheckError`) | `flate2`, `lzma-rust2`, `wasm-encoder`, `wasmparser` |
| `test-overrides` | Compile-time `TEEVM_ATTESTATION_KEY` override for `PINNED_ATTESTATION_KEY` | none |

The builds with no features and with `verify` compile for native targets, `wasm32-unknown-unknown`, and `wasm32-wasip1`.

A scheme whose feature is off fails closed. `verify_stdout`, `verify_deploy`, and `public_key_decodes` return false for that scheme. `verify_pinned_proof` returns `VerificationFailure::UnsupportedScheme` when `public_keys` holds that scheme.

### Run the checks separately

You can also run the two offline checks separately instead of calling `verify_pinned_proof`:

```rust
use teevm_core::{mainnet_teevm, verify_public_keys, verify_stdout};

assert!(verify_public_keys(
    &expected_vk,
    &signing_nonce,
    mainnet_teevm().as_slice(),
    keys.keys(),
    keys.attestation(),
));

assert!(verify_stdout(scheme, &scheme_public_key, stdout, signature));
```

`verify_stdout` takes raw stdout. ECDSA treats those bytes as a 32-byte prehash. BIP-340, Ed25519, and `fn-dsa-1024-v0-4-0` accept any length. The caller and `signing_nonce` are not inputs to the stdout signature.

### Non-mainnet builds

Mainnet builds embed [`MAINNET_ATTESTATION_KEY`](src/pinned.rs) from `src/mainnet_attestation_key.hex`. PocketIC tests, custom teeVM canisters, or deployments with a different hedge secret `S` verify the canister's IC certificate once during export or setup with `verify_attestation_key`, then compile a separate build with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<3586-hex-chars>` so `PINNED_ATTESTATION_KEY` bakes in that key.

## Custom transport

`Client::new` takes any `Transport`. `Transport::query` and `Transport::update` return the Candid reply bytes. Both calls must already authenticate the replica for that canister and method. `Client` verifies `public_keys` replies directly against `PINNED_ATTESTATION_KEY`.

```rust
use candid::Principal;
use teevm_core::{Client, Transport, TransportError};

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
        let _ = (canister, method, args);
        Err(TransportError::new("query is not wired"))
    }

    async fn update(
        &self,
        canister: Principal,
        method: &str,
        args: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let _ = (canister, method, args);
        Err(TransportError::new("update is not wired"))
    }
}

let client = Client::new(MyTransport { caller }, teevm, ledger);
```
