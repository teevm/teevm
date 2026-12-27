# teevm-client

`teevm-client` is the native teeVM client. It wraps [`teevm-core`](../teevm-core/README.md) with `ic-agent`, PEM and raw-key identities, and the mainnet canister ids.

## When to use this crate

Use `teevm-client` from a native Rust program that talks to teeVM over HTTP. Use [`teevm-core`](../teevm-core/README.md) when you need a custom transport, a `wasm32` build, or only the offline checks.

`TeevmClient::mainnet` talks to `https://ic0.app` with the mainnet teeVM canister (`tacke-5iaaa-aaaay-aae4q-cai`), the mainnet ledger (`thdmq-qqaaa-aaaay-aae4a-cai`), the mainnet IC root key, and the build-time pinned mainnet Falcon-1024 attestation key (`PINNED_ATTESTATION_KEY`). `public_keys` and `run` verify directly against that constant without calling `attestation_key()` at runtime, rejecting unexpected key swaps.

## Trust assumptions

Confidentiality of private inputs and signing keys rests on running teeVM on the ICP confidential subnet, plus the build-time pinned mainnet Falcon-1024 attestation key (`PINNED_ATTESTATION_KEY`).

`ic-agent` verifies IC update and `read_state` response certificates under `RootKey::mainnet()`. `public_keys` and `run` verify canister attestations directly against `PINNED_ATTESTATION_KEY` (verified once at deploy, export, or test-setup time). Stdout signatures then verify under those attested scheme keys. If a different attestation key is needed (a new mainnet key, a custom canister, a different hedge secret, or PocketIC), compile a separate build with that key baked in.

`prices` and `module_metadata` are uncertified queries. Treat those replies as hints. Controllers can read canister memory after an upgrade. The repository [`DESIGN.md`](../../../DESIGN.md#trust-model) states the full trust model.

## Identities

Paid calls need a non-anonymous principal with a credit account on the ledger. `ledger_balance` returns that balance in microcents, `deposit_address` returns the caller's shared EVM deposit address (finalized Ethereum USDC/USDT and Base USDC deposits >= $10 are credited automatically after finality), and `claim_deposits` remains available as a manual fallback for finalized Ethereum USDC and USDT transfers by `0x`-prefixed transaction hash ($10 minimum per claim; the ledger keeps a $0.25 fee whenever a claim adds no credit, except when every submitted transaction is valid, finalized, and all matching transfers to the caller's deposit address were already credited to the caller). Load a PKCS#8 PEM, an Ed25519 seed, or a secp256k1 secret. `icp identity new` writes secp256k1 PKCS#8 PEM.

```rust
use teevm_client::{TeevmClient, identity_ed25519, identity_from_pem, identity_secp256k1};

let pem = std::fs::read("identity.pem")?;
let from_pem = identity_from_pem(&pem)?;
let from_seed = identity_ed25519(ed25519_seed);
let from_secp = identity_secp256k1(secp256k1_secret)?;

let client = TeevmClient::mainnet(from_pem)?;
```

`identity_ed25519` and `identity_secp256k1` wipe the secret bytes after they build the identity.

## Immutable programs

`TeevmClient::deploy` takes uncompressed Wasm and deploys an immutable module whose VK is `BLAKE3` of those bytes. Use `deploy_gzip` to gzip the wire payload, `deploy_xz` to xz-compress it, or `deploy_auto` to accept raw, gzip, or xz input while keeping the same VK.

`TeevmClient::run` draws OS randomness for the prepare nonce, uses `SigningNonce::zeros()` (32 zero bytes), and requests `SignatureScheme::Fn_Dsa_1024_V0_4_0` (Falcon-1024). It loads attested public keys, prepares, seals the plaintext to the caller principal (`client.caller()`), runs the guest, and checks each signature.

To verify the returned run proof offline against the pinned mainnet attestation key, compute `expected_vk` locally with `module_hash(&wasm)` rather than trusting an unverified VK, pass it to `verify_pinned_proof` with `canister_id: None` (selecting `MAINNET_TEEVM`) and `SigningNonce::zeros()`, and check `checked.committed()` against your expected output. Private `stdin` is never revealed or included in the proof, so any public inputs a verifier must check must be committed to stdout by the guest and checked in `checked.committed()`.

```rust
use teevm_client::{PinnedRun, SigningNonce, Vk, module_hash, verify_pinned_proof};

let wasm = std::fs::read("guest.wasm")?;
let vk = client.deploy(&wasm).await?;
let ran = client.run(vk, &private_input).await?;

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

`run_with` takes `RunOptions` for `nonce`, `signing_nonce`, `schemes`, and `expected_stdout`. ECDSA secp256k1 requires `expected_stdout` to be `Some` of a 32-byte non-zero digest. Seal to the principal of this client's identity, because that principal is the immediate caller of `run`.

## Updatable programs

An updatable module binds its VK to `BLAKE3(scheme_id || developer_public_key)`. Build version 1 with `updatable_first` over `signed_message(1, &hash_v1, None)`. Build an update with `updatable_replace` over `signed_message(2, &hash_v2, Some(&hash_v1))`, where `hash_v1` is `module_hash` of the stored Wasm. Deploy each request with `TeevmClient::deploy_built`.

Version `0` is rejected, a version lower than the stored version is rejected, an equal version replaces the Wasm, and version `u32::MAX` freezes the module. An exact repeat of the stored signed deploy is accepted, including after a freeze.

Run the updatable VK with `client.run`, then verify the returned proof offline with `verify_pinned_proof` using `expected_vk` derived from the trusted developer verifying key via `updatable_vk`, and check `checked.committed()` against expected outputs and any guest-committed public inputs.

```rust
use teevm_client::{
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

let ran = client.run(vk, &private_input).await?;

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

## Remote signer

`SignerClient` talks to the mainnet remote signer canister (`MAINNET_SIGNER`, `7rqb7-fqaaa-aaaay-aafsa-cai`) over `https://ic0.app` with `RootKey::mainnet()`. Calls require a non-anonymous identity with a credit account on the ledger.

- `SignerClient::fn_dsa_public_key(identifier)` fetches the 1793-byte Falcon-1024 verifying key derived for `(caller, identifier)` (identifier at most 128 bytes).
- `SignerClient::sign_fn_dsa(identifier, digest)` signs a 32-byte digest under `DOMAIN_NONE` and `HASH_ID_RAW`, returning both the 1793-byte `public_key` and 1280-byte `signature` (`FnDsaSignature`) in one paid call and checking both locally via `verify_deploy`.
- `SignerClient::sign_deploy_message(identifier, version, new_hash, previous_hash)` signs `signed_message(version, new_hash, previous_hash)` in one paid call.
- `SignerClient::sign_program(wasm, identifier, version, previous_hash)` validates the Wasm module, signs its deploy message in a single paid `sign` call (without calling `fn_dsa_public_key`), and returns a verified `BuiltDeploy` ready for `TeevmClient::deploy_built`.

```rust
use teevm_client::{SignerClient, TeevmClient, module_hash};

let signer = SignerClient::mainnet(identity.clone())?;
let client = TeevmClient::mainnet(identity)?;

let wasm_v1 = std::fs::read("guest-v1.wasm")?;
let first = signer.sign_program(&wasm_v1, b"my-app", 1, None).await?;
let vk = client.deploy_built(&first).await?;

let wasm_v2 = std::fs::read("guest-v2.wasm")?;
let replace = signer
    .sign_program(&wasm_v2, b"my-app", 2, Some(module_hash(&wasm_v1)))
    .await?;
let vk = client.deploy_built(&replace).await?;
```

Under `--features test-overrides`, `SignerClient::custom(url, signer, root_key, identity)` targets a local or PocketIC signer canister.

## Offline verification

`public_keys` and `run` already verify their replies against `PINNED_ATTESTATION_KEY`. Repeat those checks offline with `verify_pinned_proof`, `verify_public_keys`, and `verify_stdout` with no network, no IC certificate, no IC root key, and no wall clock. If you only verify proofs offline, depend on [`teevm-core`](../teevm-core/README.md) with `default-features = false, features = ["verify"]` (no `ic-cert`, BLS12-381, CBOR, or wall clock).

To run the attestation and stdout signature checks separately:

```rust
use teevm_client::{SignatureScheme, mainnet_teevm, verify_public_keys, verify_stdout};

assert!(verify_public_keys(
    &expected_vk,
    &signing_nonce,
    mainnet_teevm().as_slice(),
    keys.keys(),
    keys.attestation(),
));

assert!(verify_stdout(
    SignatureScheme::Fn_Dsa_1024_V0_4_0,
    &ran.public_keys()[&SignatureScheme::Fn_Dsa_1024_V0_4_0],
    ran.committed(),
    &ran.signatures()[&SignatureScheme::Fn_Dsa_1024_V0_4_0],
));
```

## Offline guest Wasm check

Enable the opt-in `check-guest` feature to validate and transform raw or gzipped guest Wasm modules offline before deploying (see [`docs/guest-wasm.md`](../../../docs/guest-wasm.md)):

```toml
teevm-client = { version = "0.4.1", features = ["check-guest"] }
```

```rust
use teevm_client::check_guest;

let wasm = std::fs::read("guest.wasm")?;
let info = check_guest(&wasm)?;
println!("vk={} transformed_bytes={} initial_pages={}", info.vk, info.transformed_bytes, info.initial_pages);
```

## PocketIC and custom builds

PocketIC tests and custom or hedge deployments enable `--features test-overrides`, verify the canister's IC attestation certificate once during setup (`teevm_core::verify_attestation_key`), and compile a separate build with `TEEVM_ATTESTATION_KEY=<verified-hex>` so `PINNED_ATTESTATION_KEY` embeds that key. `TeevmClient::custom` connects to the live URL, canister ids, and network root key and verifies against that build-time constant. Production builds omit `custom`.
