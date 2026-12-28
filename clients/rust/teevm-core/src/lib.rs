#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Transport-agnostic teeVM client.
//!
//! This crate checks Falcon attestations and stdout signatures offline against
//! the build-time constant [`PINNED_ATTESTATION_KEY`]. With the default `prove`
//! feature it also encodes Candid requests, seals a private input, and builds
//! deploys. It does not speak HTTP. `Client` is generic over `Transport`.
//!
//! Use this crate when you already have a canister transport, or when you only
//! need the offline checks. Use `teevm-client` when you want `ic-agent` on a
//! native host. See `README.md` in this crate for deploy, sealed-run, and
//! verification examples.
//!
//! # Features
//!
//! - `prove` (default): `verify`, `ic-cert`, plus Candid types, `Client`, `seal`,
//!   and the deploy builders. It pulls in `candid`, `hpke`, `ml-kem`, `serde`,
//!   `flate2`, and `lzma-rust2`.
//! - `verify`: `ed25519` and `secp256k1` (all four teeVM stdout signature schemes
//!   plus Falcon-1024 pinned attestation verification). Verify-only clients enable
//!   it without pulling in IC certificate verification, CBOR, BLS12-381, or wall
//!   clocks.
//! - `ic-cert`: IC certificate checks (`RootKey`, `verify_certificate`,
//!   `verify_attestation_key`) used by IC HTTP transport, key export, test setup,
//!   and the captured mainnet certificate test.
//! - `ed25519`: Ed25519 stdout and deploy signatures.
//! - `secp256k1`: ECDSA and Schnorr secp256k1 stdout and deploy signatures.
//! - `sign`: Falcon-1024 developer key generation and deploy signing
//!   (`generate_falcon_keypair`, `sign_deploy_falcon`, and with `prove`,
//!   `updatable_sign_falcon`). Opt-in so default and verify-only builds stay minimal.
//! - `check-guest`: offline guest Wasm validation and deploy-time program-canister
//!   transformation (`check_guest`, `GuestInfo`, `GuestCheckError`). Opt-in
//!   so default and verify-only builds stay minimal (`wasmparser` and `wasm-encoder`
//!   are pulled in only when this feature is enabled).
//! - `test-overrides`: allows setting [`PINNED_ATTESTATION_KEY`] at build time
//!   via `TEEVM_ATTESTATION_KEY` for PocketIC, custom canister, or hedge builds.
//!
//! With no features, Falcon-1024 attestations and stdout signatures still verify
//! against [`PINNED_ATTESTATION_KEY`]. [`verify_pinned_proof`] checks a run
//! offline. A scheme whose feature is off fails closed: [`verify_stdout`] returns
//! false and [`verify_pinned_proof`] returns [`VerificationFailure::UnsupportedScheme`].
//!
//! # Trust
//!
//! Every build bakes in one Falcon-1024 attestation verifying key
//! ([`PINNED_ATTESTATION_KEY`]). Mainnet builds embed [`MAINNET_ATTESTATION_KEY`];
//! PocketIC and custom builds embed the key verified during build/setup. There are
//! no runtime key overrides or rotation lists.
//!
//! `Client::prices` and `Client::module_metadata` are uncertified queries.
//! Confidentiality of the private input also needs a confidential ICP subnet.
//!
//! # Crate layout
//!
//! Public items are re-exported at the crate root. The modules that define
//! them are private.

#[cfg(all(
    target_family = "wasm",
    target_os = "unknown",
    any(feature = "ic-cert", feature = "prove")
))]
use ic_dummy_getrandom_for_wasm as _;

#[cfg(feature = "ic-cert")]
mod certificate;
#[cfg(feature = "prove")]
mod client;
#[cfg(feature = "prove")]
mod deploy;
mod error;
#[cfg(feature = "check-guest")]
mod guest;
mod ids;
mod pinned;
mod proof;
#[cfg(feature = "prove")]
mod seal;
#[cfg(feature = "sign")]
mod sign;
mod signature;
#[cfg(feature = "prove")]
mod signer;
#[cfg(feature = "prove")]
mod transport;
mod types;
mod verified;
#[cfg(any(feature = "prove", feature = "check-guest"))]
mod wasm;

#[cfg(feature = "ic-cert")]
pub use certificate::{
    CERTIFICATE_MAX_AGE, MAINNET_ROOT_KEY, ROOT_KEY_LEN, RootKey, certificate_time_ns, verify_attestation_key,
    verify_certificate,
};
#[cfg(feature = "prove")]
pub use client::{
    Client, MAX_CLAIM_TRANSACTIONS, RunOptions, STDOUT_LIMIT, check_expected_stdout, validate_tx_hash,
    validate_tx_hashes,
};
#[cfg(all(feature = "prove", feature = "sign"))]
pub use deploy::updatable_sign_falcon;
#[cfg(feature = "prove")]
pub use deploy::{
    BuiltDeploy, MAX_INGRESS_ARG_BYTES, MAX_INGRESS_BYTES, check_against_stored, encoded_signed_deploy_len, immutable,
    immutable_auto, immutable_xz, prepare_wire_wasm, updatable_first, updatable_replace,
};
#[cfg(feature = "prove")]
pub use error::SealError;
pub use error::{ArgumentError, ClientError, VerificationFailure};
#[cfg(feature = "check-guest")]
#[doc(hidden)]
pub use guest::internal as guest_internal;
#[cfg(feature = "check-guest")]
pub use guest::{GuestCheckError, GuestInfo, check_guest};
pub use ic_principal::Principal;
pub use ids::{IdBytes, Nonce, SigningNonce, Vk};
#[cfg(feature = "test-overrides")]
pub use pinned::CUSTOM_DEPOSIT_WATCHER_URL;
pub use pinned::{
    ATTESTATION_KEY_LEN, MAINNET_ATTESTATION_KEY, MAINNET_DEPOSIT_WATCHER_URL, MAINNET_SIGNER,
    MAINNET_SIGNER_PRINCIPAL, MAINNET_TEEVM, MAINNET_TEEVM_PRINCIPAL, PINNED_ATTESTATION_KEY,
    PINNED_DEPOSIT_WATCHER_URL, mainnet_signer, mainnet_teevm, watch_endpoint, watch_request_body,
};
pub use proof::{PinnedRun, verify_pinned_proof};
#[cfg(feature = "prove")]
pub use seal::seal;
#[cfg(feature = "sign")]
pub use sign::{
    FALCON_SECRET_KEY_LEN, FalconKeyPair, FnDsaCryptoRng, FnDsaRngCore, FnDsaRngError, falcon_public_key_from_secret,
    generate_falcon_keypair, sign_deploy_falcon,
};
pub use signature::{
    CERTIFIED_ATTESTATION_KEY_DOMAIN, PRIVATE_INPUT_INFO, PUBLIC_KEYS_CONTEXT, attestation_key_hash,
    ecdsa_prehash_is_zero, module_hash, public_key_decodes, public_key_len, public_keys_message, signature_len,
    signed_message, updatable_vk, verify_deploy, verify_public_keys, verify_stdout,
};
#[cfg(feature = "prove")]
pub use signer::{FnDsaSignature, SIGNER_MAX_IDENTIFIER_LEN, SignerClient};
#[cfg(feature = "prove")]
pub use transport::{Transport, TransportError};
pub use types::SignatureScheme;
#[cfg(feature = "prove")]
pub use types::{
    AttestationKeyResponse, AttestationKeyResult, BalanceResult, DeployRequest, DeployResponse, DeployResult,
    DepositAddressResult, Error, LedgerError, ModuleMetadata, ModuleMetadataRequest, ModuleMetadataResult,
    PrepareError, PrepareRequest, PrepareResponse, PrepareResult, Prices, PublicKeyRequest, PublicKeyResponse,
    PublicKeyResult, Purchase, PurchaseResponse, PurchaseResult, RunRequest, RunResponse, RunResult, Signed,
};
#[cfg(feature = "ic-cert")]
pub use verified::VerifiedAttestationKey;
pub use verified::{VerifiedPublicKeys, VerifiedRun};
#[cfg(any(feature = "prove", feature = "check-guest"))]
pub use wasm::{MAX_WASM_BYTES, MAX_XZ_MEMORY_KIB, WASM_MAGIC, decode_wasm_module};
