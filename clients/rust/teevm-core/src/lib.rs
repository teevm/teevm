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
//!   and `flate2`.
//! - `verify`: `ed25519` and `secp256k1` (all four teeVM stdout signature schemes
//!   plus Falcon-1024 pinned attestation verification). Verify-only clients enable
//!   it without pulling in IC certificate verification, CBOR, BLS12-381, or wall
//!   clocks.
//! - `ic-cert`: IC certificate checks (`RootKey`, `verify_certificate`,
//!   `verify_attestation_key`) used by IC HTTP transport, key export, test setup,
//!   and the captured mainnet certificate test.
//! - `ed25519`: Ed25519 stdout and deploy signatures.
//! - `secp256k1`: ECDSA and Schnorr secp256k1 stdout and deploy signatures.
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
mod ids;
mod pinned;
mod proof;
#[cfg(feature = "prove")]
mod seal;
mod signature;
#[cfg(feature = "prove")]
mod transport;
mod types;
mod verified;

#[cfg(feature = "ic-cert")]
pub use certificate::{
    CERTIFICATE_MAX_AGE, MAINNET_ROOT_KEY, ROOT_KEY_LEN, RootKey, certificate_time_ns, verify_attestation_key,
    verify_certificate,
};
#[cfg(feature = "prove")]
pub use client::{Client, RunOptions, STDOUT_LIMIT, check_expected_stdout};
#[cfg(feature = "prove")]
pub use deploy::{BuiltDeploy, MAX_WASM_BYTES, check_against_stored, immutable, updatable_first, updatable_replace};
#[cfg(feature = "prove")]
pub use error::SealError;
pub use error::{ArgumentError, ClientError, VerificationFailure};
pub use ic_principal::Principal;
pub use ids::{IdBytes, Nonce, SigningNonce, Vk};
pub use pinned::{
    ATTESTATION_KEY_LEN, MAINNET_ATTESTATION_KEY, MAINNET_TEEVM, MAINNET_TEEVM_PRINCIPAL, PINNED_ATTESTATION_KEY,
    mainnet_teevm,
};
pub use proof::{PinnedRun, verify_pinned_proof};
#[cfg(feature = "prove")]
pub use seal::seal;
pub use signature::{
    CERTIFIED_ATTESTATION_KEY_DOMAIN, PRIVATE_INPUT_INFO, PUBLIC_KEYS_CONTEXT, attestation_key_hash,
    ecdsa_prehash_is_zero, module_hash, public_key_decodes, public_key_len, public_keys_message, signature_len,
    signed_message, updatable_vk, verify_deploy, verify_public_keys, verify_stdout,
};
#[cfg(feature = "prove")]
pub use transport::{Transport, TransportError};
pub use types::SignatureScheme;
#[cfg(feature = "prove")]
pub use types::{
    AttestationKeyResponse, AttestationKeyResult, BalanceResult, DeployRequest, DeployResponse, DeployResult, Error,
    LedgerError, ModuleMetadata, ModuleMetadataRequest, ModuleMetadataResult, PrepareError, PrepareRequest,
    PrepareResponse, PrepareResult, Prices, PublicKeyRequest, PublicKeyResponse, PublicKeyResult, RunRequest,
    RunResponse, RunResult, Signed,
};
#[cfg(feature = "ic-cert")]
pub use verified::VerifiedAttestationKey;
pub use verified::{VerifiedPublicKeys, VerifiedRun};
