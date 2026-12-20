#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Transport-agnostic teeVM client.
//!
//! This crate checks IC certificates, Falcon attestations, and stdout signatures
//! offline. With the default `prove` feature it also encodes Candid requests,
//! seals a private input, and builds deploys. It does not speak HTTP. `Client`
//! is generic over `Transport` and `Clock`.
//!
//! Use this crate when you already have a canister transport, or when you only
//! need the offline checks. Use `teevm-client` when you want `ic-agent` on a
//! native host. See `README.md` in this crate for deploy, sealed-run, and
//! verification examples.
//!
//! # Features
//!
//! - `prove` (default): `verify`, plus Candid types, `Client`, `seal`, and the
//!   deploy builders. It pulls in `candid`, `hpke`, `ml-kem`, `serde`, and `flate2`.
//! - `verify`: `ic-cert`, `ed25519`, and `secp256k1`. Verify-only clients enable it.
//! - `ic-cert`: IC certificate checks, `RootKey`, `Proof`, and `verify_proof`.
//! - `ed25519`: Ed25519 stdout and deploy signatures.
//! - `secp256k1`: ECDSA and Schnorr secp256k1 stdout and deploy signatures.
//!
//! With no features, Falcon-1024 attestations and stdout signatures still verify.
//! [`verify_proof_with_attestation_key`] checks a run under a pinned attestation key.
//! A scheme whose feature is off fails closed: [`verify_stdout`] returns false and
//! [`verify_proof_with_attestation_key`] returns [`VerificationFailure::UnsupportedScheme`].
//!
//! # Trust
//!
//! A verified result rests on three keys.
//!
//! 1. The IC root key in `RootKey`. Mainnet uses `MAINNET_ROOT_KEY`.
//! 2. The IC subnet certificate. `verify_attestation_key` checks the
//!    certificate under that root key and binds `certified_data` to
//!    [`attestation_key_hash`] of the Falcon-1024 key.
//! 3. The teeVM attestation key. That key signs `public_keys` replies.
//!    Stdout signatures then verify under the attested scheme keys.
//!
//! [`verify_proof_with_attestation_key`] skips the first two keys and trusts the
//! attestation key the caller passes in.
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
    CERTIFICATE_MAX_AGE, MAINNET_ROOT_KEY, ROOT_KEY_LEN, RootKey, verify_attestation_key, verify_certificate,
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
pub use proof::{PinnedProof, verify_proof_with_attestation_key};
#[cfg(feature = "ic-cert")]
pub use proof::{Proof, verify_proof};
#[cfg(feature = "prove")]
pub use seal::seal;
pub use signature::{
    CERTIFIED_ATTESTATION_KEY_DOMAIN, PRIVATE_INPUT_INFO, PUBLIC_KEYS_CONTEXT, attestation_key_hash,
    ecdsa_prehash_is_zero, module_hash, public_key_decodes, public_key_len, public_keys_message, signature_len,
    signed_message, updatable_vk, verify_deploy, verify_public_keys, verify_stdout,
};
#[cfg(feature = "prove")]
pub use transport::{Clock, Transport, TransportError};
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
