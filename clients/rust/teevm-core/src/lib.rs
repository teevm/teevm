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
//! - `prove` (default): `verify`, `ic-cert`, plus Candid types, `Client`, `seal`,
//!   and the deploy builders. It pulls in `candid`, `hpke`, `ml-kem`, `serde`,
//!   and `flate2`.
//! - `verify`: `ed25519` and `secp256k1` (all four teeVM stdout signature schemes
//!   plus Falcon-1024 pinned attestation verification). Verify-only clients enable
//!   it without pulling in IC certificate verification, CBOR, BLS12-381, or wall
//!   clocks.
//! - `ic-cert`: IC certificate checks, `RootKey`, `Proof`, and `verify_proof`.
//! - `ed25519`: Ed25519 stdout and deploy signatures.
//! - `secp256k1`: ECDSA and Schnorr secp256k1 stdout and deploy signatures.
//! - `test-overrides`: allows overriding [`PINNED_ATTESTATION_KEY`] at compile
//!   time via `TEEVM_ATTESTATION_KEY` for test builds.
//!
//! With no features, Falcon-1024 attestations and stdout signatures still verify
//! against the pinned mainnet key ([`MAINNET_ATTESTATION_KEY`]) or caller-supplied
//! key(s). [`verify_pinned_proof`] and [`verify_proof_with_attestation_key`] check
//! a run under pinned attestation key(s). A scheme whose feature is off fails
//! closed: [`verify_stdout`] returns false and [`verify_pinned_proof`] returns
//! [`VerificationFailure::UnsupportedScheme`].
//!
//! # Trust
//!
//! A verified result rests on three keys, or directly on a pinned attestation key.
//!
//! 1. The IC root key in `RootKey`. Mainnet uses `MAINNET_ROOT_KEY`.
//! 2. The IC subnet certificate. `verify_attestation_key` checks the
//!    certificate under that root key and binds `certified_data` to
//!    [`attestation_key_hash`] of the Falcon-1024 key.
//! 3. The teeVM attestation key. That key signs `public_keys` replies.
//!    Stdout signatures then verify under the attested scheme keys.
//!
//! [`verify_pinned_proof`] and [`verify_proof_with_attestation_key`] skip the
//! first two keys and trust the pinned mainnet key or the key(s) the caller
//! passes in.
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
#[cfg(feature = "prove")]
pub use pinned::AttestationPolicy;
pub use pinned::{
    ATTESTATION_KEY_LEN, AttestationKey, MAINNET_ATTESTATION_KEY, MAINNET_TEEVM, MAINNET_TEEVM_PRINCIPAL,
    PINNED_ATTESTATION_KEY, mainnet_teevm,
};
pub use proof::{PinnedProof, PinnedRun, verify_pinned_proof, verify_proof_with_attestation_key};
#[cfg(feature = "ic-cert")]
pub use proof::{Proof, verify_proof};
#[cfg(feature = "prove")]
pub use seal::seal;
pub use signature::{
    CERTIFIED_ATTESTATION_KEY_DOMAIN, PRIVATE_INPUT_INFO, PUBLIC_KEYS_CONTEXT, attestation_key_hash,
    ecdsa_prehash_is_zero, module_hash, public_key_decodes, public_key_len, public_keys_message, signature_len,
    signed_message, updatable_vk, verify_deploy, verify_public_keys, verify_public_keys_any, verify_stdout,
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
