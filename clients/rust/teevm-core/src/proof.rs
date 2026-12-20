use std::collections::BTreeMap;

use ic_principal::Principal;

#[cfg(feature = "ic-cert")]
use crate::certificate::{CERTIFICATE_MAX_AGE, RootKey, verify_attestation_key};
use crate::error::{ClientError, VerificationFailure};
use crate::ids::{SigningNonce, Vk};
use crate::pinned::{PINNED_ATTESTATION_KEY, mainnet_teevm};
use crate::signature::{scheme_enabled, verify_public_keys_any, verify_stdout};
use crate::types::SignatureScheme;
use crate::verified::VerifiedRun;

/// Replies from one teeVM run, as a verifier receives them.
///
/// `attestation_key` and `certificate` come from `attestation_key`. `public_keys` and
/// `attestation` come from `public_keys`. `committed` and `signatures` come from `run`.
#[cfg(feature = "ic-cert")]
#[derive(Clone, Debug)]
pub struct Proof<'a> {
    /// 1793-byte Falcon-1024 attestation verifying key.
    pub attestation_key: &'a [u8],
    /// CBOR IC certificate whose `certified_data` binds `attestation_key`.
    pub certificate: &'a [u8],
    /// teeVM canister id.
    pub canister_id: Principal,
    /// IC root key. `None` selects [`RootKey::mainnet`].
    pub root_key: Option<&'a RootKey>,
    /// Unix time in nanoseconds used for certificate freshness.
    pub now_ns: u128,
    /// Allowed certificate age in nanoseconds. `None` selects [`CERTIFICATE_MAX_AGE`].
    pub max_age_ns: Option<u128>,
    /// Module VK the scheme keys were derived for.
    pub vk: Vk,
    /// Signing nonce the scheme keys were derived for.
    pub signing_nonce: SigningNonce,
    /// Scheme public keys from the `public_keys` reply.
    pub public_keys: &'a BTreeMap<SignatureScheme, Vec<u8>>,
    /// Falcon-1024 attestation of `public_keys`.
    pub attestation: &'a [u8],
    /// Guest stdout that the signatures cover.
    pub committed: &'a [u8],
    /// Stdout signatures from the `run` reply.
    pub signatures: &'a BTreeMap<SignatureScheme, Vec<u8>>,
}

/// Replies from one teeVM run, checked against an attestation key the verifier already trusts.
///
/// The caller vouches for `attestation_key`, for example by pinning a key it checked earlier
/// against an IC certificate. `public_keys` and `attestation` come from `public_keys`.
/// `committed` and `signatures` come from `run`.
#[derive(Clone, Debug)]
pub struct PinnedProof<'a> {
    /// Trusted 1793-byte Falcon-1024 attestation verifying key.
    pub attestation_key: &'a [u8],
    /// teeVM canister id.
    pub canister_id: Principal,
    /// Module VK the scheme keys were derived for.
    pub vk: Vk,
    /// Signing nonce the scheme keys were derived for.
    pub signing_nonce: SigningNonce,
    /// Scheme public keys from the `public_keys` reply.
    pub public_keys: &'a BTreeMap<SignatureScheme, Vec<u8>>,
    /// Falcon-1024 attestation of `public_keys`.
    pub attestation: &'a [u8],
    /// Guest stdout that the signatures cover.
    pub committed: &'a [u8],
    /// Stdout signatures from the `run` reply.
    pub signatures: &'a BTreeMap<SignatureScheme, Vec<u8>>,
}

/// Replies from one teeVM run, verified offline against pinned attestation key(s).
///
/// No IC certificate, IC root key, or wall clock is needed.
/// - `canister_id`: `None` selects [`crate::mainnet_teevm`].
/// - `attestation_keys`: `None` selects the build's pinned key ([`PINNED_ATTESTATION_KEY`]).
///   `Some(keys)` accepts an attestation verified by any key in `keys` (supporting rotation);
///   an empty slice fails closed with [`VerificationFailure::Attestation`].
#[derive(Clone, Debug)]
pub struct PinnedRun<'a> {
    /// teeVM canister id. `None` selects [`crate::mainnet_teevm`].
    pub canister_id: Option<Principal>,
    /// Trusted Falcon-1024 attestation keys. `None` selects [`PINNED_ATTESTATION_KEY`].
    pub attestation_keys: Option<&'a [&'a [u8]]>,
    /// Module VK the scheme keys were derived for.
    pub vk: Vk,
    /// Signing nonce the scheme keys were derived for.
    pub signing_nonce: SigningNonce,
    /// Scheme public keys from the `public_keys` reply.
    pub public_keys: &'a BTreeMap<SignatureScheme, Vec<u8>>,
    /// Falcon-1024 attestation of `public_keys`.
    pub attestation: &'a [u8],
    /// Guest stdout that the signatures cover.
    pub committed: &'a [u8],
    /// Stdout signatures from the `run` reply.
    pub signatures: &'a BTreeMap<SignatureScheme, Vec<u8>>,
}

/// Checks a whole run offline: certificate, attestation, then stdout signatures.
///
/// 1. [`verify_attestation_key`] must accept `attestation_key` and `certificate`.
/// 2. [`verify_proof_with_attestation_key`] must accept the rest of the proof under that key.
///
/// Returns the error of the first check that fails: a certificate failure from step 1, or
/// the error of [`verify_proof_with_attestation_key`] from step 2.
#[cfg(feature = "ic-cert")]
pub fn verify_proof(proof: &Proof<'_>) -> Result<VerifiedRun, ClientError> {
    let mainnet = RootKey::mainnet();
    let attestation_key = verify_attestation_key(
        proof.attestation_key,
        proof.certificate,
        &proof.canister_id,
        proof.root_key.unwrap_or(&mainnet),
        proof.now_ns,
        proof.max_age_ns.unwrap_or(CERTIFICATE_MAX_AGE),
    )?;
    verify_proof_with_attestation_key(&PinnedProof {
        attestation_key: attestation_key.public_key(),
        canister_id: proof.canister_id,
        vk: proof.vk,
        signing_nonce: proof.signing_nonce,
        public_keys: proof.public_keys,
        attestation: proof.attestation,
        committed: proof.committed,
        signatures: proof.signatures,
    })
}

/// Checks a run offline under a trusted attestation key: attestation, then stdout signatures.
///
/// No IC certificate is checked. Use this when the attestation key is pinned.
///
/// 1. [`crate::verify_public_keys`] must accept `public_keys` under `attestation_key` for `vk`,
///    `signing_nonce`, and `canister_id`.
/// 2. Every scheme in `public_keys` must be enabled in this build and must have a signature in
///    `signatures` that [`verify_stdout`] accepts over `committed`.
/// 3. `signatures` must hold no scheme outside `public_keys`.
///
/// Returns [`VerificationFailure::Attestation`] from step 1,
/// [`VerificationFailure::UnsupportedScheme`] or [`VerificationFailure::Signature`] naming the
/// scheme from step 2, or [`VerificationFailure::Signature`] naming the extra scheme from step 3.
pub fn verify_proof_with_attestation_key(proof: &PinnedProof<'_>) -> Result<VerifiedRun, ClientError> {
    let keys = [proof.attestation_key];
    verify_pinned_proof(&PinnedRun {
        canister_id: Some(proof.canister_id),
        attestation_keys: Some(&keys),
        vk: proof.vk,
        signing_nonce: proof.signing_nonce,
        public_keys: proof.public_keys,
        attestation: proof.attestation,
        committed: proof.committed,
        signatures: proof.signatures,
    })
}

/// Checks a run offline under pinned attestation key(s): attestation, then stdout signatures.
///
/// Uses [`crate::mainnet_teevm`] when `canister_id` is `None`, and [`PINNED_ATTESTATION_KEY`]
/// when `attestation_keys` is `None`. Needs no IC certificate, IC root key, or wall clock.
///
/// 1. [`verify_public_keys_any`] must accept `public_keys` under at least one trusted attestation
///    key for `vk`, `signing_nonce`, and `canister_id`.
/// 2. Every scheme in `public_keys` must be enabled in this build and must have a signature in
///    `signatures` that [`verify_stdout`] accepts over `committed`.
/// 3. `signatures` must hold no scheme outside `public_keys`.
///
/// Returns [`VerificationFailure::Attestation`] from step 1,
/// [`VerificationFailure::UnsupportedScheme`] or [`VerificationFailure::Signature`] naming the
/// scheme from step 2, or [`VerificationFailure::Signature`] naming the extra scheme from step 3.
pub fn verify_pinned_proof(proof: &PinnedRun<'_>) -> Result<VerifiedRun, ClientError> {
    let default_keys = [PINNED_ATTESTATION_KEY.as_slice()];
    let trusted = proof.attestation_keys.unwrap_or(&default_keys);
    let canister_id = proof.canister_id.unwrap_or_else(mainnet_teevm);
    if !verify_public_keys_any(
        trusted,
        &proof.vk,
        &proof.signing_nonce,
        canister_id.as_slice(),
        proof.public_keys,
        proof.attestation,
    ) {
        return Err(VerificationFailure::Attestation.into());
    }
    for (scheme, public_key) in proof.public_keys {
        if !scheme_enabled(*scheme) {
            return Err(VerificationFailure::UnsupportedScheme { scheme: *scheme }.into());
        }
        let signed = proof
            .signatures
            .get(scheme)
            .is_some_and(|signature| verify_stdout(*scheme, public_key, proof.committed, signature));
        if !signed {
            return Err(VerificationFailure::Signature { scheme: *scheme }.into());
        }
    }
    if let Some(scheme) = proof
        .signatures
        .keys()
        .find(|scheme| !proof.public_keys.contains_key(scheme))
    {
        return Err(VerificationFailure::Signature { scheme: *scheme }.into());
    }
    Ok(VerifiedRun::new(
        proof.committed.to_vec(),
        proof.signatures.clone(),
        proof.public_keys.clone(),
        proof.attestation.to_vec(),
    ))
}
