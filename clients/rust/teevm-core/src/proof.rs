use std::collections::BTreeMap;

use ic_principal::Principal;

use crate::error::{ClientError, VerificationFailure};
use crate::ids::{SigningNonce, Vk};
use crate::pinned::mainnet_teevm;
use crate::signature::{scheme_enabled, verify_public_keys, verify_stdout};
use crate::types::SignatureScheme;
use crate::verified::VerifiedRun;

/// Replies from one teeVM run, verified offline against [`crate::PINNED_ATTESTATION_KEY`].
///
/// No IC certificate, IC root key, runtime key override, or wall clock is needed.
/// `canister_id: None` selects [`crate::mainnet_teevm`].
#[derive(Clone, Debug)]
pub struct PinnedRun<'a> {
    /// teeVM canister id. `None` selects [`crate::mainnet_teevm`].
    pub canister_id: Option<Principal>,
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

/// Checks a run offline against [`crate::PINNED_ATTESTATION_KEY`]: attestation, then stdout signatures.
///
/// Uses [`crate::mainnet_teevm`] when `canister_id` is `None`. Needs no IC certificate,
/// IC root key, or wall clock.
///
/// 1. [`verify_public_keys`] must accept `public_keys` under [`crate::PINNED_ATTESTATION_KEY`]
///    for `vk`, `signing_nonce`, and `canister_id`.
/// 2. Every scheme in `public_keys` must be enabled in this build and must have a signature in
///    `signatures` that [`verify_stdout`] accepts over `committed`.
/// 3. `signatures` must hold no scheme outside `public_keys`.
///
/// Returns [`VerificationFailure::Attestation`] from step 1,
/// [`VerificationFailure::UnsupportedScheme`] or [`VerificationFailure::Signature`] naming the
/// scheme from step 2, or [`VerificationFailure::Signature`] naming the extra scheme from step 3.
pub fn verify_pinned_proof(proof: &PinnedRun<'_>) -> Result<VerifiedRun, ClientError> {
    let canister_id = proof.canister_id.unwrap_or_else(mainnet_teevm);
    if !verify_public_keys(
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
