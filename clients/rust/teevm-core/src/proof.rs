use std::collections::BTreeMap;

use ic_principal::Principal;

use crate::certificate::{CERTIFICATE_MAX_AGE, RootKey, verify_attestation_key};
use crate::error::{ClientError, VerificationFailure};
use crate::ids::{SigningNonce, Vk};
use crate::signature::{verify_public_keys, verify_stdout};
use crate::types::SignatureScheme;
use crate::verified::VerifiedRun;

/// Replies from one teeVM run, as a verifier receives them.
///
/// `attestation_key` and `certificate` come from `attestation_key`. `public_keys` and
/// `attestation` come from `public_keys`. `committed` and `signatures` come from `run`.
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

/// Checks a whole run offline: certificate, attestation, then stdout signatures.
///
/// 1. [`verify_attestation_key`] must accept `attestation_key` and `certificate`.
/// 2. [`verify_public_keys`] must accept `public_keys` under that key for `vk`,
///    `signing_nonce`, and `canister_id`.
/// 3. Every scheme in `public_keys` must have a signature in `signatures` that
///    [`verify_stdout`] accepts over `committed`, and `signatures` must hold no other scheme.
///
/// Returns the error of the first check that fails: a certificate failure from step 1,
/// [`VerificationFailure::Attestation`] from step 2, or [`VerificationFailure::Signature`]
/// naming the missing, extra, or invalid scheme from step 3.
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
    if !verify_public_keys(
        attestation_key.public_key(),
        &proof.vk,
        &proof.signing_nonce,
        proof.canister_id.as_slice(),
        proof.public_keys,
        proof.attestation,
    ) {
        return Err(VerificationFailure::Attestation.into());
    }
    for (scheme, public_key) in proof.public_keys {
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
