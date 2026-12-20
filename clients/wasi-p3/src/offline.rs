use std::collections::BTreeMap;

#[cfg(feature = "ic-cert")]
use teevm_core::{CERTIFICATE_MAX_AGE, Proof, RootKey, verify_attestation_key};
use teevm_core::{
    MAINNET_ATTESTATION_KEY, PINNED_ATTESTATION_KEY, PinnedRun, Principal, SignatureScheme, SigningNonce, VerifiedRun,
    Vk, mainnet_teevm, verify_public_keys_any, verify_stdout,
};

use crate::error::Error;

/// Hardcoded mainnet Falcon-1024 attestation key for `tacke-5iaaa-aaaay-aae4q-cai` (1793 bytes).
pub fn mainnet_attestation_key() -> &'static [u8] {
    &MAINNET_ATTESTATION_KEY
}

/// Default pinned Falcon-1024 attestation key for this build (1793 bytes).
pub fn pinned_attestation_key() -> &'static [u8] {
    &PINNED_ATTESTATION_KEY
}

/// Offline attestation-key check against an IC state-tree certificate.
#[cfg(feature = "ic-cert")]
pub fn verify_attestation(
    public_key: &[u8],
    certificate: &[u8],
    canister_id: &str,
    root_key_bytes: &[u8],
    now_ns: u64,
) -> Result<Vec<u8>, Error> {
    let canister = principal_or_mainnet(canister_id)?;
    let root = root_key(root_key_bytes)?;
    let verified = verify_attestation_key(
        public_key,
        certificate,
        &canister,
        &root,
        u128::from(now_ns),
        CERTIFICATE_MAX_AGE,
    )?;
    Ok(verified.public_key().to_vec())
}

/// Offline `public-keys` attestation check.
///
/// Empty `attestation_key` selects [`pinned_attestation_key`]. Empty `canister_id` selects
/// mainnet (`tacke-5iaaa-aaaay-aae4q-cai`).
pub fn verify_keys(
    attestation_key: &[u8],
    vk: &[u8],
    signing_nonce: &[u8],
    canister_id: &str,
    keys: &BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: &[u8],
) -> Result<(), Error> {
    let key = if attestation_key.is_empty() {
        pinned_attestation_key()
    } else {
        attestation_key
    };
    verify_keys_any(&[key], vk, signing_nonce, canister_id, keys, attestation)
}

/// Offline `public-keys` attestation check against a list of trusted attestation keys.
///
/// Empty `canister_id` selects mainnet (`tacke-5iaaa-aaaay-aae4q-cai`).
/// An empty `attestation_keys` slice fails closed.
pub fn verify_keys_any(
    attestation_keys: &[&[u8]],
    vk: &[u8],
    signing_nonce: &[u8],
    canister_id: &str,
    keys: &BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: &[u8],
) -> Result<(), Error> {
    let canister = principal_or_mainnet(canister_id)?;
    if verify_public_keys_any(
        attestation_keys,
        &Vk::parse(vk)?,
        &SigningNonce::parse(signing_nonce)?,
        canister.as_slice(),
        keys,
        attestation,
    ) {
        Ok(())
    } else {
        Err(Error::new("public_keys attestation did not verify"))
    }
}

/// Offline stdout signature check.
pub fn verify_output(
    committed: &[u8],
    signatures: &BTreeMap<SignatureScheme, Vec<u8>>,
    public_keys: &BTreeMap<SignatureScheme, Vec<u8>>,
) -> Result<(), Error> {
    if signatures.is_empty() || signatures.len() != public_keys.len() {
        return Err(Error::new("signature set does not match the public keys"));
    }
    for (scheme, signature) in signatures {
        let Some(public_key) = public_keys.get(scheme) else {
            return Err(Error::new("signature set does not match the public keys"));
        };
        if !verify_stdout(*scheme, public_key, committed, signature) {
            return Err(Error::new(format!("{scheme} signature did not verify")));
        }
    }
    Ok(())
}

/// Replies from one teeVM run verified offline against pinned attestation key(s).
///
/// Needs no IC certificate, IC root key, or wall clock.
#[derive(Clone, Debug)]
pub struct PinnedProofRequest<'a> {
    /// teeVM canister principal in text form. `None` or `Some("")` selects mainnet.
    pub canister_id: Option<&'a str>,
    /// Trusted 1793-byte Falcon-1024 attestation keys. `None` selects [`pinned_attestation_key`].
    /// `Some(&[])` fails closed.
    pub attestation_keys: Option<&'a [&'a [u8]]>,
    /// 32-byte module VK the scheme keys were derived for.
    pub vk: &'a [u8],
    /// 32-byte signing nonce the scheme keys were derived for.
    pub signing_nonce: &'a [u8],
    /// Scheme public keys from the `public-keys` reply.
    pub public_keys: &'a BTreeMap<SignatureScheme, Vec<u8>>,
    /// 1280-byte Falcon-1024 attestation of `public_keys`.
    pub attestation: &'a [u8],
    /// Guest stdout that the signatures cover.
    pub committed: &'a [u8],
    /// Stdout signatures from the `run` reply.
    pub signatures: &'a BTreeMap<SignatureScheme, Vec<u8>>,
}

/// Offline check of a run under pinned attestation key(s): attestation, then every stdout signature.
///
/// Needs no IC certificate, IC root key, or wall clock. See [`teevm_core::verify_pinned_proof`].
pub fn verify_pinned_proof(request: &PinnedProofRequest<'_>) -> Result<VerifiedRun, Error> {
    let canister_id = match request.canister_id {
        None | Some("") => None,
        Some(text) => Some(principal(text)?),
    };
    Ok(teevm_core::verify_pinned_proof(&PinnedRun {
        canister_id,
        attestation_keys: request.attestation_keys,
        vk: Vk::parse(request.vk)?,
        signing_nonce: SigningNonce::parse(request.signing_nonce)?,
        public_keys: request.public_keys,
        attestation: request.attestation,
        committed: request.committed,
        signatures: request.signatures,
    })?)
}

/// Replies from one teeVM run in wire form, as the `verify-proof-request` WIT record carries them.
#[cfg(feature = "ic-cert")]
#[derive(Clone, Debug)]
pub struct ProofRequest<'a> {
    /// 1793-byte Falcon-1024 attestation verifying key.
    pub attestation_key: &'a [u8],
    /// CBOR IC certificate whose `certified_data` binds `attestation_key`.
    pub certificate: &'a [u8],
    /// teeVM canister principal in text form.
    pub canister_id: &'a str,
    /// 133-byte DER IC root key. Empty selects the mainnet root key.
    pub root_key: &'a [u8],
    /// Unix time in nanoseconds used for certificate freshness.
    pub now_ns: u64,
    /// 32-byte module VK the scheme keys were derived for.
    pub vk: &'a [u8],
    /// 32-byte signing nonce the scheme keys were derived for.
    pub signing_nonce: &'a [u8],
    /// Scheme public keys from the `public-keys` reply.
    pub public_keys: &'a BTreeMap<SignatureScheme, Vec<u8>>,
    /// 1280-byte Falcon-1024 attestation of `public_keys`.
    pub attestation: &'a [u8],
    /// Guest stdout that the signatures cover.
    pub committed: &'a [u8],
    /// Stdout signatures from the `run` reply.
    pub signatures: &'a BTreeMap<SignatureScheme, Vec<u8>>,
}

/// Offline check of a whole run: certificate, attestation, then every stdout signature.
///
/// Certificate age is bounded by [`CERTIFICATE_MAX_AGE`]. See [`teevm_core::verify_proof`] for the order of checks.
#[cfg(feature = "ic-cert")]
pub fn verify_proof(request: &ProofRequest<'_>) -> Result<VerifiedRun, Error> {
    Ok(teevm_core::verify_proof(&Proof {
        attestation_key: request.attestation_key,
        certificate: request.certificate,
        canister_id: principal(request.canister_id)?,
        root_key: Some(&root_key(request.root_key)?),
        now_ns: u128::from(request.now_ns),
        max_age_ns: None,
        vk: Vk::parse(request.vk)?,
        signing_nonce: SigningNonce::parse(request.signing_nonce)?,
        public_keys: request.public_keys,
        attestation: request.attestation,
        committed: request.committed,
        signatures: request.signatures,
    })?)
}

/// Parses a scheme id.
pub fn parse_scheme(id: &str) -> Result<SignatureScheme, Error> {
    SignatureScheme::parse(id).ok_or_else(|| Error::new(format!("unknown scheme {id}")))
}

/// Current Unix time in nanoseconds, truncated to `u64`.
#[cfg(feature = "prove")]
pub fn now_ns() -> u64 {
    #[cfg(all(target_os = "wasi", target_env = "p3"))]
    {
        u64::try_from(crate::clock::unix_time_ns()).unwrap_or(u64::MAX)
    }
    #[cfg(not(all(target_os = "wasi", target_env = "p3")))]
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }
}

#[cfg(feature = "ic-cert")]
pub(crate) fn root_key(bytes: &[u8]) -> Result<RootKey, Error> {
    if bytes.is_empty() {
        Ok(RootKey::mainnet())
    } else {
        RootKey::from_der(bytes.to_vec()).map_err(Error::from)
    }
}

fn principal_or_mainnet(text: &str) -> Result<Principal, Error> {
    if text.is_empty() {
        Ok(mainnet_teevm())
    } else {
        principal(text)
    }
}

fn principal(text: &str) -> Result<Principal, Error> {
    Principal::from_text(text).map_err(|error| Error::new(error.to_string()))
}
