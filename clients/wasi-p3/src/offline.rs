use std::collections::BTreeMap;

use candid::Principal;
use teevm_core::{
    CERTIFICATE_MAX_AGE, RootKey, SignatureScheme, SigningNonce, Vk, verify_attestation_key, verify_public_keys,
    verify_stdout,
};

use crate::error::Error;

/// Offline attestation-key check.
pub fn verify_attestation(
    public_key: &[u8],
    certificate: &[u8],
    canister_id: &str,
    root_key_bytes: &[u8],
    now_ns: u64,
) -> Result<Vec<u8>, Error> {
    let canister = Principal::from_text(canister_id).map_err(|error| Error::new(error.to_string()))?;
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
pub fn verify_keys(
    attestation_key: &[u8],
    vk: &[u8],
    signing_nonce: &[u8],
    canister_id: &str,
    keys: &BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: &[u8],
) -> Result<(), Error> {
    let canister = Principal::from_text(canister_id).map_err(|error| Error::new(error.to_string()))?;
    if verify_public_keys(
        attestation_key,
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

/// Parses a scheme id.
pub fn parse_scheme(id: &str) -> Result<SignatureScheme, Error> {
    SignatureScheme::ALL
        .into_iter()
        .find(|scheme| scheme.id() == id)
        .ok_or_else(|| Error::new(format!("unknown scheme {id}")))
}

/// Current Unix time in nanoseconds, truncated to `u64`.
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

pub(crate) fn root_key(bytes: &[u8]) -> Result<RootKey, Error> {
    if bytes.is_empty() {
        Ok(RootKey::mainnet())
    } else {
        RootKey::from_der(bytes.to_vec()).map_err(Error::from)
    }
}
