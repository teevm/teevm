use candid::Principal;
use fn_dsa::{FN_DSA_LOGN_1024, VerifyingKey as _, VerifyingKey1024, vrfy_key_size};
use ic_cbor::CertificateToCbor as _;
use ic_certificate_verification::VerifyCertificate as _;
use ic_certification::{Certificate, LookupResult};
use sha2::{Digest as _, Sha256};

use crate::error::{ArgumentError, ClientError, VerificationFailure};
use crate::signature::CERTIFIED_ATTESTATION_KEY_DOMAIN;
use crate::verified::VerifiedAttestationKey;

/// Five minutes, matching the usual IC ingress window.
pub const CERTIFICATE_MAX_AGE: u128 = 5 * 60 * 1_000_000_000;

pub const ROOT_KEY_LEN: usize = 133;

/// DER-encoded BLS12-381 root public key of the Internet Computer mainnet.
pub const MAINNET_ROOT_KEY: [u8; ROOT_KEY_LEN] = *b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00\x81\x4c\x0e\x6e\xc7\x1f\xab\x58\x3b\x08\xbd\x81\x37\x3c\x25\x5c\x3c\x37\x1b\x2e\x84\x86\x3c\x98\xa4\xf1\xe0\x8b\x74\x23\x5d\x14\xfb\x5d\x9c\x0c\xd5\x46\xd9\x68\x5f\x91\x3a\x0c\x0b\x2c\xc5\x34\x15\x83\xbf\x4b\x43\x92\xe4\x67\xdb\x96\xd6\x5b\x9b\xb4\xcb\x71\x71\x12\xf8\x47\x2e\x0d\x5a\x4d\x14\x50\x5f\xfd\x74\x84\xb0\x12\x91\x09\x1c\x5f\x87\xb9\x88\x83\x46\x3f\x98\x09\x1a\x0b\xaa\xae";

const FALCON_PUBLIC_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RootKey {
    bytes: Vec<u8>,
}

impl RootKey {
    pub fn mainnet() -> Self {
        Self {
            bytes: MAINNET_ROOT_KEY.to_vec(),
        }
    }

    pub fn from_der(bytes: impl Into<Vec<u8>>) -> Result<Self, ArgumentError> {
        let bytes = bytes.into();
        if bytes.len() != ROOT_KEY_LEN {
            return Err(ArgumentError::RootKeyLength {
                expected: ROOT_KEY_LEN,
                got: bytes.len(),
            });
        }
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// `SHA-256("teevm/v0/certified-attestation-key" || public_key)`.
pub fn attestation_key_hash(public_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CERTIFIED_ATTESTATION_KEY_DOMAIN);
    hasher.update(public_key);
    hasher.finalize().into()
}

pub fn verify_attestation_key(
    public_key: &[u8],
    certificate: &[u8],
    canister_id: &Principal,
    root_key: &RootKey,
    now_ns: u128,
    max_age_ns: u128,
) -> Result<VerifiedAttestationKey, ClientError> {
    if public_key.len() != FALCON_PUBLIC_KEY_LEN {
        return Err(VerificationFailure::AttestationBinding.into());
    }
    let parsed = Certificate::from_cbor(certificate).map_err(|_| VerificationFailure::Certificate)?;
    parsed
        .verify(canister_id.as_slice(), root_key.as_bytes(), &now_ns, &max_age_ns)
        .map_err(|_| VerificationFailure::Certificate)?;
    let path: [&[u8]; 3] = [b"canister", canister_id.as_slice(), b"certified_data"];
    let LookupResult::Found(certified) = parsed.tree.lookup_path(&path) else {
        return Err(VerificationFailure::Certificate.into());
    };
    if certified != attestation_key_hash(public_key) {
        return Err(VerificationFailure::AttestationBinding.into());
    }
    if VerifyingKey1024::decode(public_key).is_none() {
        return Err(VerificationFailure::AttestationBinding.into());
    }
    Ok(VerifiedAttestationKey::new(public_key.to_vec()))
}
