use fn_dsa::{FN_DSA_LOGN_1024, VerifyingKey as _, VerifyingKey1024, vrfy_key_size};
use ic_cbor::{CertificateToCbor as _, parse_cbor_principals_array};
use ic_certificate_verification::VerifyCertificate as _;
use ic_certification::{Certificate, Delegation, HashTree, LookupResult, SubtreeLookupResult};
use ic_principal::Principal;

use crate::error::{ArgumentError, ClientError, VerificationFailure};
use crate::signature::attestation_key_hash;
use crate::verified::VerifiedAttestationKey;

/// Five minutes, matching the usual IC ingress window.
///
/// `Client` uses this value as the default certificate age limit.
/// The unit is nanoseconds.
pub const CERTIFICATE_MAX_AGE: u128 = 5 * 60 * 1_000_000_000;

/// Length in bytes of a DER-encoded IC BLS12-381 root public key.
pub const ROOT_KEY_LEN: usize = 133;

/// DER-encoded BLS12-381 root public key of the Internet Computer mainnet.
pub const MAINNET_ROOT_KEY: [u8; ROOT_KEY_LEN] = *b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00\x81\x4c\x0e\x6e\xc7\x1f\xab\x58\x3b\x08\xbd\x81\x37\x3c\x25\x5c\x3c\x37\x1b\x2e\x84\x86\x3c\x98\xa4\xf1\xe0\x8b\x74\x23\x5d\x14\xfb\x5d\x9c\x0c\xd5\x46\xd9\x68\x5f\x91\x3a\x0c\x0b\x2c\xc5\x34\x15\x83\xbf\x4b\x43\x92\xe4\x67\xdb\x96\xd6\x5b\x9b\xb4\xcb\x71\x71\x12\xf8\x47\x2e\x0d\x5a\x4d\x14\x50\x5f\xfd\x74\x84\xb0\x12\x91\x09\x1c\x5f\x87\xb9\x88\x83\x46\x3f\x98\x09\x1a\x0b\xaa\xae";

const FALCON_PUBLIC_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);

/// DER-encoded BLS12-381 root public key of an Internet Computer network.
///
/// Certificate checks trust this key. Pass [`RootKey::mainnet`] on mainnet.
/// Pass the local network root key on PocketIC or another replica.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RootKey {
    bytes: Vec<u8>,
}

impl RootKey {
    /// Root key of Internet Computer mainnet.
    pub fn mainnet() -> Self {
        Self {
            bytes: MAINNET_ROOT_KEY.to_vec(),
        }
    }

    /// Builds a root key from DER bytes.
    ///
    /// Returns [`ArgumentError::RootKeyLength`] when `bytes` is not
    /// [`ROOT_KEY_LEN`] bytes. This constructor does not parse the DER.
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

    /// DER bytes of this root key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Checks an IC certificate for `canister_id` under `root_key`.
///
/// The BLS signature, the time window, and any subnet delegation must all pass.
/// A delegation is accepted only when its canister-range list is present, non-empty,
/// and contains `canister_id`. A pruned, absent, or empty list is rejected.
/// An unknown new range path still requires the legacy range list.
pub fn verify_certificate(
    certificate: &[u8],
    canister_id: &Principal,
    root_key: &RootKey,
    now_ns: u128,
    max_age_ns: u128,
) -> Result<(), ClientError> {
    verify_parsed(certificate, canister_id, root_key, now_ns, max_age_ns).map(drop)
}

/// Extracts the `/time` Unix timestamp in nanoseconds from a CBOR IC certificate.
pub fn certificate_time_ns(certificate: &[u8]) -> Result<u128, ClientError> {
    let parsed = Certificate::from_cbor(certificate).map_err(|_| VerificationFailure::Certificate)?;
    let LookupResult::Found(encoded) = parsed.tree.lookup_path(&[b"time".as_slice()]) else {
        return Err(VerificationFailure::Certificate.into());
    };
    decode_uleb128(encoded).ok_or_else(|| VerificationFailure::Certificate.into())
}

fn decode_uleb128(bytes: &[u8]) -> Option<u128> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().enumerate() {
        let shift = index * 7;
        if shift >= 64 {
            return None;
        }
        let low = u64::from(byte & 0x7f);
        if shift == 63 && low > 1 {
            return None;
        }
        value |= low << shift;
        if byte & 0x80 == 0 {
            return (index + 1 == bytes.len()).then_some(u128::from(value));
        }
    }
    None
}

/// Checks an `attestation_key` reply against the IC root key.
///
/// `public_key` must be a 1793-byte Falcon-1024 verifying key. `certificate`
/// is the CBOR IC state-tree certificate from the same reply. `now_ns` is
/// Unix time in nanoseconds. `max_age_ns` is the allowed certificate age.
///
/// [`verify_certificate`] must accept `certificate`. `/canister/<canister_id>/certified_data`
/// must equal [`attestation_key_hash`] of `public_key`.
///
/// Returns [`VerificationFailure::Certificate`] when the certificate fails.
/// Returns [`VerificationFailure::AttestationBinding`] when the key length,
/// the certified hash, or the Falcon decode fails.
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
    let parsed = verify_parsed(certificate, canister_id, root_key, now_ns, max_age_ns)?;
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
    Ok(VerifiedAttestationKey::new(public_key.to_vec(), certificate.to_vec()))
}

fn verify_parsed(
    certificate: &[u8],
    canister_id: &Principal,
    root_key: &RootKey,
    now_ns: u128,
    max_age_ns: u128,
) -> Result<Certificate, ClientError> {
    let parsed = Certificate::from_cbor(certificate).map_err(|_| VerificationFailure::Certificate)?;
    parsed
        .verify(canister_id.as_slice(), root_key.as_bytes(), &now_ns, &max_age_ns)
        .map_err(|_| VerificationFailure::Certificate)?;
    if let Some(delegation) = parsed.delegation.as_ref() {
        delegation_covers(delegation, canister_id)?;
    }
    Ok(parsed)
}

/// Accepts a delegation only when `/canister_ranges/<subnet_id>` or the legacy
/// `/subnet/<subnet_id>/canister_ranges` is a non-empty list that contains `canister_id`.
/// A pruned, absent, or empty list is rejected. An unknown new path still consults the legacy path.
fn delegation_covers(delegation: &Delegation, canister_id: &Principal) -> Result<(), ClientError> {
    let cert =
        Certificate::from_cbor(delegation.certificate.as_slice()).map_err(|_| VerificationFailure::Certificate)?;
    let ranges = match cert
        .tree
        .lookup_subtree(&[b"canister_ranges".as_slice(), delegation.subnet_id.as_slice()])
    {
        SubtreeLookupResult::Found(subtree) => ranges_under(&subtree)?,
        SubtreeLookupResult::Absent | SubtreeLookupResult::Unknown => {
            legacy_ranges(&cert, delegation.subnet_id.as_slice())?
        }
    };
    if ranges.is_empty()
        || !ranges
            .iter()
            .any(|(low, high)| canister_id >= low && canister_id <= high)
    {
        return Err(VerificationFailure::Certificate.into());
    }
    Ok(())
}

fn ranges_under(tree: &HashTree) -> Result<Vec<(Principal, Principal)>, ClientError> {
    let paths = tree.list_paths();
    if paths.is_empty() {
        return Err(VerificationFailure::Certificate.into());
    }
    let mut ranges = Vec::new();
    for path in paths {
        let Some(key) = path.first() else {
            return Err(VerificationFailure::Certificate.into());
        };
        let LookupResult::Found(data) = tree.lookup_path([key.as_bytes()]) else {
            return Err(VerificationFailure::Certificate.into());
        };
        let parsed = parse_cbor_principals_array(data).map_err(|_| VerificationFailure::Certificate)?;
        ranges.extend(parsed);
    }
    if ranges.is_empty() {
        return Err(VerificationFailure::Certificate.into());
    }
    Ok(ranges)
}

fn legacy_ranges(cert: &Certificate, subnet_id: &[u8]) -> Result<Vec<(Principal, Principal)>, ClientError> {
    let path = [b"subnet".as_slice(), subnet_id, b"canister_ranges".as_slice()];
    let data = match cert.tree.lookup_path(path) {
        LookupResult::Found(data) => data,
        LookupResult::Absent | LookupResult::Unknown | LookupResult::Error => {
            return Err(VerificationFailure::Certificate.into());
        }
    };
    let ranges = parse_cbor_principals_array(data).map_err(|_| VerificationFailure::Certificate)?;
    if ranges.is_empty() {
        return Err(VerificationFailure::Certificate.into());
    }
    Ok(ranges)
}
