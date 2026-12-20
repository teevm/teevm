use std::collections::BTreeSet;

use fn_dsa::{FN_DSA_LOGN_1024, VerifyingKey as _, VerifyingKey1024, vrfy_key_size};
use ic_certification::certificate::{Certificate, Delegation};
use ic_certification::hash_tree::{HashTree, LookupResult, SubtreeLookupResult, empty, fork, label, leaf, pruned};
use ic_principal::Principal;
use sha2::{Digest as _, Sha256};

use crate::error::{ArgumentError, ClientError, VerificationFailure};
use crate::signature::CERTIFIED_ATTESTATION_KEY_DOMAIN;
use crate::verified::VerifiedAttestationKey;

/// Five minutes, matching the usual IC ingress window.
///
/// `Client` uses this value as the default certificate age limit, and
/// [`crate::verify_proof`] uses it when `max_age_ns` is `None`. The unit is nanoseconds.
pub const CERTIFICATE_MAX_AGE: u128 = 5 * 60 * 1_000_000_000;

/// Length in bytes of a DER-encoded IC BLS12-381 root public key.
pub const ROOT_KEY_LEN: usize = 133;

/// DER-encoded BLS12-381 root public key of the Internet Computer mainnet.
pub const MAINNET_ROOT_KEY: [u8; ROOT_KEY_LEN] = *b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00\x81\x4c\x0e\x6e\xc7\x1f\xab\x58\x3b\x08\xbd\x81\x37\x3c\x25\x5c\x3c\x37\x1b\x2e\x84\x86\x3c\x98\xa4\xf1\xe0\x8b\x74\x23\x5d\x14\xfb\x5d\x9c\x0c\xd5\x46\xd9\x68\x5f\x91\x3a\x0c\x0b\x2c\xc5\x34\x15\x83\xbf\x4b\x43\x92\xe4\x67\xdb\x96\xd6\x5b\x9b\xb4\xcb\x71\x71\x12\xf8\x47\x2e\x0d\x5a\x4d\x14\x50\x5f\xfd\x74\x84\xb0\x12\x91\x09\x1c\x5f\x87\xb9\x88\x83\x46\x3f\x98\x09\x1a\x0b\xaa\xae";

const FALCON_PUBLIC_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);

const IC_STATE_ROOT_DOMAIN: &[u8] = b"\x0Dic-state-root";
const DER_PREFIX: &[u8; 37] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";

/// Containers and semantic tags may nest this deep. Deeper input is rejected before it can
/// exhaust the stack.
const MAX_CBOR_DEPTH: usize = 128;

type Tree<'a> = HashTree<&'a [u8]>;
type Parsed<'a> = Certificate<&'a [u8]>;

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

/// `SHA-256("teevm/v0/certified-attestation-key" || public_key)`.
///
/// The canister writes this digest to `certified_data`. A verified certificate
/// must carry the same digest at `/canister/<canister_id>/certified_data`.
pub fn attestation_key_hash(public_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CERTIFIED_ATTESTATION_KEY_DOMAIN);
    hasher.update(public_key);
    hasher.finalize().into()
}

/// Checks an IC certificate for `canister_id` under `root_key`.
///
/// The CBOR must be well formed with no trailing bytes. The BLS signature, the time window,
/// and any subnet delegation must all pass. A delegation is accepted only when its
/// canister-range list is present, non-empty, and contains `canister_id`. A pruned, absent,
/// or empty list is rejected. An unknown new range path still requires the legacy range list.
pub fn verify_certificate(
    certificate: &[u8],
    canister_id: &Principal,
    root_key: &RootKey,
    now_ns: u128,
    max_age_ns: u128,
) -> Result<(), ClientError> {
    verify_certificate_parsed(certificate, canister_id, root_key, now_ns, max_age_ns)?;
    Ok(())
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
    let parsed = verify_certificate_parsed(certificate, canister_id, root_key, now_ns, max_age_ns)?;
    let path: [&[u8]; 3] = [b"canister", canister_id.as_slice(), b"certified_data"];
    let LookupResult::Found(certified) = parsed.tree.lookup_path(path) else {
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

fn verify_certificate_parsed<'a>(
    certificate: &'a [u8],
    canister_id: &Principal,
    root_key: &RootKey,
    now_ns: u128,
    max_age_ns: u128,
) -> Result<Parsed<'a>, VerificationFailure> {
    let parsed = parse_certificate(certificate).ok_or(VerificationFailure::Certificate)?;
    let time = certificate_time(&parsed.tree).ok_or(VerificationFailure::Certificate)?;
    if time < now_ns.saturating_sub(max_age_ns) || time > now_ns.saturating_add(max_age_ns) {
        return Err(VerificationFailure::Certificate);
    }
    match parsed.delegation.as_ref() {
        Some(delegation) => {
            let subnet_key = delegated_key(delegation, canister_id, root_key)?;
            verify_signature(&parsed, &subnet_key)?;
        }
        None => verify_signature(&parsed, root_key.as_bytes())?,
    }
    Ok(parsed)
}

/// Returns the subnet DER key of a delegation that covers `canister_id`.
///
/// The delegation certificate must verify under `root_key` and must not carry its own
/// delegation. Its time is not checked: the NNS does not reissue delegations on a schedule.
/// Ranges come from `/canister_ranges/<subnet_id>` when that subtree is present, else from the
/// legacy `/subnet/<subnet_id>/canister_ranges`. A pruned, absent, or empty list is rejected.
fn delegated_key(
    delegation: &Delegation<&[u8]>,
    canister_id: &Principal,
    root_key: &RootKey,
) -> Result<Vec<u8>, VerificationFailure> {
    let cert = parse_certificate(delegation.certificate).ok_or(VerificationFailure::Certificate)?;
    if cert.delegation.is_some() {
        return Err(VerificationFailure::Certificate);
    }
    verify_signature(&cert, root_key.as_bytes())?;
    let subnet_id = delegation.subnet_id;
    let ranges = match cert.tree.lookup_subtree(&[b"canister_ranges".as_slice(), subnet_id]) {
        SubtreeLookupResult::Found(subtree) => ranges_under(&subtree),
        SubtreeLookupResult::Absent | SubtreeLookupResult::Unknown => legacy_ranges(&cert.tree, subnet_id),
    }
    .ok_or(VerificationFailure::Certificate)?;
    if !ranges
        .iter()
        .any(|(low, high)| canister_id >= low && canister_id <= high)
    {
        return Err(VerificationFailure::Certificate);
    }
    let path = [b"subnet".as_slice(), subnet_id, b"public_key".as_slice()];
    let LookupResult::Found(subnet_key) = cert.tree.lookup_path(path) else {
        return Err(VerificationFailure::Certificate);
    };
    Ok(subnet_key.to_vec())
}

/// Every shard under `/canister_ranges/<subnet_id>` must be a leaf of ranges one label deep.
fn ranges_under(tree: &Tree<'_>) -> Option<Vec<(Principal, Principal)>> {
    let mut ranges = Vec::new();
    for path in tree.list_paths() {
        let key = path.first()?;
        let LookupResult::Found(data) = tree.lookup_path([key.as_bytes()]) else {
            return None;
        };
        ranges.extend(parse_ranges(data)?);
    }
    Some(ranges)
}

fn legacy_ranges(tree: &Tree<'_>, subnet_id: &[u8]) -> Option<Vec<(Principal, Principal)>> {
    let path = [b"subnet".as_slice(), subnet_id, b"canister_ranges".as_slice()];
    let LookupResult::Found(data) = tree.lookup_path(path) else {
        return None;
    };
    parse_ranges(data)
}

/// Checks the BLS signature of `cert` under a 133-byte DER BLS12-381 key.
fn verify_signature(cert: &Parsed<'_>, der_key: &[u8]) -> Result<(), VerificationFailure> {
    if der_key.len() != ROOT_KEY_LEN {
        return Err(VerificationFailure::Certificate);
    }
    let Some(public_key) = der_key.strip_prefix(DER_PREFIX.as_slice()) else {
        return Err(VerificationFailure::Certificate);
    };
    let mut message = Vec::with_capacity(IC_STATE_ROOT_DOMAIN.len() + 32);
    message.extend_from_slice(IC_STATE_ROOT_DOMAIN);
    message.extend_from_slice(&cert.tree.digest());
    ic_verify_bls_signature::verify_bls_signature(cert.signature, &message, public_key)
        .map_err(|()| VerificationFailure::Certificate)
}

fn certificate_time(tree: &Tree<'_>) -> Option<u128> {
    let LookupResult::Found(encoded) = tree.lookup_path([b"time".as_slice()]) else {
        return None;
    };
    leb128_u64(encoded).map(u128::from)
}

/// Unsigned LEB128 that fills `bytes` exactly and fits in a `u64`.
fn leb128_u64(bytes: &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for (index, byte) in bytes.iter().enumerate() {
        let shift = u32::try_from(index).ok()?.checked_mul(7)?;
        let low = u64::from(byte & 0x7f);
        if shift >= u64::BITS || (low << shift) >> shift != low {
            return None;
        }
        value |= low << shift;
        if byte & 0x80 == 0 {
            return (index + 1 == bytes.len()).then_some(value);
        }
    }
    None
}

fn parse_certificate(bytes: &[u8]) -> Option<Parsed<'_>> {
    let mut cbor = Cbor { input: bytes };
    let certificate = cbor.certificate(0)?;
    cbor.input.is_empty().then_some(certificate)
}

/// Canister ranges: an array of `[low, high]` principal byte-string pairs.
fn parse_ranges(bytes: &[u8]) -> Option<Vec<(Principal, Principal)>> {
    let mut cbor = Cbor { input: bytes };
    let (count, depth) = cbor.container(MAJOR_ARRAY, 0)?;
    let mut ranges = Vec::new();
    for _ in 0..count {
        let (2, pair) = cbor.container(MAJOR_ARRAY, depth + 1)? else {
            return None;
        };
        let low = Principal::try_from_slice(cbor.bytes(pair + 1)?).ok()?;
        let high = Principal::try_from_slice(cbor.bytes(pair + 1)?).ok()?;
        ranges.push((low, high));
    }
    cbor.input.is_empty().then_some(ranges)
}

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;

/// Strict RFC 8949 reader for the definite-length subset that IC certificates use.
///
/// Each method takes the nesting depth of the item it reads. Semantic tags are skipped and count
/// toward that depth. Every length is checked against the remaining input before it is used.
struct Cbor<'a> {
    input: &'a [u8],
}

impl<'a> Cbor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.input.split_at_checked(len)?;
        self.input = rest;
        Some(taken)
    }

    fn be<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    /// Reads one item head after any semantic tags.
    ///
    /// Returns the major type, the argument, and the depth of the item with its tags counted.
    /// Indefinite lengths and reserved additional-information values are rejected.
    fn head(&mut self, mut depth: usize) -> Option<(u8, u64, usize)> {
        loop {
            if depth > MAX_CBOR_DEPTH {
                return None;
            }
            let [initial] = self.be::<1>()?;
            let argument = match initial & 0x1f {
                info @ 0..=23 => u64::from(info),
                24 => u64::from(u8::from_be_bytes(self.be()?)),
                25 => u64::from(u16::from_be_bytes(self.be()?)),
                26 => u64::from(u32::from_be_bytes(self.be()?)),
                27 => u64::from_be_bytes(self.be()?),
                _ => return None,
            };
            let major = initial >> 5;
            if major != MAJOR_TAG {
                return Some((major, argument, depth));
            }
            depth += 1;
        }
    }

    /// Reads an array or map head of `major` and returns its entry count and depth.
    ///
    /// Each array entry takes at least one byte and each map entry at least two, so a count the
    /// remaining input cannot hold is rejected here.
    fn container(&mut self, major: u8, depth: usize) -> Option<(usize, usize)> {
        let (found, count, depth) = self.head(depth)?;
        let count = usize::try_from(count).ok()?;
        let min_len = if major == MAJOR_MAP {
            count.checked_mul(2)?
        } else {
            count
        };
        (found == major && min_len <= self.input.len()).then_some((count, depth))
    }

    fn string(&mut self, major: u8, depth: usize) -> Option<&'a [u8]> {
        let (found, len, _) = self.head(depth)?;
        if found != major {
            return None;
        }
        self.take(usize::try_from(len).ok()?)
    }

    fn bytes(&mut self, depth: usize) -> Option<&'a [u8]> {
        self.string(MAJOR_BYTES, depth)
    }

    fn text(&mut self, depth: usize) -> Option<&'a str> {
        std::str::from_utf8(self.string(MAJOR_TEXT, depth)?).ok()
    }

    fn unsigned(&mut self, depth: usize) -> Option<u64> {
        let (major, value, _) = self.head(depth)?;
        (major == MAJOR_UNSIGNED).then_some(value)
    }

    /// Checks the syntax of one item of any type and discards it.
    fn skip(&mut self, depth: usize) -> Option<()> {
        let (major, argument, depth) = self.head(depth)?;
        match major {
            MAJOR_BYTES | MAJOR_TEXT => {
                let string = self.take(usize::try_from(argument).ok()?)?;
                (major == MAJOR_BYTES || std::str::from_utf8(string).is_ok()).then_some(())
            }
            MAJOR_ARRAY | MAJOR_MAP => {
                let len = usize::try_from(argument).ok()?;
                let items = if major == MAJOR_MAP { len.checked_mul(2)? } else { len };
                if items > self.input.len() {
                    return None;
                }
                (0..items).try_for_each(|_| self.skip(depth + 1))
            }
            _ => Some(()),
        }
    }

    /// Reads a map with text keys. Calls `field` once per key to read its value.
    ///
    /// A repeated key is rejected. `field` must consume exactly one item.
    fn map(&mut self, depth: usize, mut field: impl FnMut(&mut Self, &'a str, usize) -> Option<()>) -> Option<()> {
        let (count, depth) = self.container(MAJOR_MAP, depth)?;
        let mut seen = BTreeSet::new();
        for _ in 0..count {
            let key = self.text(depth + 1)?;
            if !seen.insert(key) {
                return None;
            }
            field(self, key, depth + 1)?;
        }
        Some(())
    }

    /// `{ "tree": hash-tree, "signature": bytes, ? "delegation": delegation }`.
    ///
    /// Unknown keys are skipped after their syntax is checked.
    fn certificate(&mut self, depth: usize) -> Option<Parsed<'a>> {
        let (mut tree, mut signature, mut delegation) = (None, None, None);
        self.map(depth, |cbor, key, depth| {
            match key {
                "tree" => tree = Some(cbor.tree(depth)?),
                "signature" => signature = Some(cbor.bytes(depth)?),
                "delegation" => delegation = Some(cbor.delegation(depth)?),
                _ => cbor.skip(depth)?,
            }
            Some(())
        })?;
        Some(Certificate {
            tree: tree?,
            signature: signature?,
            delegation,
        })
    }

    /// `{ "subnet_id": bytes, "certificate": bytes }`. Unknown keys are skipped.
    fn delegation(&mut self, depth: usize) -> Option<Delegation<&'a [u8]>> {
        let (mut subnet_id, mut certificate) = (None, None);
        self.map(depth, |cbor, key, depth| {
            match key {
                "subnet_id" => subnet_id = Some(cbor.bytes(depth)?),
                "certificate" => certificate = Some(cbor.bytes(depth)?),
                _ => cbor.skip(depth)?,
            }
            Some(())
        })?;
        Some(Delegation {
            subnet_id: subnet_id?,
            certificate: certificate?,
        })
    }

    /// `[0]`, `[1, left, right]`, `[2, label, child]`, `[3, leaf]`, or `[4, digest32]`.
    fn tree(&mut self, depth: usize) -> Option<Tree<'a>> {
        let (len, depth) = self.container(MAJOR_ARRAY, depth)?;
        let child = depth + 1;
        match (self.unsigned(child)?, len) {
            (0, 1) => Some(empty()),
            (1, 3) => {
                let left = self.tree(child)?;
                Some(fork(left, self.tree(child)?))
            }
            (2, 3) => {
                let name = self.bytes(child)?;
                Some(label(name, self.tree(child)?))
            }
            (3, 2) => Some(leaf(self.bytes(child)?)),
            (4, 2) => Some(pruned(<[u8; 32]>::try_from(self.bytes(child)?).ok()?)),
            _ => None,
        }
    }
}
