use std::collections::BTreeMap;

use fn_dsa::{
    DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, VerifyingKey as _, VerifyingKey1024, signature_size, vrfy_key_size,
};
use sha2::{Digest as _, Sha256};

use crate::ids::{SigningNonce, Vk};
use crate::types::SignatureScheme;

/// HPKE `info` prefix for a sealed private input.
pub const PRIVATE_INPUT_INFO: &[u8] = b"teevm/v0/private-input";
/// Falcon domain context for a `public_keys` attestation.
pub const PUBLIC_KEYS_CONTEXT: &[u8] = b"teevm/v0/public-keys";
/// Domain prefix hashed with the attestation public key into `certified_data`.
pub const CERTIFIED_ATTESTATION_KEY_DOMAIN: &[u8] = b"teevm/v0/certified-attestation-key";

const FALCON_PUBLIC_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);
const FALCON_SIGNATURE_LEN: usize = signature_size(FN_DSA_LOGN_1024);
const PUBLIC_KEYS_DOMAIN: DomainContext<'static> = DomainContext(PUBLIC_KEYS_CONTEXT);

/// Big-endian order of the secp256k1 group, from SEC 2.
const SECP256K1_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Whether this build can verify `scheme`. Falcon-1024 is always enabled.
pub(crate) const fn scheme_enabled(scheme: SignatureScheme) -> bool {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Schnorr_Secp256k1 => cfg!(feature = "secp256k1"),
        SignatureScheme::Ed25519 => cfg!(feature = "ed25519"),
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => true,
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

/// Public-key length in bytes for `scheme`.
pub const fn public_key_len(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => 33,
        SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Ed25519 => 32,
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => FALCON_PUBLIC_KEY_LEN,
    }
}

/// Signature length in bytes for `scheme`.
pub const fn signature_len(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Ed25519 => 64,
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => FALCON_SIGNATURE_LEN,
    }
}

/// BLAKE3 of the raw Wasm bytes. Immutable VKs use this digest.
pub fn module_hash(wasm: &[u8]) -> [u8; 32] {
    *blake3::hash(wasm).as_bytes()
}

/// `BLAKE3(scheme_id || public_key)`.
///
/// Updatable VKs use this digest. `scheme_id` is [`SignatureScheme::id`].
pub fn updatable_vk(scheme: SignatureScheme, public_key: &[u8]) -> [u8; 32] {
    let id = scheme.id().as_bytes();
    let mut input = Vec::with_capacity(id.len() + public_key.len());
    input.extend_from_slice(id);
    input.extend_from_slice(public_key);
    *blake3::hash(&input).as_bytes()
}

/// `BLAKE3(u32be(version) || new_hash)` when `previous_hash` is absent.
/// `BLAKE3(u32be(version) || new_hash || previous_hash)` when it is present.
///
/// `new_hash` is [`module_hash`] of the Wasm being deployed.
pub fn signed_message(version: u32, new_hash: &[u8; 32], previous_hash: Option<&[u8; 32]>) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(4 + 32 + 32);
    preimage.extend_from_slice(&version.to_be_bytes());
    preimage.extend_from_slice(new_hash);
    if let Some(previous) = previous_hash {
        preimage.extend_from_slice(previous);
    }
    *blake3::hash(&preimage).as_bytes()
}

/// Whether `bytes` is a public key that decodes for `scheme`.
///
/// The length must equal [`public_key_len`]. ECDSA expects a compressed SEC1
/// key. Schnorr expects a 32-byte x-only key. Ed25519 expects a 32-byte key.
/// `fn-dsa-1024-v0-4-0` expects a Falcon-1024 verifying key.
///
/// Returns false for Ed25519 without the `ed25519` feature, and for ECDSA and
/// Schnorr without the `secp256k1` feature.
pub fn public_key_decodes(scheme: SignatureScheme, bytes: &[u8]) -> bool {
    if bytes.len() != public_key_len(scheme) {
        return false;
    }
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => secp256k1::ecdsa_key_decodes(bytes),
        SignatureScheme::Schnorr_Secp256k1 => secp256k1::schnorr_key_decodes(bytes),
        SignatureScheme::Ed25519 => ed25519::key_decodes(bytes),
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => VerifyingKey1024::decode(bytes).is_some(),
    }
}

/// Whether `prehash` is the secp256k1 scalar 0.
///
/// ECDSA reduces a 32-byte digest modulo the group order. The all-zero digest and the 32-byte
/// encoding of that order are both that scalar. A signature on either can be produced from the
/// public key alone.
pub fn ecdsa_prehash_is_zero(prehash: &[u8]) -> bool {
    prehash == [0u8; 32] || prehash == SECP256K1_ORDER
}

/// Verifies a stdout signature. The message is the raw stdout.
///
/// ECDSA requires a 32-byte prehash and rejects the scalar 0. The other schemes accept any length.
/// `fn-dsa-1024-v0-4-0` uses `DOMAIN_NONE`. The caller and `signing_nonce` are not inputs.
///
/// Returns false for Ed25519 without the `ed25519` feature, and for ECDSA and
/// Schnorr without the `secp256k1` feature.
pub fn verify_stdout(scheme: SignatureScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != public_key_len(scheme) || signature.len() != signature_len(scheme) {
        return false;
    }
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => secp256k1::verify_ecdsa(public_key, message, signature),
        SignatureScheme::Schnorr_Secp256k1 => secp256k1::verify_schnorr(public_key, message, signature),
        SignatureScheme::Ed25519 => ed25519::verify(public_key, message, signature),
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => verify_fn_dsa(public_key, &fn_dsa::DOMAIN_NONE, message, signature),
    }
}

/// Verifies a deploy or update signature over [`signed_message`].
///
/// `message` is the 32-byte digest from [`signed_message`]. The check is the
/// same as [`verify_stdout`] for that scheme.
pub fn verify_deploy(scheme: SignatureScheme, public_key: &[u8], message: &[u8; 32], signature: &[u8]) -> bool {
    verify_stdout(scheme, public_key, message, signature)
}

#[cfg(feature = "secp256k1")]
mod secp256k1 {
    use k256::ecdsa::{self, signature::hazmat::PrehashVerifier as _};
    use k256::schnorr;

    pub(super) fn ecdsa_key_decodes(bytes: &[u8]) -> bool {
        ecdsa::VerifyingKey::from_sec1_bytes(bytes).is_ok()
    }

    pub(super) fn schnorr_key_decodes(bytes: &[u8]) -> bool {
        schnorr::VerifyingKey::from_slice(bytes).is_ok()
    }

    pub(super) fn verify_ecdsa(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if message.len() != 32 || super::ecdsa_prehash_is_zero(message) {
            return false;
        }
        let (Ok(key), Ok(signature)) = (
            ecdsa::VerifyingKey::from_sec1_bytes(public_key),
            ecdsa::Signature::from_slice(signature),
        ) else {
            return false;
        };
        key.verify_prehash(message, &signature).is_ok()
    }

    pub(super) fn verify_schnorr(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(key), Ok(signature)) = (
            schnorr::VerifyingKey::from_slice(public_key),
            schnorr::Signature::try_from(signature),
        ) else {
            return false;
        };
        key.verify_raw(message, &signature).is_ok()
    }
}

#[cfg(not(feature = "secp256k1"))]
mod secp256k1 {
    pub(super) fn ecdsa_key_decodes(_: &[u8]) -> bool {
        false
    }

    pub(super) fn schnorr_key_decodes(_: &[u8]) -> bool {
        false
    }

    pub(super) fn verify_ecdsa(_: &[u8], _: &[u8], _: &[u8]) -> bool {
        false
    }

    pub(super) fn verify_schnorr(_: &[u8], _: &[u8], _: &[u8]) -> bool {
        false
    }
}

#[cfg(feature = "ed25519")]
mod ed25519 {
    use ed25519_dalek::{Signature, VerifyingKey};

    fn key(bytes: &[u8]) -> Option<VerifyingKey> {
        VerifyingKey::from_bytes(bytes.try_into().ok()?).ok()
    }

    pub(super) fn key_decodes(bytes: &[u8]) -> bool {
        key(bytes).is_some()
    }

    pub(super) fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Some(key), Ok(signature)) = (key(public_key), Signature::from_slice(signature)) else {
            return false;
        };
        key.verify_strict(message, &signature).is_ok()
    }
}

#[cfg(not(feature = "ed25519"))]
mod ed25519 {
    pub(super) fn key_decodes(_: &[u8]) -> bool {
        false
    }

    pub(super) fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool {
        false
    }
}

fn verify_fn_dsa(public_key: &[u8], domain: &DomainContext<'_>, message: &[u8], signature: &[u8]) -> bool {
    VerifyingKey1024::decode(public_key).is_some_and(|key| key.verify(signature, domain, &HASH_ID_RAW, message))
}

/// Canonical `public_keys` attestation message.
///
/// `vk || signing_nonce || u8(canister_id.len()) || canister_id || u8(key_count)` then, in
/// ascending UTF-8 order of `scheme_id`, `u8(scheme_id.len()) || scheme_id || u16be(key_len) || key`.
/// `canister_id` is the canister principal's bytes, not the caller's.
///
/// Returns `None` when a length does not fit in the encoded width.
pub fn public_keys_message<K: AsRef<[u8]>>(
    vk: &Vk,
    signing_nonce: &SigningNonce,
    canister_id: &[u8],
    keys: &BTreeMap<SignatureScheme, K>,
) -> Option<Vec<u8>> {
    let canister_id_len = u8::try_from(canister_id.len()).ok()?;
    let key_count = u8::try_from(keys.len()).ok()?;
    let entries_len = keys.iter().try_fold(0usize, |acc, (scheme, key)| {
        let scheme_len = u8::try_from(scheme.id().len()).ok()?;
        let key_len = u16::try_from(key.as_ref().len()).ok()?;
        acc.checked_add(1 + usize::from(scheme_len) + 2 + usize::from(key_len))
    })?;
    let mut msg = Vec::with_capacity(32 + 32 + 1 + canister_id.len() + 1 + entries_len);
    msg.extend_from_slice(vk.as_bytes());
    msg.extend_from_slice(signing_nonce.as_bytes());
    msg.push(canister_id_len);
    msg.extend_from_slice(canister_id);
    msg.push(key_count);
    for (scheme, key) in keys {
        let scheme_id = scheme.id().as_bytes();
        let scheme_len = u8::try_from(scheme_id.len()).ok()?;
        let key = key.as_ref();
        let key_len = u16::try_from(key.len()).ok()?;
        msg.push(scheme_len);
        msg.extend_from_slice(scheme_id);
        msg.extend_from_slice(&key_len.to_be_bytes());
        msg.extend_from_slice(key);
    }
    Some(msg)
}

/// Verifies a `public_keys` attestation under [`PUBLIC_KEYS_CONTEXT`].
///
/// Returns false when `keys` is empty, a key has the wrong length, or the signature does not
/// verify over the canonical message for this `vk`, `signing_nonce`, and `canister_id`.
pub fn verify_public_keys<K: AsRef<[u8]>>(
    attestation_key: &[u8],
    vk: &Vk,
    signing_nonce: &SigningNonce,
    canister_id: &[u8],
    keys: &BTreeMap<SignatureScheme, K>,
    attestation: &[u8],
) -> bool {
    verify_public_keys_any(&[attestation_key], vk, signing_nonce, canister_id, keys, attestation)
}

/// Verifies a `public_keys` attestation against any key in `attestation_keys`.
///
/// Supports attestation-key rotation by checking the canonical message once against each
/// candidate Falcon-1024 key. Fails closed (returns false) when `attestation_keys` is empty,
/// `keys` is empty, a key has the wrong length, or no key verifies `attestation`.
pub fn verify_public_keys_any<A: AsRef<[u8]>, K: AsRef<[u8]>>(
    attestation_keys: &[A],
    vk: &Vk,
    signing_nonce: &SigningNonce,
    canister_id: &[u8],
    keys: &BTreeMap<SignatureScheme, K>,
    attestation: &[u8],
) -> bool {
    if attestation_keys.is_empty() || keys.is_empty() || attestation.len() != FALCON_SIGNATURE_LEN {
        return false;
    }
    if keys
        .iter()
        .any(|(scheme, key)| key.as_ref().len() != public_key_len(*scheme))
    {
        return false;
    }
    let Some(message) = public_keys_message(vk, signing_nonce, canister_id, keys) else {
        return false;
    };
    attestation_keys
        .iter()
        .any(|key| verify_fn_dsa(key.as_ref(), &PUBLIC_KEYS_DOMAIN, &message, attestation))
}

#[cfg(all(test, feature = "secp256k1"))]
mod tests {
    use k256::elliptic_curve::{Curve as _, bigint::ArrayEncoding as _};

    use super::SECP256K1_ORDER;

    #[test]
    fn secp256k1_order_matches_k256() {
        assert_eq!(
            SECP256K1_ORDER.as_slice(),
            k256::Secp256k1::ORDER.to_be_byte_array().as_slice()
        );
    }
}
