use std::collections::BTreeMap;

use fn_dsa::{
    DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, VerifyingKey as _, VerifyingKey1024, signature_size, vrfy_key_size,
};
use k256::{
    ecdsa::{self, signature::hazmat::PrehashVerifier as _},
    elliptic_curve::{Curve as _, bigint::ArrayEncoding as _},
    schnorr,
};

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
pub fn public_key_decodes(scheme: SignatureScheme, bytes: &[u8]) -> bool {
    if bytes.len() != public_key_len(scheme) {
        return false;
    }
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => ecdsa::VerifyingKey::from_sec1_bytes(bytes).is_ok(),
        SignatureScheme::Schnorr_Secp256k1 => schnorr::VerifyingKey::from_slice(bytes).is_ok(),
        SignatureScheme::Ed25519 => <[u8; 32]>::try_from(bytes)
            .ok()
            .and_then(|key| ed25519_dalek::VerifyingKey::from_bytes(&key).ok())
            .is_some(),
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => VerifyingKey1024::decode(bytes).is_some(),
    }
}

/// Whether `prehash` is the secp256k1 scalar 0.
///
/// ECDSA reduces a 32-byte digest modulo the group order. The all-zero digest and the 32-byte
/// encoding of that order are both that scalar. A signature on either can be produced from the
/// public key alone.
pub fn ecdsa_prehash_is_zero(prehash: &[u8]) -> bool {
    if prehash.len() != 32 {
        return false;
    }
    let order = k256::Secp256k1::ORDER.to_be_byte_array();
    prehash == [0u8; 32] || prehash == order.as_slice()
}

/// Verifies a stdout signature. The message is the raw stdout.
///
/// ECDSA requires a 32-byte prehash and rejects the scalar 0. The other schemes accept any length.
/// `fn-dsa-1024-v0-4-0` uses `DOMAIN_NONE`. The caller and `signing_nonce` are not inputs.
pub fn verify_stdout(scheme: SignatureScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != public_key_len(scheme) || signature.len() != signature_len(scheme) {
        return false;
    }
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => verify_ecdsa(public_key, message, signature),
        SignatureScheme::Schnorr_Secp256k1 => {
            let (Ok(key), Ok(signature)) = (
                schnorr::VerifyingKey::from_slice(public_key),
                schnorr::Signature::try_from(signature),
            ) else {
                return false;
            };
            key.verify_raw(message, &signature).is_ok()
        }
        SignatureScheme::Ed25519 => {
            let (Ok(key), Ok(signature)) = (
                <[u8; 32]>::try_from(public_key)
                    .map_err(|_| ())
                    .and_then(|bytes| ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| ())),
                ed25519_dalek::Signature::from_slice(signature),
            ) else {
                return false;
            };
            key.verify_strict(message, &signature).is_ok()
        }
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

fn verify_ecdsa(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if message.len() != 32 || ecdsa_prehash_is_zero(message) {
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
    if keys.is_empty() || attestation.len() != FALCON_SIGNATURE_LEN {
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
    verify_fn_dsa(attestation_key, &PUBLIC_KEYS_DOMAIN, &message, attestation)
}
