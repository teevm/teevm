use fn_dsa::{FN_DSA_LOGN_1024, vrfy_key_size};

use crate::api::SignatureScheme;

pub const FN_DSA_1024_V040_VERIFYING_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);
const _: () = assert!(FN_DSA_1024_V040_VERIFYING_KEY_LEN == 1793);

pub const FROZEN_VERSION: u32 = u32::MAX;

pub fn validate_public_key(scheme: SignatureScheme, bytes: &[u8]) -> Result<(), String> {
    let expected = crate::signing::public_key_len(scheme);
    if bytes.len() != expected {
        return Err(format!(
            "{} public key must be {expected} bytes, got {}",
            scheme.id(),
            bytes.len()
        ));
    }
    if !crate::signing::public_key_decodes(scheme, bytes) {
        return Err(format!("{} public key does not decode", scheme.id()));
    }
    Ok(())
}

/// `BLAKE3(scheme_id || public_key)`. `scheme_id` is the UTF-8 of [`SignatureScheme::id`].
/// The scheme and the key are the whole input, so the VK does not change when the code changes.
pub fn updatable_vk(scheme: SignatureScheme, public_key: &[u8]) -> [u8; 32] {
    let id = scheme.id().as_bytes();
    let mut input = Vec::with_capacity(id.len() + public_key.len());
    input.extend_from_slice(id);
    input.extend_from_slice(public_key);
    *blake3::hash(&input).as_bytes()
}

/// Domain that separates an updatable deploy from every other BLAKE3 preimage.
pub const DEPLOY_DOMAIN: &[u8] = b"teevm/v0/deploy";

/// `BLAKE3("teevm/v0/deploy" || tag || previous? || vk || u32be(version) || new_hash)`.
/// Tag `0` is a first deploy and has no previous hash. Tag `1` is a replacement and is followed
/// by BLAKE3 of the Wasm stored at `vk`. Every scheme signs these 32 bytes.
/// `fn-dsa-1024-v0-4-0` signs the digest under `fn_dsa::DOMAIN_NONE` (`b""`), the same domain as run stdout.
pub fn signed_message(vk: &[u8; 32], version: u32, new_hash: &[u8; 32], previous_hash: Option<&[u8; 32]>) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(DEPLOY_DOMAIN.len() + 1 + 32 + 32 + 4 + 32);
    preimage.extend_from_slice(DEPLOY_DOMAIN);
    match previous_hash {
        None => preimage.push(0),
        Some(previous) => {
            preimage.push(1);
            preimage.extend_from_slice(previous);
        }
    }
    preimage.extend_from_slice(vk);
    preimage.extend_from_slice(&version.to_be_bytes());
    preimage.extend_from_slice(new_hash);
    *blake3::hash(&preimage).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_key(seed: u8) -> Vec<u8> {
        let pair = crate::signing::derive(crate::api::SignatureScheme::Fn_Dsa_1024_V0_4_0, &[seed; 32]);
        pair.public_key
    }

    #[test]
    fn a_public_key_must_decode() {
        let scheme = SignatureScheme::Fn_Dsa_1024_V0_4_0;
        let key = real_key(1);
        assert!(validate_public_key(scheme, &key).is_ok());
        assert_eq!(
            validate_public_key(scheme, &[1, 2, 3]).unwrap_err(),
            format!(
                "{scheme_id} public key must be {FN_DSA_1024_V040_VERIFYING_KEY_LEN} bytes, got 3",
                scheme_id = scheme.id()
            )
        );
        let mut bad = vec![0x11; FN_DSA_1024_V040_VERIFYING_KEY_LEN];
        bad[0] = 0x00;
        assert_eq!(
            validate_public_key(scheme, &bad).unwrap_err(),
            format!("{} public key does not decode", scheme.id())
        );
    }

    #[test]
    fn the_vk_is_the_scheme_id_and_public_key() {
        let scheme = SignatureScheme::Fn_Dsa_1024_V0_4_0;
        let key = real_key(2);
        let other = real_key(3);
        let mut prefixed = scheme.id().as_bytes().to_vec();
        prefixed.extend_from_slice(&key);
        assert_eq!(updatable_vk(scheme, &key), *blake3::hash(&prefixed).as_bytes());
        assert_ne!(updatable_vk(scheme, &key), updatable_vk(scheme, &other));
        assert_ne!(updatable_vk(scheme, &key), updatable_vk(SignatureScheme::Ed25519, &key));
        let vk = [0x11; 32];
        let code = [0x44; 32];
        let previous = [0x22; 32];
        let mut preimage = Vec::new();
        preimage.extend_from_slice(DEPLOY_DOMAIN);
        preimage.push(1);
        preimage.extend_from_slice(&previous);
        preimage.extend_from_slice(&vk);
        preimage.extend_from_slice(&4u32.to_be_bytes());
        preimage.extend_from_slice(&code);
        let message = signed_message(&vk, 4, &code, Some(&previous));
        assert_eq!(message, *blake3::hash(&preimage).as_bytes());
        assert_ne!(signed_message(&vk, 4, &code, None), message);
        assert_ne!(signed_message(&vk, 5, &code, Some(&previous)), message);
        assert_ne!(signed_message(&vk, 4, &[0x45; 32], Some(&previous)), message);
        assert_ne!(signed_message(&[0x12; 32], 4, &code, Some(&previous)), message);
        assert_ne!(signed_message(&vk, 4, &code, Some(&[0x23; 32])), message);
        assert_eq!(FROZEN_VERSION, 0xffff_ffff);
    }
}
