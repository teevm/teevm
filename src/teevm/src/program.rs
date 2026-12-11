use fn_dsa::{FN_DSA_LOGN_1024, vrfy_key_size};

use crate::api::SignatureScheme;

pub const FN_DSA_1024_V040_VERIFYING_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);
const _: () = assert!(FN_DSA_1024_V040_VERIFYING_KEY_LEN == 1793);

/// No `u32` version is greater, so a module stored at this version accepts no later update.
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

/// `BLAKE3(u32be(version) || code_hash)`. Every scheme signs these 32 bytes.
/// `fn-dsa-1024-v0-4-0` signs them under `fn_dsa::DOMAIN_NONE` (`b""`), the same domain as run stdout.
pub fn signed_message(version: u32, code_hash: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 36];
    preimage[..4].copy_from_slice(&version.to_be_bytes());
    preimage[4..].copy_from_slice(code_hash);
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
        let code = [0x44; 32];
        let mut preimage = [0u8; 36];
        preimage[..4].copy_from_slice(&4u32.to_be_bytes());
        preimage[4..].copy_from_slice(&code);
        let message = signed_message(4, &code);
        assert_eq!(message, *blake3::hash(&preimage).as_bytes());
        assert_ne!(signed_message(5, &code), message);
        assert_ne!(signed_message(4, &[0x45; 32]), message);
        assert_eq!(FROZEN_VERSION, 0xffff_ffff);
    }
}
