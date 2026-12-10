use fn_dsa::{FN_DSA_LOGN_1024, VerifyingKey as _, VerifyingKey1024, vrfy_key_size};

pub const FN_DSA_1024_V040_VERIFYING_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);
const _: () = assert!(FN_DSA_1024_V040_VERIFYING_KEY_LEN == 1793);

pub const VK_UPDATABLE_CONTEXT: &str = "teevm/v0/vk/updatable";

/// No `u32` version is greater, so a module stored at this version accepts no later update.
pub const FROZEN_VERSION: u32 = u32::MAX;

pub fn validate_public_key(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() != FN_DSA_1024_V040_VERIFYING_KEY_LEN {
        return Err(format!(
            "fn-dsa-1024-v0-4-0 public key must be {FN_DSA_1024_V040_VERIFYING_KEY_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    if VerifyingKey1024::decode(bytes).is_none() {
        return Err("fn-dsa-1024-v0-4-0 public key does not decode".to_string());
    }
    Ok(())
}

/// `BLAKE3-KDF("teevm/v0/vk/updatable", public_key)`. The key is the whole input, so the VK
/// does not change when the code changes.
pub fn updatable_vk(public_key: &[u8]) -> [u8; 32] {
    blake3::derive_key(VK_UPDATABLE_CONTEXT, public_key)
}

/// Bytes signed under fn-dsa domain `teevm/v0/deploy-updatable` and `HASH_ID_RAW`:
/// `u32be(version) || code_hash`.
pub fn signed_message(version: u32, code_hash: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(4 + 32);
    message.extend_from_slice(&version.to_be_bytes());
    message.extend_from_slice(code_hash);
    message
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
        let key = real_key(1);
        assert!(validate_public_key(&key).is_ok());
        assert_eq!(
            validate_public_key(&[1, 2, 3]).unwrap_err(),
            format!("fn-dsa-1024-v0-4-0 public key must be {FN_DSA_1024_V040_VERIFYING_KEY_LEN} bytes, got 3")
        );
        let mut bad = vec![0x11; FN_DSA_1024_V040_VERIFYING_KEY_LEN];
        bad[0] = 0x00;
        assert_eq!(
            validate_public_key(&bad).unwrap_err(),
            "fn-dsa-1024-v0-4-0 public key does not decode"
        );
    }

    #[test]
    fn the_vk_is_the_public_key_and_the_message_is_version_and_code_hash() {
        let key = real_key(2);
        let other = real_key(3);
        assert_ne!(updatable_vk(&key), updatable_vk(&other));
        let code = [0x44; 32];
        let message = signed_message(4, &code);
        assert_eq!(&message[..4], &4u32.to_be_bytes());
        assert_eq!(&message[4..], &code);
        assert_ne!(signed_message(5, &code), message);
        assert_ne!(signed_message(4, &[0x45; 32]), message);
        assert_eq!(FROZEN_VERSION, 0xffff_ffff);
    }
}
