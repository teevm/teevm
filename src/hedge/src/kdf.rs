use zeroize::Zeroizing;

/// `BLAKE3-KDF(domain, seed || secret)`.
pub fn kdf(domain: &str, seed: &[u8; 32], secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(domain);
    hasher.update(seed);
    hasher.update(secret);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_seed_and_decryption_key_match_the_pinned_vectors() {
        let signing = kdf("teevm/v0/signing-seed", &[0x42; 32], &[0x11; 32]);
        assert_eq!(
            hex::encode(signing.as_slice()),
            "7bac03dfcf6d787f30ebc96045de1b1b29b501d5cf79800152c77a8dfa143246"
        );
        let decryption = kdf("teevm/v0/decryption-key", &[1; 32], &[0x11; 32]);
        assert_eq!(
            hex::encode(decryption.as_slice()),
            "e501601f5c59a8525819c1fd13eae096c219304965cd3c2123166b3a263d593f"
        );
        assert_ne!(
            kdf("teevm/v0/signing-seed", &[0x42; 32], &[0x11; 32]).as_slice(),
            kdf("teevm/v0/decryption-key", &[0x42; 32], &[0x11; 32]).as_slice()
        );
    }
}
