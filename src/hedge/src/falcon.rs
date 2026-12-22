use std::fmt;

use fn_dsa::{
    DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, VerifyingKey as _, VerifyingKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use zeroize::Zeroizing;

use crate::rng::ZeroizingChaCha20;

pub const IMPL_TAG: &str = "fn-dsa-0.4.0";
pub const PUBLIC_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);
pub const SIGNATURE_LEN: usize = signature_size(FN_DSA_LOGN_1024);

pub struct KeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FalconError {
    MalformedSecretKey,
    SigningFailed,
    VerificationFailed,
}

impl fmt::Display for FalconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedSecretKey => f.write_str("malformed FN-DSA signing key"),
            Self::SigningFailed => f.write_str("FN-DSA signing failed"),
            Self::VerificationFailed => f.write_str("FN-DSA signature did not verify against its public key"),
        }
    }
}

impl std::error::Error for FalconError {}

pub fn keygen(seed: &[u8; 32]) -> KeyPair {
    let mut rng = ZeroizingChaCha20::from_seed(seed);
    let mut secret_key = Zeroizing::new(vec![0u8; sign_key_size(FN_DSA_LOGN_1024)]);
    let mut public_key = vec![0u8; PUBLIC_KEY_LEN];
    KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, &mut rng, &mut secret_key, &mut public_key);
    KeyPair { public_key, secret_key }
}

pub fn signing_seed(
    kdf_prefix: &str,
    secret_key: &[u8],
    domain: &[u8],
    message: &[u8],
    aux_rand: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let context = format!("{kdf_prefix}/{IMPL_TAG}/signing-seed");
    let digest: [u8; 32] = blake3::Hasher::new_derive_key(&context)
        .update(secret_key)
        .update(message)
        .update(aux_rand)
        .update(domain)
        .finalize()
        .into();
    Zeroizing::new(digest)
}

pub fn sign(
    kdf_prefix: &str,
    secret_key: &[u8],
    domain: &[u8],
    message: &[u8],
    aux_rand: &[u8; 32],
) -> Result<Vec<u8>, FalconError> {
    let context = DomainContext(domain);
    sign_with(kdf_prefix, secret_key, domain, message, aux_rand, |key, rng, sig| {
        key.sign(rng, &context, &HASH_ID_RAW, message, sig)
    })
}

pub fn verify(public_key: &[u8], domain: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if domain.len() > u8::MAX as usize {
        return false;
    }
    let context = DomainContext(domain);
    VerifyingKey1024::decode(public_key).is_some_and(|key| key.verify(signature, &context, &HASH_ID_RAW, message))
}

fn sign_with(
    kdf_prefix: &str,
    secret_key: &[u8],
    domain: &[u8],
    message: &[u8],
    aux_rand: &[u8; 32],
    signer: impl FnOnce(&mut SigningKey1024, &mut ZeroizingChaCha20, &mut [u8]) -> Option<()>,
) -> Result<Vec<u8>, FalconError> {
    if domain.len() > u8::MAX as usize {
        return Err(FalconError::SigningFailed);
    }
    let mut key = SigningKey1024::decode(secret_key).ok_or(FalconError::MalformedSecretKey)?;
    let rng_seed = signing_seed(kdf_prefix, secret_key, domain, message, aux_rand);
    let mut signature = vec![0u8; SIGNATURE_LEN];
    let mut rng = ZeroizingChaCha20::from_seed(&rng_seed);
    signer(&mut key, &mut rng, &mut signature).ok_or(FalconError::SigningFailed)?;
    let mut public_key = vec![0u8; PUBLIC_KEY_LEN];
    key.to_verifying_key(&mut public_key);
    if !verify(&public_key, domain, message, &signature) {
        return Err(FalconError::VerificationFailed);
    }
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use fn_dsa::DOMAIN_NONE;
    use sha2::{Digest, Sha256};

    use super::*;

    const SEED: [u8; 32] = [0x42; 32];
    const AUX: [u8; 32] = [0x01; 32];
    const PREFIX: &str = "teevm/v0";

    #[test]
    fn keygen_is_deterministic_and_redacts_secret_in_debug() {
        let pair = keygen(&SEED);
        let again = keygen(&SEED);
        let other = keygen(&[0x43; 32]);

        assert_eq!(PUBLIC_KEY_LEN, 1793);
        assert_eq!(SIGNATURE_LEN, 1280);
        assert_eq!(pair.public_key.len(), PUBLIC_KEY_LEN);
        assert_eq!(pair.public_key, again.public_key);
        assert_eq!(*pair.secret_key, *again.secret_key);
        assert_ne!(pair.public_key, other.public_key);

        let shown = format!("{pair:?}");
        assert!(shown.contains("[REDACTED]"));
        assert!(shown.contains("1793"));
    }

    #[test]
    fn sign_and_verify_respect_domain_message_prefix_and_aux() {
        let pair = keygen(&SEED);
        let message = b"hedged falcon message";
        let domain = b"teevm/v0/public-keys";

        let sig_none = sign(PREFIX, &pair.secret_key, b"", message, &AUX).unwrap();
        let sig_domain = sign(PREFIX, &pair.secret_key, domain, message, &AUX).unwrap();
        let sig_other_aux = sign(PREFIX, &pair.secret_key, b"", message, &[0x02; 32]).unwrap();
        let sig_other_prefix = sign("teevm/signer/v0", &pair.secret_key, b"", message, &AUX).unwrap();

        assert_eq!(sig_none.len(), SIGNATURE_LEN);
        assert_eq!(sig_domain.len(), SIGNATURE_LEN);
        assert_eq!(sig_none, sign(PREFIX, &pair.secret_key, b"", message, &AUX).unwrap());
        assert_ne!(sig_none, sig_domain);
        assert_ne!(sig_none, sig_other_aux);
        assert_ne!(sig_none, sig_other_prefix);

        assert!(verify(&pair.public_key, b"", message, &sig_none));
        assert!(verify(&pair.public_key, domain, message, &sig_domain));
        assert!(verify(&pair.public_key, b"", message, &sig_other_aux));
        assert!(verify(&pair.public_key, b"", message, &sig_other_prefix));

        assert!(!verify(&pair.public_key, domain, message, &sig_none));
        assert!(!verify(&pair.public_key, b"", message, &sig_domain));
        assert!(!verify(&pair.public_key, b"", b"tampered", &sig_none));

        let mut flipped = sig_none.clone();
        flipped[10] ^= 1;
        assert!(!verify(&pair.public_key, b"", message, &flipped));
        assert!(!verify(&[0u8; PUBLIC_KEY_LEN], b"", message, &sig_none));
        assert!(!verify(&pair.public_key[..10], b"", message, &sig_none));

        let overlong_domain = [b'a'; 256];
        assert_eq!(
            sign(PREFIX, &pair.secret_key, &overlong_domain, message, &AUX),
            Err(FalconError::SigningFailed)
        );
        assert!(!verify(&pair.public_key, &overlong_domain, message, &sig_none));
    }

    #[test]
    fn signing_seed_tracks_all_inputs() {
        let pair = keygen(&SEED);
        let msg = b"payload";
        let base = signing_seed(PREFIX, &pair.secret_key, b"", msg, &AUX);

        assert_eq!(*base, *signing_seed(PREFIX, &pair.secret_key, b"", msg, &AUX));
        assert_ne!(*base, *signing_seed("other/v0", &pair.secret_key, b"", msg, &AUX));
        assert_ne!(
            *base,
            *signing_seed(PREFIX, &pair.secret_key, b"teevm/v0/public-keys", msg, &AUX)
        );
        assert_ne!(*base, *signing_seed(PREFIX, &pair.secret_key, b"", b"other", &AUX));
        assert_ne!(*base, *signing_seed(PREFIX, &pair.secret_key, b"", msg, &[0x02; 32]));
        assert_ne!(
            *base,
            *signing_seed(PREFIX, &keygen(&[0x43; 32]).secret_key, b"", msg, &AUX)
        );
    }

    #[test]
    fn signing_matches_teevm_pinned_vector() {
        let hedged = crate::kdf("teevm/v0/signing-seed", &SEED, &[0x11; 32]);
        let pair = keygen(&hedged);
        let message: [u8; 32] = Sha256::digest(b"committed stdout").into();
        let sig = sign(PREFIX, &pair.secret_key, b"", &message, &[0; 32]).unwrap();
        assert_eq!(pair.public_key[0], 0x0A);
        assert_eq!(sig[0], 0x3A);
        assert!(verify(&pair.public_key, b"", &message, &sig));
    }

    #[test]
    fn self_check_rejects_malformed_keys_and_invalid_signatures() {
        let pair = keygen(&SEED);
        let message = b"committed stdout";

        let malformed = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
        assert_eq!(
            sign(PREFIX, &malformed, b"", message, &AUX),
            Err(FalconError::MalformedSecretKey)
        );

        let mut wrong_hvk = pair.secret_key.to_vec();
        *wrong_hvk.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            sign(PREFIX, &wrong_hvk, b"", message, &AUX),
            Err(FalconError::VerificationFailed)
        );

        assert_eq!(
            sign_with(PREFIX, &pair.secret_key, b"", message, &AUX, |_, _, _| None),
            Err(FalconError::SigningFailed)
        );
        assert_eq!(
            sign_with(PREFIX, &pair.secret_key, b"", message, &AUX, |_, _, _| Some(())),
            Err(FalconError::VerificationFailed)
        );
        assert_eq!(
            sign_with(PREFIX, &pair.secret_key, b"", message, &AUX, |key, rng, sig| {
                key.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, message, sig)?;
                sig[1] ^= 0x01;
                Some(())
            }),
            Err(FalconError::VerificationFailed)
        );
        assert_eq!(
            sign_with(
                PREFIX,
                &pair.secret_key,
                b"teevm/v0/public-keys",
                message,
                &AUX,
                |key, rng, sig| key.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, message, sig),
            ),
            Err(FalconError::VerificationFailed)
        );
    }

    #[test]
    fn manifest_exact_pins_fn_dsa_and_hpke() {
        let manifest = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        assert!(manifest.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("fn-dsa ") && trimmed.contains("\"=0.4.0\"") && trimmed.contains("optional = true")
        }));
        assert!(manifest.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("hpke ") && trimmed.contains("\"=0.15.2\"")
        }));
        assert_eq!(IMPL_TAG, "fn-dsa-0.4.0");
    }
}
