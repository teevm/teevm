//! Module-bound signing keys: derived from a 32-byte vetKey seed, one per algorithm.

use ed25519_dalek::Signer as _;
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, VerifyingKey as _, VerifyingKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use k256::{
    NonZeroScalar,
    ecdsa::{self, signature::Verifier as _},
    schnorr,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use zeroize::Zeroizing;

use ic_vetkeys::VetKey;

use crate::{api::SignatureAlgorithm, store::Vk};

/// BIP-340 auxiliary randomness. Fixed so every replica produces the same signature, which
/// BIP-340 permits; the nonce still depends on the secret key and the message.
const BIP340_AUX_RAND: [u8; 32] = [0; 32];
const FALCON_SIGNING_RNG_CONTEXT: &str = "teevm/v0/falcon-1024/signing-rng";
const SECP256K1_SCALAR_CONTEXT: &str = "teevm/v0/secp256k1-scalar";
const VETKEY_SEED_DOMAIN: &str = "teevm/v0/signing-seed";

pub struct SigningKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

/// The vetKD input for the key of `algorithm` bound to the module `vk`.
pub fn derivation_path(vk: &Vk, algorithm: SignatureAlgorithm) -> String {
    format!("v0/{}/{}", hex::encode(vk), algorithm.path_segment())
}

/// The 32-byte seed [`derive`] expands into an algorithm-specific key pair.
pub fn seed_from_vetkey(vetkey: &VetKey) -> Zeroizing<[u8; 32]> {
    let bytes = Zeroizing::new(vetkey.derive_symmetric_key(VETKEY_SEED_DOMAIN, 32));
    Zeroizing::new(bytes.as_slice().try_into().expect("requested 32 bytes"))
}

pub fn derive(algorithm: SignatureAlgorithm, seed: &[u8; 32]) -> SigningKeyPair {
    match algorithm {
        SignatureAlgorithm::Ecdsa_Secp256k1 => {
            let secret = secp256k1_scalar(seed);
            let key = ecdsa::SigningKey::from(secret);
            SigningKeyPair {
                public_key: key.verifying_key().to_encoded_point(true).as_bytes().to_vec(),
                secret_key: Zeroizing::new(secret.to_bytes().to_vec()),
            }
        }
        SignatureAlgorithm::Schnorr_Secp256k1 => {
            let secret = secp256k1_scalar(seed);
            let key = schnorr::SigningKey::from_bytes(&secret.to_bytes())
                .expect("a non-zero scalar is a valid BIP-340 secret key");
            SigningKeyPair {
                public_key: key.verifying_key().to_bytes().to_vec(),
                secret_key: Zeroizing::new(key.to_bytes().to_vec()),
            }
        }
        SignatureAlgorithm::Ed25519 => {
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            SigningKeyPair {
                public_key: key.verifying_key().to_bytes().to_vec(),
                secret_key: Zeroizing::new(seed.to_vec()),
            }
        }
        SignatureAlgorithm::Falcon_1024 => {
            let mut secret_key = Zeroizing::new(vec![0u8; sign_key_size(FN_DSA_LOGN_1024)]);
            let mut public_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
            KeyPairGenerator1024::default().keygen(
                FN_DSA_LOGN_1024,
                &mut ChaCha20Rng::from_seed(*seed),
                &mut secret_key,
                &mut public_key,
            );
            SigningKeyPair { public_key, secret_key }
        }
    }
}

/// Maps a seed to a secp256k1 secret scalar, rehashing in the negligible case it is out of range.
fn secp256k1_scalar(seed: &[u8; 32]) -> NonZeroScalar {
    let mut candidate = *seed;
    loop {
        if let Some(scalar) = Option::from(NonZeroScalar::from_repr(candidate.into())) {
            return scalar;
        }
        candidate = blake3::derive_key(SECP256K1_SCALAR_CONTEXT, &candidate);
    }
}

/// The length, in bytes, of a signature [`sign`] returns for `algorithm`.
pub const fn signature_len(algorithm: SignatureAlgorithm) -> usize {
    match algorithm {
        SignatureAlgorithm::Ecdsa_Secp256k1 | SignatureAlgorithm::Schnorr_Secp256k1 | SignatureAlgorithm::Ed25519 => 64,
        SignatureAlgorithm::Falcon_1024 => 1280,
    }
}

/// Signs `message` with a secret key produced by [`derive`].
///
/// ECDSA signs SHA-256(message) (RFC 6979 nonces, low-S, 64-byte `r || s`); BIP-340 and Ed25519
/// sign the message itself; Falcon-1024 signs the raw message with an empty domain context.
pub fn sign(algorithm: SignatureAlgorithm, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let invalid = || format!("stored {} secret key is malformed", algorithm.path_segment());
    match algorithm {
        SignatureAlgorithm::Ecdsa_Secp256k1 => {
            let key = ecdsa::SigningKey::from_slice(secret_key).map_err(|_| invalid())?;
            let signature: ecdsa::Signature = key.sign(message);
            Ok(signature.normalize_s().unwrap_or(signature).to_bytes().to_vec())
        }
        SignatureAlgorithm::Schnorr_Secp256k1 => {
            let key = schnorr::SigningKey::from_bytes(secret_key).map_err(|_| invalid())?;
            let signature = key.sign_raw(message, &BIP340_AUX_RAND).map_err(|e| e.to_string())?;
            Ok(signature.to_bytes().to_vec())
        }
        SignatureAlgorithm::Ed25519 => {
            let seed: &[u8; 32] = secret_key.try_into().map_err(|_| invalid())?;
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            Ok(key.sign(message).to_bytes().to_vec())
        }
        SignatureAlgorithm::Falcon_1024 => {
            let mut key = SigningKey1024::decode(secret_key).ok_or_else(invalid)?;
            // Falcon signing consumes randomness; deriving it from the secret key and the message
            // keeps signing deterministic across replicas without reusing randomness across messages.
            let rng_seed: [u8; 32] = blake3::Hasher::new_derive_key(FALCON_SIGNING_RNG_CONTEXT)
                .update(secret_key)
                .update(message)
                .finalize()
                .into();
            let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
            key.sign(
                &mut ChaCha20Rng::from_seed(rng_seed),
                &DOMAIN_NONE,
                &HASH_ID_RAW,
                message,
                &mut signature,
            );
            Ok(signature)
        }
    }
}

/// Verifies a signature produced by [`sign`]. Intended for clients and tests.
pub fn verify(algorithm: SignatureAlgorithm, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match algorithm {
        SignatureAlgorithm::Ecdsa_Secp256k1 => {
            let (Ok(key), Ok(signature)) = (
                ecdsa::VerifyingKey::from_sec1_bytes(public_key),
                ecdsa::Signature::from_slice(signature),
            ) else {
                return false;
            };
            key.verify(message, &signature).is_ok()
        }
        SignatureAlgorithm::Schnorr_Secp256k1 => {
            let (Ok(key), Ok(signature)) = (
                schnorr::VerifyingKey::from_bytes(public_key),
                schnorr::Signature::try_from(signature),
            ) else {
                return false;
            };
            key.verify_raw(message, &signature).is_ok()
        }
        SignatureAlgorithm::Ed25519 => {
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
        SignatureAlgorithm::Falcon_1024 => VerifyingKey1024::decode(public_key)
            .is_some_and(|key| key.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, message)),
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    const SEED: [u8; 32] = [0x42; 32];

    #[test]
    fn derivation_path_names_module_and_algorithm() {
        let vk = [0xab; 32];
        assert_eq!(
            derivation_path(&vk, SignatureAlgorithm::Falcon_1024),
            format!("v0/{}/falcon-1024", "ab".repeat(32))
        );
        assert_eq!(
            derivation_path(&vk, SignatureAlgorithm::Schnorr_Secp256k1),
            format!("v0/{}/schnorr-secp256k1", "ab".repeat(32))
        );
    }

    #[test]
    fn key_derivation_is_stable() {
        let fingerprint = |algorithm| {
            let pair = derive(algorithm, &SEED);
            assert_eq!(pair.public_key, derive(algorithm, &SEED).public_key);
            assert_eq!(*pair.secret_key, *derive(algorithm, &SEED).secret_key);
            hex::encode(Sha256::digest(&pair.public_key))
        };

        // Golden values, identical on x86_64 and wasm32: a change here means deployed modules
        // would get new keys.
        assert_eq!(
            SignatureAlgorithm::ALL.map(fingerprint),
            [
                "a7cd281794db18484f240d9bdfc09221ab89eb7c15e3ca7ab67c3063cf6d7e37",
                "53d2280d23b40240f82bcf5482961129093c1ada7bf940a8b318cca4dc315bea",
                "3097e2dee2cb4a34b53840cdb705aed71067c36f68db0e0f559c3f3fa043315f",
                "bddbb6bd195c1e9efa005a673e11c9050bc2b7d2fbf723955e8bcd1854f8a8aa",
            ]
        );
    }

    #[test]
    fn out_of_range_secp256k1_seed_is_rehashed() {
        // All-ones is above the group order, so this key comes from the rehash.
        let pair = derive(SignatureAlgorithm::Ecdsa_Secp256k1, &[0xff; 32]);
        assert_eq!(
            hex::encode(Sha256::digest(&pair.public_key)),
            "121eb6568723c3c831433005ce8dd6784407fc181f88abdea53e7f3d56eb4c33"
        );
    }

    #[test]
    fn signing_is_deterministic() {
        let fingerprint = |algorithm| {
            let pair = derive(algorithm, &SEED);
            hex::encode(Sha256::digest(
                sign(algorithm, &pair.secret_key, b"committed stdout").unwrap(),
            ))
        };

        // Replicas must agree on every signature byte. Falcon signing uses floating point, native on
        // x86_64 and emulated on wasm32; these values hold on both.
        assert_eq!(
            SignatureAlgorithm::ALL.map(fingerprint),
            [
                "9366f5b64683d551eb66ab00e4706f07d591e7d025adce13473d4dfac27f1ef0",
                "e27d2233591e033e99a032a56897c893a656932dcc8334188ce291849e057293",
                "5af3ca4244930b4cd91fc2888220d7f2cf25f73a00bdd43c5c0ad5e6c90797e7",
                "0d8cb057fbf20d1560f7e6fa2d72e14d351fe41c6cf21384ea2e0cc89c002e73",
            ]
        );
    }

    #[test]
    fn different_seeds_give_different_keys() {
        for algorithm in SignatureAlgorithm::ALL {
            assert_ne!(
                derive(algorithm, &SEED).public_key,
                derive(algorithm, &[0x43; 32]).public_key,
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn signatures_verify_and_bind_the_message() {
        let message = b"committed stdout";
        for algorithm in SignatureAlgorithm::ALL {
            let pair = derive(algorithm, &SEED);
            let signature = sign(algorithm, &pair.secret_key, message).unwrap();

            assert!(
                verify(algorithm, &pair.public_key, message, &signature),
                "{algorithm:?}"
            );
            assert!(
                !verify(algorithm, &pair.public_key, b"other stdout", &signature),
                "{algorithm:?}"
            );
            assert_eq!(
                signature,
                sign(algorithm, &pair.secret_key, message).unwrap(),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn key_and_signature_sizes() {
        let sizes = |algorithm| {
            let pair = derive(algorithm, &SEED);
            let signature = sign(algorithm, &pair.secret_key, b"m").unwrap();
            (pair.public_key.len(), signature.len())
        };
        assert_eq!(sizes(SignatureAlgorithm::Ecdsa_Secp256k1), (33, 64));
        assert_eq!(sizes(SignatureAlgorithm::Schnorr_Secp256k1), (32, 64));
        assert_eq!(sizes(SignatureAlgorithm::Ed25519), (32, 64));
        assert_eq!(sizes(SignatureAlgorithm::Falcon_1024), (1793, 1280));
        for algorithm in SignatureAlgorithm::ALL {
            assert_eq!(sizes(algorithm).1, signature_len(algorithm), "{algorithm:?}");
        }
    }
}
