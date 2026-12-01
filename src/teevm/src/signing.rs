//! Module-bound signing keys: derived from a 32-byte vetKey seed, one per scheme.

use ed25519_dalek::Signer as _;
use fn_dsa::{
    DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, VerifyingKey as _, VerifyingKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use k256::{
    NonZeroScalar,
    ecdsa::{self, signature::Verifier as _},
    schnorr,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use ic_vetkeys::VetKey;

use crate::{api::SignatureScheme, store::Vk};

/// BIP-340 auxiliary randomness. Fixed so every replica produces the same signature, which
/// BIP-340 permits; the nonce still depends on the secret key and the message.
const BIP340_AUX_RAND: [u8; 32] = [0; 32];
const FALCON_SIGNING_RNG_CONTEXT: &str = "teevm/v1/falcon-1024/signing-rng";
const SECP256K1_SCALAR_CONTEXT: &str = "teevm/v0/secp256k1-scalar";
const VETKEY_SEED_DOMAIN: &str = "teevm/v0/signing-seed";

/// Domain string of the signed statement, and Falcon's FN-DSA context.
///
/// The context is at most 255 bytes. Falcon rejects a longer one.
pub const STATEMENT_DOMAIN: &[u8] = b"teevm/v1/sig";
const FALCON_CONTEXT: DomainContext<'static> = DomainContext(STATEMENT_DOMAIN);

const _: () = assert!(STATEMENT_DOMAIN.len() <= 255);

/// Canonical bytes of the optional public input, before they are hashed into [`statement`].
///
/// Absent is a single `0x00`. Present is `0x01` followed by the public-input string's UTF-8
/// bytes: the hex text the caller passed, not its decoded bytes, and not case-normalized.
pub fn public_input_encoding(public_input: Option<&str>) -> Vec<u8> {
    match public_input {
        None => vec![0],
        Some(text) => {
            let mut bytes = Vec::with_capacity(1 + text.len());
            bytes.push(1);
            bytes.extend_from_slice(text.as_bytes());
            bytes
        }
    }
}

fn len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("a signed field fits in a u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The 32-byte message `m` that every scheme signs.
///
/// ```text
/// m = SHA-256(
///     u32be(len) || "teevm/v1/sig" ||
///     u32be(len) || scheme_id ||
///     u32be(len) || VK ||
///     u32be(32)  || SHA-256(public_input_encoding) ||
///     u32be(32)  || SHA-256(stdout)
/// )
/// ```
///
/// Lengths are big-endian. `scheme_id` is [`SignatureScheme::path_segment`]. The nonce is not a
/// field: it only selects the HPKE key, it is not a guest input, and a replay presents the same
/// nonce, so binding it would not stop replay. A verifier rebuilds `m` from the VK, the scheme,
/// the public input, and the stdout.
pub fn statement(scheme: SignatureScheme, vk: &Vk, public_input: Option<&str>, stdout: &[u8]) -> [u8; 32] {
    let public_hash = Sha256::digest(public_input_encoding(public_input));
    let stdout_hash = Sha256::digest(stdout);
    let mut preimage = Vec::with_capacity(16 + STATEMENT_DOMAIN.len() + scheme.path_segment().len() + vk.len() + 64);
    len_prefixed(&mut preimage, STATEMENT_DOMAIN);
    len_prefixed(&mut preimage, scheme.path_segment().as_bytes());
    len_prefixed(&mut preimage, vk);
    len_prefixed(&mut preimage, &public_hash);
    len_prefixed(&mut preimage, &stdout_hash);
    Sha256::digest(&preimage).into()
}

pub struct SigningKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

/// The vetKD input for the key of `scheme` bound to the module `vk`.
pub fn derivation_path(vk: &Vk, scheme: SignatureScheme) -> String {
    format!("v0/{}/{}", hex::encode(vk), scheme.path_segment())
}

/// The 32-byte seed [`derive`] expands into a scheme-specific key pair.
pub fn seed_from_vetkey(vetkey: &VetKey) -> Zeroizing<[u8; 32]> {
    let bytes = Zeroizing::new(vetkey.derive_symmetric_key(VETKEY_SEED_DOMAIN, 32));
    Zeroizing::new(bytes.as_slice().try_into().expect("requested 32 bytes"))
}

pub fn derive(scheme: SignatureScheme, seed: &[u8; 32]) -> SigningKeyPair {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            let secret = secp256k1_scalar(seed);
            let key = ecdsa::SigningKey::from(secret);
            SigningKeyPair {
                public_key: key.verifying_key().to_encoded_point(true).as_bytes().to_vec(),
                secret_key: Zeroizing::new(secret.to_bytes().to_vec()),
            }
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let secret = secp256k1_scalar(seed);
            let key = schnorr::SigningKey::from_bytes(&secret.to_bytes())
                .expect("a non-zero scalar is a valid BIP-340 secret key");
            SigningKeyPair {
                public_key: key.verifying_key().to_bytes().to_vec(),
                secret_key: Zeroizing::new(key.to_bytes().to_vec()),
            }
        }
        SignatureScheme::Ed25519 => {
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            SigningKeyPair {
                public_key: key.verifying_key().to_bytes().to_vec(),
                secret_key: Zeroizing::new(seed.to_vec()),
            }
        }
        SignatureScheme::Falcon_1024 => {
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

/// The length, in bytes, of a signature [`sign`] returns for `scheme`.
pub const fn signature_len(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Ed25519 => 64,
        SignatureScheme::Falcon_1024 => 1280,
    }
}

/// Signs `message` with a secret key produced by [`derive`].
///
/// `run` passes [`statement`]. ECDSA signs SHA-256(message) through its prehash API (RFC 6979,
/// low-S, 64-byte `r || s`). BIP-340 signs the message itself, which is 32 bytes when it is `m`.
/// Ed25519 signs the message itself. Falcon-1024 signs the raw message with the domain context
/// `teevm/v1/sig`.
///
/// The parsed key is `ZeroizeOnDrop` and does not outlive this call.
pub fn sign(scheme: SignatureScheme, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let invalid = || format!("stored {} secret key is malformed", scheme.path_segment());
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            let key = ecdsa::SigningKey::from_slice(secret_key).map_err(|_| invalid())?;
            let signature: ecdsa::Signature = key.sign(message);
            Ok(signature.normalize_s().unwrap_or(signature).to_bytes().to_vec())
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let key = schnorr::SigningKey::from_bytes(secret_key).map_err(|_| invalid())?;
            let signature = key.sign_raw(message, &BIP340_AUX_RAND).map_err(|e| e.to_string())?;
            Ok(signature.to_bytes().to_vec())
        }
        SignatureScheme::Ed25519 => {
            let seed: &[u8; 32] = secret_key.try_into().map_err(|_| invalid())?;
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            Ok(key.sign(message).to_bytes().to_vec())
        }
        SignatureScheme::Falcon_1024 => {
            let mut key = SigningKey1024::decode(secret_key).ok_or_else(invalid)?;
            // Falcon signing consumes randomness; deriving it from the secret key, the domain,
            // and the message keeps signing deterministic across replicas.
            let rng_seed = Zeroizing::new({
                let digest: [u8; 32] = blake3::Hasher::new_derive_key(FALCON_SIGNING_RNG_CONTEXT)
                    .update(secret_key)
                    .update(STATEMENT_DOMAIN)
                    .update(message)
                    .finalize()
                    .into();
                digest
            });
            let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
            key.sign(
                &mut ChaCha20Rng::from_seed(*rng_seed),
                &FALCON_CONTEXT,
                &HASH_ID_RAW,
                message,
                &mut signature,
            );
            Ok(signature)
        }
    }
}

/// Verifies a signature produced by [`sign`]. Intended for clients and tests.
pub fn verify(scheme: SignatureScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            let (Ok(key), Ok(signature)) = (
                ecdsa::VerifyingKey::from_sec1_bytes(public_key),
                ecdsa::Signature::from_slice(signature),
            ) else {
                return false;
            };
            key.verify(message, &signature).is_ok()
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let (Ok(key), Ok(signature)) = (
                schnorr::VerifyingKey::from_bytes(public_key),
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
        SignatureScheme::Falcon_1024 => VerifyingKey1024::decode(public_key)
            .is_some_and(|key| key.verify(signature, &FALCON_CONTEXT, &HASH_ID_RAW, message)),
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    const SEED: [u8; 32] = [0x42; 32];

    #[test]
    fn derivation_path_names_module_and_scheme() {
        let vk = [0xab; 32];
        assert_eq!(
            derivation_path(&vk, SignatureScheme::Falcon_1024),
            format!("v0/{}/falcon-1024", "ab".repeat(32))
        );
        assert_eq!(
            derivation_path(&vk, SignatureScheme::Schnorr_Secp256k1),
            format!("v0/{}/schnorr-secp256k1", "ab".repeat(32))
        );
    }

    #[test]
    fn key_derivation_is_stable() {
        let fingerprint = |scheme| {
            let pair = derive(scheme, &SEED);
            assert_eq!(pair.public_key, derive(scheme, &SEED).public_key);
            assert_eq!(*pair.secret_key, *derive(scheme, &SEED).secret_key);
            hex::encode(Sha256::digest(&pair.public_key))
        };

        // Golden values, identical on x86_64 and wasm32: a change here means deployed modules
        // would get new keys.
        assert_eq!(
            SignatureScheme::ALL.map(fingerprint),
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
        let pair = derive(SignatureScheme::Ecdsa_Secp256k1, &[0xff; 32]);
        assert_eq!(
            hex::encode(Sha256::digest(&pair.public_key)),
            "121eb6568723c3c831433005ce8dd6784407fc181f88abdea53e7f3d56eb4c33"
        );
    }

    #[test]
    fn signing_is_deterministic() {
        let fingerprint = |scheme| {
            let pair = derive(scheme, &SEED);
            hex::encode(Sha256::digest(
                sign(scheme, &pair.secret_key, b"committed stdout").unwrap(),
            ))
        };

        // Replicas must agree on every signature byte. Falcon signing uses floating point, native on
        // x86_64 and emulated on wasm32; these values hold on both. Falcon's fingerprint is for the
        // `teevm/v1/sig` context. The other three sign this message directly.
        assert_eq!(
            SignatureScheme::ALL.map(fingerprint),
            [
                "9366f5b64683d551eb66ab00e4706f07d591e7d025adce13473d4dfac27f1ef0",
                "e27d2233591e033e99a032a56897c893a656932dcc8334188ce291849e057293",
                "5af3ca4244930b4cd91fc2888220d7f2cf25f73a00bdd43c5c0ad5e6c90797e7",
                "e7318841bd655c159f5aa0d4be7898fbeae7b90a65db139139b5a4edb1ba5310",
            ]
        );
    }

    #[test]
    fn different_seeds_give_different_keys() {
        for scheme in SignatureScheme::ALL {
            assert_ne!(
                derive(scheme, &SEED).public_key,
                derive(scheme, &[0x43; 32]).public_key,
                "{scheme:?}"
            );
        }
    }

    /// The vector is SHA-256 of the length-prefixed preimage, computed outside this crate.
    #[test]
    fn statement_matches_the_documented_encoding() {
        let vk = [0xab; 32];
        let stdout = b"hi";
        let message = statement(SignatureScheme::Ed25519, &vk, None, stdout);

        let mut public_bytes = vec![0x00];
        let mut preimage = Vec::new();
        for field in [
            b"teevm/v1/sig".as_slice(),
            b"ed25519".as_slice(),
            vk.as_slice(),
            Sha256::digest(&public_bytes).as_slice(),
            Sha256::digest(stdout).as_slice(),
        ] {
            preimage.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            preimage.extend_from_slice(field);
        }
        assert_eq!(message.as_slice(), Sha256::digest(&preimage).as_slice());
        assert_eq!(
            hex::encode(message),
            "de752de2a573ecfb29cf322260196ca7f1cc15d7355f57535d0ee92ab52e7a37"
        );

        public_bytes = vec![0x01];
        public_bytes.extend_from_slice(b"ab");
        let with_input = statement(SignatureScheme::Ecdsa_Secp256k1, &vk, Some("ab"), stdout);
        let mut preimage = Vec::new();
        for field in [
            b"teevm/v1/sig".as_slice(),
            b"ecdsa-secp256k1".as_slice(),
            vk.as_slice(),
            Sha256::digest(&public_bytes).as_slice(),
            Sha256::digest(stdout).as_slice(),
        ] {
            preimage.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            preimage.extend_from_slice(field);
        }
        assert_eq!(with_input.as_slice(), Sha256::digest(&preimage).as_slice());
        assert_eq!(
            hex::encode(with_input),
            "78bcbb75fa5a050b7b50e874272834e1e316d1b047c2348c95db756ff1d3371a"
        );
        assert_ne!(message, with_input);
        assert_ne!(statement(SignatureScheme::Ed25519, &vk, None, b"HI"), message);

        for scheme in SignatureScheme::ALL {
            let pair = derive(scheme, &SEED);
            let signed = statement(scheme, &vk, None, stdout);
            let signature = sign(scheme, &pair.secret_key, &signed).unwrap();
            assert!(verify(scheme, &pair.public_key, &signed, &signature), "{scheme:?}");
            assert!(
                !verify(
                    scheme,
                    &pair.public_key,
                    &statement(scheme, &vk, Some("ab"), stdout),
                    &signature
                ),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn signatures_verify_and_bind_the_message() {
        let message = b"committed stdout";
        for scheme in SignatureScheme::ALL {
            let pair = derive(scheme, &SEED);
            let signature = sign(scheme, &pair.secret_key, message).unwrap();

            assert!(verify(scheme, &pair.public_key, message, &signature), "{scheme:?}");
            assert!(
                !verify(scheme, &pair.public_key, b"other stdout", &signature),
                "{scheme:?}"
            );
            assert_eq!(
                signature,
                sign(scheme, &pair.secret_key, message).unwrap(),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn key_and_signature_sizes() {
        let sizes = |scheme| {
            let pair = derive(scheme, &SEED);
            let signature = sign(scheme, &pair.secret_key, b"m").unwrap();
            (pair.public_key.len(), signature.len())
        };
        assert_eq!(sizes(SignatureScheme::Ecdsa_Secp256k1), (33, 64));
        assert_eq!(sizes(SignatureScheme::Schnorr_Secp256k1), (32, 64));
        assert_eq!(sizes(SignatureScheme::Ed25519), (32, 64));
        assert_eq!(sizes(SignatureScheme::Falcon_1024), (1793, 1280));
        for scheme in SignatureScheme::ALL {
            assert_eq!(sizes(scheme).1, signature_len(scheme), "{scheme:?}");
        }
    }
}
