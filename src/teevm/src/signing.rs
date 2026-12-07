//! Module-bound signing keys: one hedged vetKey seed per module, mixed locally with
//! `signing_nonce` and `scheme` to derive each scheme key pair.

use std::fmt;

use ed25519_dalek::Signer as _;
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, VerifyingKey as _, VerifyingKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use ic_vetkeys::VetKey;
use k256::{
    NonZeroScalar,
    ecdsa::{
        self,
        signature::hazmat::{PrehashSigner as _, PrehashVerifier as _},
    },
    schnorr,
};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{CryptoRng, Error as RngError, RngCore, SeedableRng},
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{api::SignatureScheme, store::Vk};

/// BIP-340 auxiliary randomness. Fixed so every replica produces the same signature, which
/// BIP-340 permits; the nonce still depends on the secret key and the message.
const BIP340_AUX_RAND: [u8; 32] = [0; 32];
const FALCON_SIGNING_RNG_CONTEXT: &str = "teevm/v0/falcon-1024/signing-rng";
const SECP256K1_SCALAR_CONTEXT: &str = "teevm/v0/secp256k1-scalar";
const VETKEY_SEED_DOMAIN: &str = "teevm/v0/signing-seed";
const SIGNING_NONCE_DOMAIN: &str = "teevm/v0/signing-nonce";

/// Exact message length required by [`SignatureScheme::Ecdsa_Secp256k1`] (a raw 32-byte prehash).
pub const ECDSA_MESSAGE_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// The message does not meet the scheme's input requirements (e.g. ECDSA requires 32 bytes).
    InvalidOutput(String),
    /// The secret key was malformed or the underlying signing primitive failed.
    SigningFailed(String),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOutput(reason) | Self::SigningFailed(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for SignError {}

pub struct SigningKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

/// The vetKD input and at-rest sealing path for the hedged signing seed of module `vk`.
pub fn seed_path(vk: &Vk) -> String {
    format!("v0/{}", hex::encode(vk))
}

/// ChaCha20 RNG whose state is wiped on drop.
///
/// `rand_chacha` 0.3 does not implement `Zeroize`. Falcon key generation and signing seed this
/// RNG from secret material, and the RNG then holds that seed plus a keystream buffer. Dropping
/// the stock type leaves both in freed memory. This wrapper overwrites the whole object. That is
/// best-effort: it covers this process's copy, not a copy the callee already made.
struct WipedChaCha(ChaCha20Rng);

impl WipedChaCha {
    fn from_seed(seed: [u8; 32]) -> Self {
        Self(ChaCha20Rng::from_seed(seed))
    }
}

impl Drop for WipedChaCha {
    fn drop(&mut self) {
        wipe_chacha20(&mut self.0);
    }
}

impl RngCore for WipedChaCha {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.try_fill_bytes(dest)
    }
}

impl CryptoRng for WipedChaCha {}

/// Overwrites a `ChaCha20Rng` in place.
///
/// TODO(#29): replace this unsafe byte-slice wipe with a zeroizing wrapper once fn-dsa takes a
/// `rand_core` newer than 0.6. `rand_chacha` 0.3, which fn-dsa 0.4 pulls in, does not implement
/// `Zeroize`. Tracked at <https://github.com/teevm/teevm/issues/29>.
///
/// Safety: `ChaCha20Rng` in rand_chacha 0.3 is a `BlockRng` of plain words, the ChaCha state and
/// a 64-word keystream buffer. It owns no allocation and its drop is trivial, so filling the
/// object with zeros does not free a pointer. The RNG is not used after this returns.
fn wipe_chacha20(rng: &mut ChaCha20Rng) {
    let len = std::mem::size_of_val(rng);
    // SAFETY: `rng` points at one `ChaCha20Rng` and `len` is that object's size. The type owns no
    // allocation, so writing zeros through this byte slice does not free a pointer. Callers do
    // not use the RNG after this.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(std::ptr::from_mut(rng).cast::<u8>(), len);
        bytes.zeroize();
    }
}

/// The 32-byte seed [`derive`] expands into a scheme-specific key pair: the vetKey's seed
/// `SS₀` hedged with S by [`hedge_seed`].
pub fn seed_from_vetkey(vetkey: &VetKey, hedge: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let bytes = Zeroizing::new(vetkey.derive_symmetric_key(VETKEY_SEED_DOMAIN, 32));
    hedge_seed(bytes.as_slice().try_into().expect("requested 32 bytes"), hedge)
}

/// `SS' = BLAKE3-KDF("teevm/v0/signing-seed", SS₀ || S)`.
pub fn hedge_seed(seed: &[u8; 32], hedge: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(VETKEY_SEED_DOMAIN);
    hasher.update(seed);
    hasher.update(hedge);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' || signing_nonce || scheme.path_segment())`.
///
/// `SS'` is the module's hedged signing seed. Mixing `signing_nonce` and `scheme` here makes each
/// scheme key depend on the caller-supplied nonce and separates the four schemes locally without
/// per-call vetKD. The fixed 32-byte `seed` and `signing_nonce` precede the scheme name, so the
/// concatenation is unambiguous. The same seed, scheme, and nonce always yield the same `SK`; a
/// different scheme or nonce yields a different one.
pub fn mix_signing_nonce(seed: &[u8; 32], scheme: SignatureScheme, signing_nonce: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(SIGNING_NONCE_DOMAIN);
    hasher.update(seed);
    hasher.update(signing_nonce);
    hasher.update(scheme.path_segment().as_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

pub fn derive(scheme: SignatureScheme, seed: &[u8; 32]) -> SigningKeyPair {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            let secret = secp256k1_scalar(seed);
            let key = ecdsa::SigningKey::from(secret);
            SigningKeyPair {
                public_key: key.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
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
            let mut rng = WipedChaCha::from_seed(*seed);
            KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, &mut rng, &mut secret_key, &mut public_key);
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

/// Signs raw `message` with a secret key produced by [`derive`].
///
/// ECDSA signs `message` directly as a 32-byte prehash (no extra SHA-256; RFC 6979, low-S,
/// 64-byte `r || s`) and returns [`SignError::InvalidOutput`] if `message.len() != 32`. BIP-340,
/// Ed25519, and Falcon-1024 sign raw `message` of any length (Falcon uses `DOMAIN_NONE` and
/// `HASH_ID_RAW`).
///
/// The parsed key is `ZeroizeOnDrop` and does not outlive this call.
pub fn sign(scheme: SignatureScheme, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, SignError> {
    let invalid = || SignError::SigningFailed(format!("stored {} secret key is malformed", scheme.path_segment()));
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            if message.len() != ECDSA_MESSAGE_LEN {
                return Err(SignError::InvalidOutput(format!(
                    "ecdsa-secp256k1 requires a {ECDSA_MESSAGE_LEN}-byte output, got {}",
                    message.len()
                )));
            }
            let key = ecdsa::SigningKey::from_slice(secret_key).map_err(|_| invalid())?;
            let signature: ecdsa::Signature = key
                .sign_prehash(message)
                .map_err(|e| SignError::SigningFailed(e.to_string()))?;
            Ok(signature.normalize_s().to_bytes().to_vec())
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let key = schnorr::SigningKey::from_slice(secret_key).map_err(|_| invalid())?;
            let signature = key
                .sign_raw(message, &BIP340_AUX_RAND)
                .map_err(|e| SignError::SigningFailed(e.to_string()))?;
            Ok(signature.to_bytes().to_vec())
        }
        SignatureScheme::Ed25519 => {
            let seed: &[u8; 32] = secret_key.try_into().map_err(|_| invalid())?;
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            Ok(key.sign(message).to_bytes().to_vec())
        }
        SignatureScheme::Falcon_1024 => {
            let mut key = SigningKey1024::decode(secret_key).ok_or_else(invalid)?;
            // Falcon signing consumes randomness; deriving it from the secret key and the message
            // keeps signing deterministic across replicas.
            let rng_seed = Zeroizing::new({
                let digest: [u8; 32] = blake3::Hasher::new_derive_key(FALCON_SIGNING_RNG_CONTEXT)
                    .update(secret_key)
                    .update(message)
                    .finalize()
                    .into();
                digest
            });
            let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
            let mut rng = WipedChaCha::from_seed(*rng_seed);
            key.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, message, &mut signature);
            Ok(signature)
        }
    }
}

/// SHA-256 of each scheme's signature over `SHA-256(b"committed stdout")`.
///
/// The signing seed for each scheme is
/// `BLAKE3-KDF("teevm/v0/signing-nonce", [0x42; 32] || [0x24; 32] || scheme)`: the fixed seed
/// mixed locally with a fixed signing nonce and scheme, the same step a canister key takes after
/// the vetKD hedge. Order is [`SignatureScheme::ALL`]. Replicas must agree on every signature
/// byte: Falcon signing uses floating point (native on x86_64 and emulated on wasm32), and these
/// values must match on native and `wasm32-wasip1`. Falcon's value is for `DOMAIN_NONE`.
pub const DETERMINISTIC_SIGNING_FINGERPRINTS: [&str; 4] = [
    "02a6a665d4d36342520a67090813bbca4412c8b681fc907857420ab0be043e3a",
    "811a754df7ed190461e738bdf7df4356ff9944bbacbbc3f407ddcd5f6dbbceba",
    "04edc1a79f3bf9fb42e393c58fd2cea38f6dd46b3f673044078739ac5a49afdd",
    "a0719cde0a3eb7f86a5bb9c424f7cbb1b9a2667031c9032d2a1030bd2ca4bcd5",
];

/// The signing nonce mixed into [`deterministic_signing_fingerprints`].
pub const FINGERPRINT_SIGNING_NONCE: [u8; 32] = [0x24; 32];

/// Computes [`DETERMINISTIC_SIGNING_FINGERPRINTS`]. The wasm32 job calls this so it signs with
/// the same function the canister uses.
pub fn deterministic_signing_fingerprints() -> [String; 4] {
    const SEED: [u8; 32] = [0x42; 32];
    let message: [u8; 32] = Sha256::digest(b"committed stdout").into();
    SignatureScheme::ALL.map(|scheme| {
        let mixed = mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE);
        let pair = derive(scheme, &mixed);
        hex::encode(Sha256::digest(
            sign(scheme, &pair.secret_key, &message).expect("derived key signs"),
        ))
    })
}

/// Verifies a signature produced by [`sign`]. Intended for clients and tests.
///
/// For [`SignatureScheme::Ecdsa_Secp256k1`], this verifies against a raw 32-byte prehash with no
/// extra SHA-256. The signature is forgeable from the public key if `message` is supplied
/// alongside the signature (such as `committed` from the run), because whoever supplies the
/// signature can invent both the digest and the signature (`R = aG + bQ`, `r = x(R) mod n`,
/// `s = r / b mod n`, `z = a * s mod n`), and this function accepts that pair. Pass only a digest
/// fixed independently of, and before, whoever supplies the signature — a digest the verifier
/// computes itself, such as a Bitcoin BIP-143 sighash from the transaction or an EVM Keccak-256 /
/// EIP-712 digest. Those bytes stay bound, except for 32 zero bytes, which can be signed from the
/// public key alone (`r = x(Q) mod n`, `s = r`, then low-S); this function accepts that too.
pub fn verify(scheme: SignatureScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            // WARNING: raw-prehash ECDSA accepts a public-key forgery if `message` comes with the
            // signature: whoever supplies the signature can invent both the digest and the
            // signature (`R = aG + bQ`, `r = x(R) mod n`, `s = r / b mod n`, `z = a * s mod n`).
            // The digest must be fixed independently of, and before, whoever supplies the
            // signature (e.g. a computed sighash or Keccak-256 / EIP-712 digest); even then, 32
            // zero bytes can be signed from the public key alone (`r = x(Q) mod n`, `s = r`,
            // then low-S).
            if message.len() != ECDSA_MESSAGE_LEN {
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
        SignatureScheme::Falcon_1024 => VerifyingKey1024::decode(public_key)
            .is_some_and(|key| key.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, message)),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::secp256k1::{self, Message, PublicKey as SecpPublicKey, ecdsa::Signature as SecpSignature};
    use sha2::{Digest, Sha256};

    use super::*;

    const SEED: [u8; 32] = [0x42; 32];
    /// floor(n / 2) for secp256k1, where n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141.
    const SECP256K1_HALF_ORDER: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57,
        0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
    ];

    #[test]
    fn seed_path_names_module() {
        let vk = [0xab; 32];
        assert_eq!(seed_path(&vk), format!("v0/{}", "ab".repeat(32)));
    }

    #[test]
    fn key_derivation_is_stable() {
        let fingerprint = |scheme| {
            let mixed = mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE);
            let pair = derive(scheme, &mixed);
            assert_eq!(pair.public_key, derive(scheme, &mixed).public_key);
            assert_eq!(*pair.secret_key, *derive(scheme, &mixed).secret_key);
            hex::encode(Sha256::digest(&pair.public_key))
        };

        // Golden values, identical on x86_64 and wasm32. The seed is mixed with
        // `FINGERPRINT_SIGNING_NONCE` and `scheme` before `derive`, the same step a canister key
        // takes, so a change here means nonce-derived keys would move.
        assert_eq!(
            SignatureScheme::ALL.map(fingerprint),
            [
                "b90e5d89bef278e4cb9419ec6ed67369ad0c10c03dfa3fdbd5dc1d4a75728af1",
                "8db8f46d9ffaf26196104e17a5e8a861cb307f2a19e441700930966807d48d64",
                "db0052e48692c68d784c4959127ff8b56d4cc91e31e644020bb0684fedc794c2",
                "dff967d0b33ac6af14d43ca6cab159ba7516971578e098b10053e56d41aadf5f",
            ]
        );
    }

    #[test]
    fn signing_nonce_is_stable_and_separates_keys_and_schemes() {
        let mixed_all = SignatureScheme::ALL.map(|scheme| mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE));
        for (i, scheme) in SignatureScheme::ALL.into_iter().enumerate() {
            let mixed = &mixed_all[i];
            assert_eq!(**mixed, *mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE));
            assert_ne!(**mixed, *mix_signing_nonce(&SEED, scheme, &[0x25; 32]));
            assert_ne!(
                **mixed,
                *mix_signing_nonce(&[0x43; 32], scheme, &FINGERPRINT_SIGNING_NONCE)
            );
            assert_ne!(**mixed, SEED);
            for (j, other_scheme) in SignatureScheme::ALL.into_iter().enumerate() {
                if i != j {
                    assert_ne!(
                        **mixed, *mixed_all[j],
                        "{scheme:?} and {other_scheme:?} must get separate seeds"
                    );
                }
            }
            let key = derive(scheme, mixed).public_key;
            let other = derive(scheme, &mix_signing_nonce(&SEED, scheme, &[0x25; 32])).public_key;
            assert_ne!(key, other, "{scheme:?}");
            assert_eq!(key, derive(scheme, mixed).public_key, "{scheme:?}");
        }
        // ECDSA and BIP-340 Schnorr both use secp256k1 and must not share a secret scalar.
        let ecdsa = derive(SignatureScheme::Ecdsa_Secp256k1, &mixed_all[0]);
        let schnorr = derive(SignatureScheme::Schnorr_Secp256k1, &mixed_all[1]);
        assert_ne!(*ecdsa.secret_key, *schnorr.secret_key);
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
    fn wiped_chacha_zeroes_a_used_rng() {
        fn is_zeroed(rng: &ChaCha20Rng) -> bool {
            let len = std::mem::size_of_val(rng);
            // SAFETY: `rng` is a live `ChaCha20Rng`. The slice is that object's bytes and is only
            // read. The type owns no allocation.
            let bytes = unsafe { std::slice::from_raw_parts(std::ptr::from_ref(rng).cast::<u8>(), len) };
            bytes.iter().all(|byte| *byte == 0)
        }

        let mut rng = WipedChaCha::from_seed([0x5a; 32]);
        let _drawn = rng.next_u32();
        assert!(!is_zeroed(&rng.0), "a used ChaCha RNG is not all zeros");
        // `Drop` calls this. Observe the object while it is still live.
        wipe_chacha20(&mut rng.0);
        assert!(is_zeroed(&rng.0), "wipe_chacha20 leaves the RNG all zeros");
    }

    #[test]
    fn signing_is_deterministic() {
        assert_eq!(
            deterministic_signing_fingerprints().each_ref().map(String::as_str),
            DETERMINISTIC_SIGNING_FINGERPRINTS
        );
    }

    #[test]
    fn hedged_keys_and_signatures_match_the_pinned_vectors() {
        const S: [u8; 32] = [0x11; 32];
        let hedged = hedge_seed(&SEED, &S);
        assert_eq!(
            hex::encode(*hedged),
            "7bac03dfcf6d787f30ebc96045de1b1b29b501d5cf79800152c77a8dfa143246"
        );
        assert_ne!(*hedge_seed(&SEED, &[0x12; 32]), *hedged);
        assert_ne!(*hedge_seed(&[0x43; 32], &S), *hedged);

        let message: [u8; 32] = Sha256::digest(b"committed stdout").into();
        let pins = SignatureScheme::ALL.map(|scheme| {
            let mixed = mix_signing_nonce(&hedged, scheme, &FINGERPRINT_SIGNING_NONCE);
            assert_ne!(*mixed, *hedged);
            let pair = derive(scheme, &mixed);
            let signature = sign(scheme, &pair.secret_key, &message).unwrap();
            (
                hex::encode(Sha256::digest(&pair.public_key)),
                hex::encode(Sha256::digest(&signature)),
            )
        });
        assert_eq!(
            pins.each_ref().map(|(public_key, _)| public_key.as_str()),
            [
                "99b11742bc6956c6390f6516343d6d9be3377b49ccae5840f8c997a4047bc74e",
                "5bf3ab67a8c287fe294d7c5dd6d206bd47bea9b05c9efae04da651e17cad72b9",
                "86f0e6295292fbf0ab0b65d2308ea082b1a18312f8d8e9a1f5f1eb6bb7fa6615",
                "dc4e494f3443fbac0837c82f72e1980cddee460aa3831a65f4c4aaf48e58aeb1",
            ]
        );
        assert_eq!(
            pins.each_ref().map(|(_, signature)| signature.as_str()),
            [
                "152aade9e99ca41ae3f2e809771f4752d1fccb88de7589f3e0c00ac792c5f308",
                "9a7e3a4e9cc8091281f4f3a34c197955cd88a8c3749b1b951419734715f39cf3",
                "35e1b7377121d6d19f30853c41d14c7ce1a7e08888f294a79e836ad4cdb17589",
                "64a3cd0390ad03641a0591799e39549d06f77af936dbaf1ff10ebb77ee4e282a",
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

    #[test]
    fn ecdsa_signs_prehash_matches_rfc6979_bip143_vectors() {
        // Official BIP-143 Native P2WPKH and Native P2WSH RFC 6979 vectors.
        let vectors = [
            (
                "619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9",
                "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357",
                "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670",
                "3609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee",
            ),
            (
                "8e02b539b1500aa7c81cf3fed177448a546f19d2be416c0c61ff28e577d8d0cd",
                "026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880ae",
                "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391",
                "27dc95ad6b740fe5129e7e62a75dd00f291a2aeb1200b84b09d9e3789406b6c01a9ecd315dd6a0e632ab20bbb98948bc0c6fb204f2c286963bb48517a7058e27",
            ),
        ];

        let secp = secp256k1::Secp256k1::verification_only();
        for (secret_hex, pubkey_hex, sighash_hex, expected_sig_hex) in vectors {
            let secret = hex::decode(secret_hex).unwrap();
            let pubkey = hex::decode(pubkey_hex).unwrap();
            let sighash: [u8; 32] = hex::decode(sighash_hex).unwrap().try_into().unwrap();

            let sig = sign(SignatureScheme::Ecdsa_Secp256k1, &secret, &sighash).unwrap();
            assert_eq!(hex::encode(&sig), expected_sig_hex);
            assert!(verify(SignatureScheme::Ecdsa_Secp256k1, &pubkey, &sighash, &sig));

            // Cross-check with rust-bitcoin/secp256k1: verifies against raw 32 bytes, NOT SHA-256(msg).
            let secp_pk = SecpPublicKey::from_slice(&pubkey).unwrap();
            let secp_sig = SecpSignature::from_compact(&sig).unwrap();
            let raw_msg = Message::from_digest(sighash);
            assert!(secp.verify_ecdsa(&raw_msg, &secp_sig, &secp_pk).is_ok());

            let hashed_msg = Message::from_digest(Sha256::digest(sighash).into());
            assert!(
                secp.verify_ecdsa(&hashed_msg, &secp_sig, &secp_pk).is_err(),
                "ECDSA must sign the raw 32-byte prehash, not SHA-256(prehash)"
            );
        }
    }

    #[test]
    fn ecdsa_signatures_always_have_low_s() {
        let pair = derive(SignatureScheme::Ecdsa_Secp256k1, &SEED);
        let secp = secp256k1::Secp256k1::verification_only();
        let secp_pk = SecpPublicKey::from_slice(&pair.public_key).unwrap();

        for i in 0u32..128 {
            let prehash: [u8; 32] = Sha256::digest(i.to_le_bytes()).into();
            let sig = sign(SignatureScheme::Ecdsa_Secp256k1, &pair.secret_key, &prehash).unwrap();
            let s = &sig[32..64];
            assert!(
                s <= SECP256K1_HALF_ORDER.as_slice(),
                "message {i}: s = {} exceeds n/2",
                hex::encode(s)
            );
            let secp_sig = SecpSignature::from_compact(&sig).unwrap();
            assert!(
                secp.verify_ecdsa(&Message::from_digest(prehash), &secp_sig, &secp_pk)
                    .is_ok()
            );
            assert!(
                secp.verify_ecdsa(
                    &Message::from_digest(Sha256::digest(prehash).into()),
                    &secp_sig,
                    &secp_pk
                )
                .is_err()
            );
        }
    }

    #[test]
    fn ecdsa_rejects_non_32_byte_messages_while_other_schemes_sign_them() {
        let ecdsa_pair = derive(SignatureScheme::Ecdsa_Secp256k1, &SEED);
        let valid_32 = [0x11u8; 32];
        let valid_sig = sign(SignatureScheme::Ecdsa_Secp256k1, &ecdsa_pair.secret_key, &valid_32).unwrap();

        let bad_payloads: [&[u8]; 3] = [&[], &[0x11u8; 31], &[0x11u8; 33]];
        for payload in bad_payloads {
            assert!(
                matches!(
                    sign(SignatureScheme::Ecdsa_Secp256k1, &ecdsa_pair.secret_key, payload),
                    Err(SignError::InvalidOutput(_))
                ),
                "ECDSA must reject {}-byte message",
                payload.len()
            );
            assert!(
                !verify(
                    SignatureScheme::Ecdsa_Secp256k1,
                    &ecdsa_pair.public_key,
                    payload,
                    &valid_sig
                ),
                "ECDSA verify must reject {}-byte message",
                payload.len()
            );
        }

        for scheme in [
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ed25519,
            SignatureScheme::Falcon_1024,
        ] {
            let pair = derive(scheme, &SEED);
            for payload in bad_payloads {
                let sig = sign(scheme, &pair.secret_key, payload)
                    .unwrap_or_else(|e| panic!("{scheme:?} failed on {}-byte payload: {e}", payload.len()));
                assert!(
                    verify(scheme, &pair.public_key, payload, &sig),
                    "{scheme:?} failed to verify {}-byte payload",
                    payload.len()
                );
            }
        }
    }

    #[test]
    fn bip340_matches_official_test_vectors() {
        // BIP-340 vectors with aux_rand = 00..00 (index 0: 32-byte message; indices 15-17: variable lengths).
        let zero_aux_vectors = [
            (
                "0000000000000000000000000000000000000000000000000000000000000003",
                "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
            ),
            (
                "0340034003400340034003400340034003400340034003400340034003400340",
                "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
                "",
                "71535db165ecd9fbbc046e5ffaea61186bb6ad436732fccc25291a55895464cf6069ce26bf03466228f19a3a62db8a649f2d560fac652827d1af0574e427ab63",
            ),
            (
                "0340034003400340034003400340034003400340034003400340034003400340",
                "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
                "11",
                "08a20a0afef64124649232e0693c583ab1b9934ae63b4c3511f3ae1134c6a303ea3173bfea6683bd101fa5aa5dbc1996fe7cacfc5a577d33ec14564cec2bacbf",
            ),
            (
                "0340034003400340034003400340034003400340034003400340034003400340",
                "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
                "0102030405060708090a0b0c0d0e0f1011",
                "5130f39a4059b43bc7cac09a19ece52b5d8699d1a71e3c52da9afdb6b50ac370c4a482b77bf960f8681540e25b6771ece1e5a37fd80e5a51897c5566a97ea5a5",
            ),
        ];

        for (secret_hex, pubkey_hex, msg_hex, expected_sig_hex) in zero_aux_vectors {
            let secret = hex::decode(secret_hex).unwrap();
            let pubkey = hex::decode(pubkey_hex).unwrap();
            let msg = hex::decode(msg_hex).unwrap();
            let sig = sign(SignatureScheme::Schnorr_Secp256k1, &secret, &msg).unwrap();
            assert_eq!(hex::encode(&sig), expected_sig_hex);
            assert!(verify(SignatureScheme::Schnorr_Secp256k1, &pubkey, &msg, &sig));
        }

        // Additional official BIP-340 32-byte verify vectors (indices 1 and 3 valid; indices 7 and 14 invalid).
        let verify_vectors = [
            (
                "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
                "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
                "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
                true,
            ),
            (
                "25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "7eb0509757e246f19449885651611cb965ecc1a187dd51b64fda1edc9637d5ec97582b9cb13db3933705b32ba982af5af25fd78881ebb32771fc5922efc66ea3",
                true,
            ),
            (
                "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
                "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
                "1fa62e331edbc21c394792d2ab1100a7b432b013df3f6ff4f99fcb33e0e1515f28890b3edb6e7189b630448b515ce4f8622a954cfe545735aaea5134fccdb2bd",
                false,
            ),
            (
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30",
                "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
                "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
                false,
            ),
        ];

        for (pubkey_hex, msg_hex, sig_hex, expected) in verify_vectors {
            assert_eq!(
                verify(
                    SignatureScheme::Schnorr_Secp256k1,
                    &hex::decode(pubkey_hex).unwrap(),
                    &hex::decode(msg_hex).unwrap(),
                    &hex::decode(sig_hex).unwrap(),
                ),
                expected
            );
        }
    }

    #[test]
    fn signatures_verify_and_bind_the_message() {
        let message: [u8; 32] = Sha256::digest(b"committed stdout").into();
        let other: [u8; 32] = Sha256::digest(b"other stdout").into();
        for scheme in SignatureScheme::ALL {
            let pair = derive(scheme, &SEED);
            let signature = sign(scheme, &pair.secret_key, &message).unwrap();

            assert!(verify(scheme, &pair.public_key, &message, &signature), "{scheme:?}");
            assert!(!verify(scheme, &pair.public_key, &other, &signature), "{scheme:?}");
            assert_eq!(
                signature,
                sign(scheme, &pair.secret_key, &message).unwrap(),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn key_and_signature_sizes() {
        let message = [0xaa; 32];
        let sizes = |scheme| {
            let pair = derive(scheme, &SEED);
            let signature = sign(scheme, &pair.secret_key, &message).unwrap();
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
