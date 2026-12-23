//! The canister decryption key and everything derived from it.
//!
//! The key combines a vetKD-derived key with the operator's hedge secret S, and lives only on the
//! heap; it is never written to stable memory or logged. Losing it (an upgrade) is harmless:
//! vetKD derives the same key again and S is in stable memory.

use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hpke::{Deserializable as _, Kem as _};
use ic_vetkeys::VetKey;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{envelope, store::Vk};

pub(crate) const VETKEY_DOMAIN: &str = "teevm/v0/decryption-key";
const PREPARE_CONTEXT: &str = "teevm/v0/prepare";
const AT_REST_CONTEXT: &str = "teevm/v0/at-rest";
const GUEST_RANDOM_CONTEXT: &str = "teevm/v0/guest-random";

/// `DK₀`, the key vetKD derives. It seals and opens nothing until [`Self::hedge`] mixes in S.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RawDecryptionKey([u8; 32]);

impl RawDecryptionKey {
    pub fn from_vetkey(vetkey: &VetKey) -> Self {
        let bytes = Zeroizing::new(vetkey.derive_symmetric_key(VETKEY_DOMAIN, 32));
        Self(bytes.as_slice().try_into().expect("requested 32 bytes"))
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[cfg(test)]
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `DK' = BLAKE3-KDF("teevm/v0/decryption-key", DK₀ || S)`.
    pub fn hedge(&self, secret: &[u8; 32]) -> DecryptionKey {
        DecryptionKey(*teevm_hedge::kdf(VETKEY_DOMAIN, &self.0, secret))
    }
}

/// `DK'`, the hedged key every input key, at-rest key, and guest seed derives from.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecryptionKey([u8; 32]);

impl DecryptionKey {
    #[cfg(test)]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn derive(&self, context: &str, material: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(&self.0);
        for part in material {
            hasher.update(part);
        }
        Zeroizing::new(*hasher.finalize().as_bytes())
    }

    /// Derives the per-(VK, nonce) MLKEM1024-P384 private key directly from the 32-byte BLAKE3
    /// seed without `DeriveKeyPair`.
    ///
    /// `seed` is `Zeroizing`. `hpke`'s `PrivateKey::drop` zeroizes its seed, and its expanded
    /// ML-KEM-1024 and P-384 secret keys zeroize themselves on drop.
    fn input_private_key(&self, vk: &Vk, nonce: &[u8; 32]) -> envelope::PrivateKey {
        let seed = self.derive(PREPARE_CONTEXT, &[vk, nonce]);
        envelope::PrivateKey::from_bytes(seed.as_slice()).expect("MLKEM1024-P384 private key seed is 32 bytes")
    }

    /// The key `prepare` returns for (`vk`, `nonce`). It does not depend on the caller.
    /// The caller is bound into the ciphertext, in [`Self::open_input`].
    pub fn input_encryption_key(&self, vk: &Vk, nonce: &[u8; 32]) -> Vec<u8> {
        let private_key = self.input_private_key(vk, nonce);
        let public_key = envelope::Kem::sk_to_pk(&private_key);
        let encoded = envelope::encode_public_key(&public_key);
        drop(private_key);
        encoded
    }

    /// Decrypts private input sealed to [`Self::input_encryption_key`] for `caller`.
    ///
    /// The HPKE private key is derived, used, and dropped here. `PrivateKey::drop` zeroizes its
    /// seed and expanded keys. `hpke` 0.15.3 does not wipe its own internal buffers during open;
    /// `Zeroizing` wipes the returned plaintext `Vec` on drop.
    pub fn open_input(&self, vk: &Vk, nonce: &[u8; 32], caller: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let private_key = self.input_private_key(vk, nonce);
        let opened = envelope::open(&private_key, vk, nonce, caller, sealed);
        drop(private_key);
        opened
    }

    /// Seed for the guest's `random_get`. Secret, and fixed by the module and the private input
    /// bytes so replicas agree. The prepare nonce is not an input: the same module and the same
    /// input always draw the same stream. A caller who reuses someone else's VK with another input
    /// draws other bytes.
    pub fn guest_random_seed(&self, vk: &Vk, private_input: &[u8]) -> [u8; 32] {
        *self.derive(
            GUEST_RANDOM_CONTEXT,
            &[vk, &(private_input.len() as u64).to_le_bytes(), private_input],
        )
    }

    /// Encrypts a secret for stable memory, bound to its derivation path.
    ///
    /// AES-256-GCM-SIV with a nonce derived from the path: each path only ever seals the same
    /// deterministic secret, and GCM-SIV stays safe even if a nonce repeats.
    pub fn seal(&self, path: &str, secret: &[u8]) -> Vec<u8> {
        self.at_rest_cipher()
            .encrypt(
                &path_nonce(path),
                Payload {
                    msg: secret,
                    aad: path.as_bytes(),
                },
            )
            .expect("AES-GCM-SIV encryption of a short secret cannot fail")
    }

    pub fn unseal(&self, path: &str, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.at_rest_cipher()
            .decrypt(
                &path_nonce(path),
                Payload {
                    msg: sealed,
                    aad: path.as_bytes(),
                },
            )
            .ok()
            .map(Zeroizing::new)
    }

    fn at_rest_cipher(&self) -> Aes256GcmSiv {
        Aes256GcmSiv::new_from_slice(self.derive(AT_REST_CONTEXT, &[]).as_slice()).expect("32-byte AES-256 key")
    }
}

fn path_nonce(path: &str) -> Nonce {
    let digest = Sha256::digest(path.as_bytes());
    Nonce::try_from(&digest[..12]).expect("SHA-256 is longer than an AES-GCM-SIV nonce")
}

#[cfg(test)]
mod tests {
    use std::ops::Neg;

    use candid::Principal;
    use hpke::{
        Deserializable, HpkeError, OpModeS, Serializable,
        aead::ChaCha20Poly1305,
        kdf::HkdfSha256,
        kem::{MlKem1024P384, X25519HkdfSha256},
    };
    use p384::{
        AffinePoint,
        elliptic_curve::sec1::{FromSec1Point, ToSec1Point},
    };
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;

    const MLKEM1024_PART_LEN: usize = 1568;
    const HYBRID_KEY_LEN: usize = 1665;

    fn key(byte: u8) -> DecryptionKey {
        DecryptionKey::from_bytes([byte; 32])
    }

    /// Uncompressed P-384 point `0x04 || x = 1 || y = 1`. It is not on the curve.
    fn off_curve_p384_point() -> [u8; 97] {
        let mut point = [0u8; 97];
        point[0] = 0x04;
        point[48] = 1;
        point[96] = 1;
        point
    }

    fn negate_p384_y(point: &mut [u8]) {
        let x = point[1..49].to_vec();
        let affine = AffinePoint::from_sec1_bytes(point).expect("uncompressed point on the curve");
        point.copy_from_slice(&affine.neg().to_uncompressed_point());
        assert_eq!(
            &point[1..49],
            x.as_slice(),
            "negation keeps x and replaces y with p - y"
        );
    }

    #[test]
    fn input_encryption_key_is_stable_and_scoped() {
        let dk = key(1);
        let (vk, nonce) = ([2; 32], [3; 32]);

        let seed = dk.derive(PREPARE_CONTEXT, &[&vk, &nonce]);
        assert_eq!(
            hex::encode(seed.as_slice()),
            "1eea3f837f660b40dc0eed396cfa820f22feea7132978063ade76e5d66bb729d"
        );

        let encryption_key = dk.input_encryption_key(&vk, &nonce);
        assert_eq!(encryption_key.len(), HYBRID_KEY_LEN);
        assert_eq!(encryption_key, dk.input_encryption_key(&vk, &nonce));
        assert_eq!(
            hex::encode(&encryption_key[..32]),
            "092452608578a9d01905d29a3b61329ec4b45b5ca9d5b2624d38ab58bbaa5089"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&encryption_key)),
            "8d0d325b948e3f321eb22123bfb177fac35da14172eaa64e5bc64c6ba70fe425"
        );
        assert_ne!(encryption_key, dk.input_encryption_key(&[9; 32], &nonce));
        assert_ne!(encryption_key, dk.input_encryption_key(&vk, &[9; 32]));
        assert_ne!(encryption_key, key(4).input_encryption_key(&vk, &nonce));
    }

    #[test]
    fn private_input_roundtrip() {
        let dk = key(1);
        let (vk, nonce) = ([2; 32], [3; 32]);
        let mut rng = ChaCha20Rng::from_seed([5; 32]);
        let caller = [0x02, 0xab];
        let encryption_key = dk.input_encryption_key(&vk, &nonce);
        let sealed = envelope::seal(&encryption_key, &vk, &nonce, &caller, b"secret", &mut rng).unwrap();
        assert_eq!(sealed.len(), HYBRID_KEY_LEN + b"secret".len() + 16);

        assert_eq!(
            dk.open_input(&vk, &nonce, &caller, &sealed)
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"secret"[..])
        );
        assert!(dk.open_input(&vk, &nonce, &[0x02, 0xac], &sealed).is_none());
        assert!(dk.open_input(&vk, &[4; 32], &caller, &sealed).is_none());
        assert!(dk.open_input(&[4; 32], &nonce, &caller, &sealed).is_none());
        assert!(key(9).open_input(&vk, &nonce, &caller, &sealed).is_none());

        for offset in [0, MLKEM1024_PART_LEN - 1, MLKEM1024_PART_LEN, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[offset] ^= 1;
            assert!(
                dk.open_input(&vk, &nonce, &caller, &tampered).is_none(),
                "flip at byte {offset} must fail"
            );
        }

        let sk = dk.input_private_key(&vk, &nonce);
        let mut off_curve_y = sealed.clone();
        off_curve_y[HYBRID_KEY_LEN - 1] ^= 1;
        let flipped = <MlKem1024P384 as hpke::Kem>::EncappedKey::from_bytes(&off_curve_y[..HYBRID_KEY_LEN])
            .expect("flipping the low byte of Y keeps SEC1 syntax");
        assert!(
            matches!(
                <MlKem1024P384 as hpke::Kem>::decap(&sk, None, &flipped),
                Err(HpkeError::DecapError)
            ),
            "flipping the low byte of Y leaves the point off P-384, rejected at point decode"
        );
        assert!(dk.open_input(&vk, &nonce, &caller, &off_curve_y).is_none());

        let mut negated = sealed.clone();
        negate_p384_y(&mut negated[MLKEM1024_PART_LEN..HYBRID_KEY_LEN]);
        let on_curve = <MlKem1024P384 as hpke::Kem>::EncappedKey::from_bytes(&negated[..HYBRID_KEY_LEN])
            .expect("0x04 || x || (p - y) is valid SEC1");
        assert!(
            <MlKem1024P384 as hpke::Kem>::decap(&sk, None, &on_curve).is_ok(),
            "p - y stays on the curve, so decap succeeds"
        );
        assert!(
            dk.open_input(&vk, &nonce, &caller, &negated).is_none(),
            "the encapsulated key changed, so AEAD open fails"
        );

        let mut off_curve = sealed.clone();
        off_curve[MLKEM1024_PART_LEN..HYBRID_KEY_LEN].copy_from_slice(&off_curve_p384_point());
        let enc = <MlKem1024P384 as hpke::Kem>::EncappedKey::from_bytes(&off_curve[..HYBRID_KEY_LEN])
            .expect("0x04 || x=1 || y=1 is valid SEC1 syntax");
        assert!(matches!(
            <MlKem1024P384 as hpke::Kem>::decap(&sk, None, &enc),
            Err(HpkeError::DecapError)
        ));
        assert!(dk.open_input(&vk, &nonce, &caller, &off_curve).is_none());

        for short in [&sealed[..20], &sealed[..1664], &[][..]] {
            assert!(dk.open_input(&vk, &nonce, &caller, short).is_none());
        }

        for tag in [0x02u8, 0x03, 0x00] {
            let mut bad_enc = sealed.clone();
            bad_enc[MLKEM1024_PART_LEN] = tag;
            assert!(dk.open_input(&vk, &nonce, &caller, &bad_enc).is_none());
        }

        assert!(matches!(
            envelope::seal(&encryption_key[..1664], &vk, &nonce, &caller, b"secret", &mut rng),
            Err(HpkeError::IncorrectInputLength(HYBRID_KEY_LEN, 1664))
        ));
        assert!(matches!(
            envelope::seal(&encryption_key[..32], &vk, &nonce, &caller, b"secret", &mut rng),
            Err(HpkeError::IncorrectInputLength(HYBRID_KEY_LEN, 32))
        ));

        let mut compressed_pk = encryption_key.clone();
        compressed_pk[MLKEM1024_PART_LEN] = 0x02;
        assert!(matches!(
            envelope::seal(&compressed_pk, &vk, &nonce, &caller, b"secret", &mut rng),
            Err(HpkeError::ValidationError)
        ));

        let mut off_curve_pk = encryption_key.clone();
        off_curve_pk[HYBRID_KEY_LEN - 1] ^= 1;
        assert!(matches!(
            envelope::seal(&off_curve_pk, &vk, &nonce, &caller, b"secret", &mut rng),
            Err(HpkeError::ValidationError)
        ));
    }

    #[test]
    fn sealed_secrets_are_bound_to_key_and_path() {
        let dk = key(1);
        let sealed = dk.seal("v0/aa/ed25519", b"signing secret");

        assert_ne!(&sealed[..], b"signing secret");
        assert_eq!(sealed, dk.seal("v0/aa/ed25519", b"signing secret"));
        assert_eq!(
            hex::encode(&sealed),
            "1aeab9e34d6652b4f588e96b4425ea2ea06039d07bc24fb5b1d55b4ae82f"
        );
        assert_eq!(
            dk.unseal("v0/aa/ed25519", &sealed).as_deref().map(Vec::as_slice),
            Some(&b"signing secret"[..])
        );
        assert!(dk.unseal("v0/bb/ed25519", &sealed).is_none());
        assert!(key(2).unseal("v0/aa/ed25519", &sealed).is_none());
    }

    #[test]
    fn guest_random_seed_follows_the_module_and_input() {
        let dk = key(1);
        let seed = |vk: u8, private_input: &[u8]| dk.guest_random_seed(&[vk; 32], private_input);
        let base = seed(2, b"secret");

        assert_eq!(base, seed(2, b"secret"));
        assert_eq!(
            hex::encode(base),
            "62ea678bd6093aaa000c60f1ce6b0d62ae806f14adfa1aa0be58df998efaf296"
        );
        for other in [
            seed(9, b"secret"),
            seed(2, b"secreT"),
            seed(2, b"secret!"),
            seed(2, b""),
        ] {
            assert_ne!(base, other);
        }
        assert_ne!(key(4).guest_random_seed(&[2; 32], b"secret"), base);
    }

    #[test]
    fn the_hedged_key_matches_the_pinned_vectors() {
        const S: [u8; 32] = [0x11; 32];
        let raw = RawDecryptionKey::from_bytes([1; 32]);
        let dk = raw.hedge(&S);
        assert_eq!(
            hex::encode(dk.0),
            "e501601f5c59a8525819c1fd13eae096c219304965cd3c2123166b3a263d593f"
        );
        assert_ne!(RawDecryptionKey::from_bytes([1; 32]).hedge(&[0x12; 32]).0, dk.0);
        assert_ne!(RawDecryptionKey::from_bytes([4; 32]).hedge(&S).0, dk.0);

        let (vk, nonce) = ([2; 32], [3; 32]);
        assert_eq!(
            hex::encode(dk.derive(PREPARE_CONTEXT, &[&vk, &nonce]).as_slice()),
            "4a33f55f6cac2373c16ebded1171b77770f04b1029fc69c26b0517c438626ae8"
        );
        let encryption_key = dk.input_encryption_key(&vk, &nonce);
        assert_eq!(encryption_key.len(), HYBRID_KEY_LEN);
        assert_eq!(
            hex::encode(&encryption_key[..32]),
            "a96a79615a68872466d22a9b920aa0a71517c4831dd328064de7b66297645ac6"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&encryption_key)),
            "795281606d95ac71fbc65da44dfbc6843cac89ec02a8c3b17ec3195139a7c71d"
        );
        assert_eq!(
            hex::encode(dk.seal("v0/aa/ed25519", b"signing secret")),
            "60e58f7ad6195413a14cbb3b35e22b0e38265a5570f6b3922aed4e5590bc"
        );
        assert_eq!(
            hex::encode(dk.guest_random_seed(&[2; 32], b"secret")),
            "f8286669220896c9094f8a9d574934d01961c32659d520483de9ba77d96c516a"
        );
    }

    fn seal_without_caller<K: hpke::Kem>(
        encryption_key: &[u8],
        vk: &[u8; 32],
        nonce: &[u8; 32],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let public_key = K::PublicKey::from_bytes(encryption_key).unwrap();
        let info = [b"teevm/v0/private-input".as_slice(), vk, nonce].concat();
        let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, K>(
            &OpModeS::Base,
            &public_key,
            &info,
            plaintext,
            &[],
            &mut ChaCha20Rng::from_seed(*nonce),
        )
        .unwrap();
        [encapped.to_bytes().as_slice(), ciphertext.as_slice()].concat()
    }

    #[test]
    fn caller_binding_pre_caller_info_and_old_x25519_ciphertexts_are_rejected() {
        let dk = key(1);
        let (vk, nonce) = ([0x91; 32], [0x72; 32]);
        let secret = b"correct horse battery staple";
        let alice = Principal::self_authenticating([0x91]);
        let bob = Principal::self_authenticating([0x92]);
        let encryption_key = dk.input_encryption_key(&vk, &nonce);

        let sealed = envelope::seal(
            &encryption_key,
            &vk,
            &nonce,
            alice.as_slice(),
            secret,
            &mut ChaCha20Rng::from_seed(nonce),
        )
        .unwrap();
        assert_eq!(
            dk.open_input(&vk, &nonce, alice.as_slice(), &sealed)
                .as_deref()
                .map(Vec::as_slice),
            Some(secret.as_slice())
        );
        assert!(dk.open_input(&vk, &nonce, bob.as_slice(), &sealed).is_none());
        assert_eq!(
            dk.open_input(&vk, &nonce, alice.as_slice(), &sealed)
                .as_deref()
                .map(Vec::as_slice),
            Some(secret.as_slice()),
            "a rejected caller does not invalidate the original caller's ciphertext"
        );

        let pre_caller = seal_without_caller::<MlKem1024P384>(&encryption_key, &vk, &nonce, secret);
        assert!(dk.open_input(&vk, &nonce, alice.as_slice(), &pre_caller).is_none());

        let (_, x25519_pk) = X25519HkdfSha256::derive_keypair(&[0x55; 32]);
        let old_format = seal_without_caller::<X25519HkdfSha256>(&x25519_pk.to_bytes(), &vk, &nonce, secret);
        assert_eq!(old_format.len(), 32 + secret.len() + 16);
        assert!(dk.open_input(&vk, &nonce, alice.as_slice(), &old_format).is_none());
    }
}
