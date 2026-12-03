//! The canister decryption key and everything derived from it.
//!
//! The key comes from vetKD at startup and lives only on the heap; it is never written to stable
//! memory or logged. Losing it (an upgrade) is harmless: vetKD derives the same key again.

use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hpke::Kem as _;
use ic_vetkeys::VetKey;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{envelope, store::Vk};

const VETKEY_DOMAIN: &str = "teevm/v0/decryption-key";
const PREPARE_CONTEXT: &str = "teevm/v0/prepare";
const AT_REST_CONTEXT: &str = "teevm/v0/at-rest";
const GUEST_RANDOM_CONTEXT: &str = "teevm/v0/guest-random";

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecryptionKey([u8; 32]);

impl DecryptionKey {
    pub fn from_vetkey(vetkey: &VetKey) -> Self {
        let bytes = Zeroizing::new(vetkey.derive_symmetric_key(VETKEY_DOMAIN, 32));
        Self(bytes.as_slice().try_into().expect("requested 32 bytes"))
    }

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

    /// Derives the per-(VK, nonce) HPKE key pair.
    ///
    /// hpke 0.15.2 X25519 `derive_keypair` leaves the unclamped scalar in a `[u8; 32]` that it
    /// does not zeroize. `PrivateKey::from_bytes` zeroizes the clamped copy it makes, and the
    /// `StaticSecret` kept here is `ZeroizeOnDrop`. The scalar left on `derive_keypair`'s stack
    /// is best-effort only: this crate cannot wipe a frame the library has returned from.
    fn input_keypair(&self, vk: &Vk, nonce: &[u8; 32]) -> (envelope::PrivateKey, envelope::PublicKey) {
        let ikm = self.derive(PREPARE_CONTEXT, &[vk, nonce]);
        envelope::Kem::derive_keypair(ikm.as_slice())
    }

    /// The key `prepare` returns for (`vk`, `nonce`). It does not depend on the caller.
    /// The caller is bound into the ciphertext, in [`Self::open_input`].
    pub fn input_encryption_key(&self, vk: &Vk, nonce: &[u8; 32]) -> Vec<u8> {
        let (private_key, public_key) = self.input_keypair(vk, nonce);
        let encoded = envelope::encode_public_key(&public_key);
        drop(private_key);
        encoded
    }

    /// Decrypts private input sealed to [`Self::input_encryption_key`] for `caller`.
    ///
    /// The HPKE private key is derived, used, and dropped here. hpke enables `x25519-dalek`'s
    /// `zeroize` feature, so that drop zeroes the static secret. The unclamped scalar inside
    /// `derive_keypair` is not wiped, and hpke 0.15.2 does not wipe its own internal buffers
    /// during open; `Zeroizing` wipes the returned plaintext `Vec` on drop. See
    /// [`Self::input_keypair`].
    pub fn open_input(&self, vk: &Vk, nonce: &[u8; 32], caller: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (private_key, _) = self.input_keypair(vk, nonce);
        let opened = envelope::open(&private_key, vk, nonce, caller, sealed);
        drop(private_key);
        opened
    }

    /// Seed for the guest's `random_get`. Secret, and fixed by the module and the private and
    /// public input bytes so replicas agree. The prepare nonce is not an input: the same module
    /// and the same inputs always draw the same stream. A caller who reuses someone else's VK with
    /// other inputs draws other bytes.
    pub fn guest_random_seed(&self, vk: &Vk, private_input: &[u8], public_input: Option<&[u8]>) -> [u8; 32] {
        *self.derive(
            GUEST_RANDOM_CONTEXT,
            &[
                vk,
                &(private_input.len() as u64).to_le_bytes(),
                private_input,
                &[u8::from(public_input.is_some())],
                public_input.unwrap_or_default(),
            ],
        )
    }

    /// Encrypts a signing secret for stable memory, bound to its derivation path.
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
    use super::*;
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};

    fn key(byte: u8) -> DecryptionKey {
        DecryptionKey::from_bytes([byte; 32])
    }

    #[test]
    fn input_encryption_key_is_stable_and_scoped() {
        let dk = key(1);
        let (vk, nonce) = ([2; 32], [3; 32]);

        let encryption_key = dk.input_encryption_key(&vk, &nonce);
        assert_eq!(encryption_key.len(), 32);
        assert_eq!(encryption_key, dk.input_encryption_key(&vk, &nonce));
        assert_eq!(
            hex::encode(&encryption_key),
            "8a6612b6d2062261790092d9af0235fdec605e64dfa8279038069fbb2f5c7211"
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
        let sealed = envelope::seal(
            &dk.input_encryption_key(&vk, &nonce),
            &vk,
            &nonce,
            &caller,
            b"secret",
            &mut rng,
        )
        .unwrap();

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
        assert!(dk.open_input(&vk, &nonce, &caller, &sealed[..20]).is_none());
    }

    #[test]
    fn sealed_secrets_are_bound_to_key_and_path() {
        let dk = key(1);
        let sealed = dk.seal("v0/aa/ed25519", b"signing secret");

        assert_ne!(&sealed[..], b"signing secret");
        assert_eq!(sealed, dk.seal("v0/aa/ed25519", b"signing secret"));
        // A change here leaves every signing key a deployed canister sealed unreadable.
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
    fn guest_random_seed_follows_the_module_and_inputs() {
        let dk = key(1);
        let seed = |vk: u8, private_input: &[u8], public_input: Option<&[u8]>| {
            dk.guest_random_seed(&[vk; 32], private_input, public_input)
        };
        let base = seed(2, b"secret", Some(&[0xab]));

        assert_eq!(base, seed(2, b"secret", Some(&[0xab])));
        assert_eq!(
            hex::encode(base),
            "9c93f5b2dcb0419a94b030265affe6b2d599df767cff70866301f14c3bf10bca"
        );
        for other in [
            seed(9, b"secret", Some(&[0xab])),
            seed(2, b"secreT", Some(&[0xab])),
            seed(2, b"secret", Some(&[0xac])),
            seed(2, b"secret", Some(b"ab")),
            seed(2, b"secret", None),
            seed(2, b"secret\xab", Some(b"")),
        ] {
            assert_ne!(base, other);
        }
        assert_ne!(seed(2, b"", None), seed(2, b"", Some(b"")));
        assert_ne!(key(4).guest_random_seed(&[2; 32], b"secret", Some(&[0xab])), base);
    }
}
