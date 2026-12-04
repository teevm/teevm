//! The operator's hedge secret S: its check value, and the envelope that carries it to the canister.
//!
//! Wire format: single-shot HPKE (RFC 9180) base mode with MLKEM1024-P384, HKDF-SHA256, and
//! ChaCha20-Poly1305: `encapsulated key (1665 bytes) || ciphertext (S, 32 bytes, plus a 16-byte
//! tag)`. The `info` binds the canister and the provisioning public key. The associated data is
//! empty.

use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    rand_core::CryptoRng,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::envelope;

pub const SECRET_LEN: usize = 32;
pub const PROVISION_PUBLIC_KEY_LEN: usize = 1665;
pub const PROVISION_CIPHERTEXT_LEN: usize = envelope::ENCAPPED_KEY_LEN + SECRET_LEN + 16;

const HEDGE_CHECK_CONTEXT: &str = "teevm/v0/hedge-check";
const PROVISION_INFO_PREFIX: &[u8] = b"teevm/v0/hedge-provision";

/// `BLAKE3-KDF("teevm/v0/hedge-check", S)`. The operator compares it with the value computed
/// offline from the backup of S.
pub fn check_value(secret: &[u8; SECRET_LEN]) -> [u8; 32] {
    blake3::derive_key(HEDGE_CHECK_CONTEXT, secret)
}

/// `b"teevm/v0/hedge-provision" || u32be(canister_id.len()) || canister_id || SHA-256(provisioning_pk)`.
///
/// `canister_id` is the principal's canonical bytes (`Principal::as_slice()`).
pub fn provision_info(canister_id: &[u8], provisioning_pk: &[u8]) -> Vec<u8> {
    let id_len = u32::try_from(canister_id.len()).expect("a principal fits in a u32");
    let pk_digest = Sha256::digest(provisioning_pk);
    let mut info = Vec::with_capacity(PROVISION_INFO_PREFIX.len() + 4 + canister_id.len() + pk_digest.len());
    info.extend_from_slice(PROVISION_INFO_PREFIX);
    info.extend_from_slice(&id_len.to_be_bytes());
    info.extend_from_slice(canister_id);
    info.extend_from_slice(pk_digest.as_slice());
    info
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenProvisionError {
    WrongLength { got: usize },
    DecryptionFailed,
}

/// The MLKEM1024-P384 key pair S is sealed to. It lives on the heap only.
///
/// `PrivateKey::drop` zeroizes its seed and expanded keys.
pub struct EphemeralProvisioningKey {
    private_key: envelope::PrivateKey,
    public_key: Vec<u8>,
}

impl EphemeralProvisioningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let private_key = envelope::PrivateKey::from_bytes(seed).expect("MLKEM1024-P384 private key seed is 32 bytes");
        let public_key = envelope::encode_public_key(&envelope::Kem::sk_to_pk(&private_key));
        Self {
            private_key,
            public_key,
        }
    }

    /// The 1665-byte encoded public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Opens S sealed by [`seal_provision`] to this key for `canister_id`.
    pub fn open(&self, canister_id: &[u8], sealed: &[u8]) -> Result<Zeroizing<[u8; SECRET_LEN]>, OpenProvisionError> {
        if sealed.len() != PROVISION_CIPHERTEXT_LEN {
            return Err(OpenProvisionError::WrongLength { got: sealed.len() });
        }
        let (encapped, ciphertext) = sealed
            .split_at_checked(envelope::ENCAPPED_KEY_LEN)
            .ok_or(OpenProvisionError::DecryptionFailed)?;
        let encapped = envelope::EncappedKey::from_bytes(encapped).map_err(|_| OpenProvisionError::DecryptionFailed)?;
        let plaintext = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, envelope::Kem>(
                &OpModeR::Base,
                &self.private_key,
                &encapped,
                &provision_info(canister_id, &self.public_key),
                ciphertext,
                &[],
            )
            .map_err(|_| OpenProvisionError::DecryptionFailed)?,
        );
        if plaintext.len() != SECRET_LEN {
            return Err(OpenProvisionError::DecryptionFailed);
        }
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        secret.copy_from_slice(&plaintext);
        Ok(secret)
    }
}

/// Operator side: seals `secret` to the `provisioning_pk` that `provisioning_key` returned for
/// `canister_id`.
pub fn seal_provision<R: CryptoRng>(
    provisioning_pk: &[u8],
    canister_id: &[u8],
    secret: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, hpke::HpkeError> {
    let public_key = envelope::PublicKey::from_bytes(provisioning_pk)?;
    let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, envelope::Kem>(
        &OpModeS::Base,
        &public_key,
        &provision_info(canister_id, provisioning_pk),
        secret,
        &[],
        rng,
    )?;
    Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
}

#[cfg(test)]
mod tests {
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;

    const S: [u8; 32] = [0x11; 32];
    const CANISTER_ID: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];
    const MLKEM1024_CT_LEN: usize = 1568;

    fn provisioning_key() -> EphemeralProvisioningKey {
        EphemeralProvisioningKey::from_seed(&[0x21; 32])
    }

    fn sealed_to(key: &EphemeralProvisioningKey, canister_id: &[u8], secret: &[u8]) -> Vec<u8> {
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        seal_provision(key.public_key(), canister_id, secret, &mut rng).unwrap()
    }

    #[test]
    fn check_value_matches_the_pinned_vector() {
        assert_eq!(
            hex::encode(check_value(&S)),
            "9d5eafac1c55ca76d5e2bdf178d9d57be3e678c18dce73367b4a0cb326ee6d4e"
        );
        assert_ne!(check_value(&[0x12; 32]), check_value(&S));
    }

    #[test]
    fn provisioning_matches_the_pinned_vector() {
        let key = provisioning_key();
        assert_eq!(key.public_key().len(), PROVISION_PUBLIC_KEY_LEN);
        assert_eq!(
            hex::encode(Sha256::digest(key.public_key())),
            "5ca047c1fad63c251bea993c6573e03641607da598ba91e28f4ed46d92911beb"
        );
        assert_eq!(
            hex::encode(provision_info(&CANISTER_ID, key.public_key())),
            "746565766d2f76302f68656467652d70726f766973696f6e0000000a000000000200000701015ca047c1fad63c251bea993c6573e03641607da598ba91e28f4ed46d92911beb"
        );

        let sealed = sealed_to(&key, &CANISTER_ID, &S);
        assert_eq!(PROVISION_CIPHERTEXT_LEN, 1713);
        assert_eq!(sealed.len(), PROVISION_CIPHERTEXT_LEN);
        assert_eq!(hex::encode(&sealed[..16]), "eabca5f9bef13d4e8ea371179b2e41b6");
        assert_eq!(
            hex::encode(Sha256::digest(&sealed)),
            "ea1df296b7e5b689a00329c8a6312db5bcf0807a713fef2d2baa368515192923"
        );
        assert_eq!(*key.open(&CANISTER_ID, &sealed).unwrap(), S);
    }

    #[test]
    fn open_rejects_a_wrong_length() {
        let key = provisioning_key();
        let sealed = sealed_to(&key, &CANISTER_ID, &S);
        let mut long = sealed.clone();
        long.push(0);
        for (bytes, got) in [(&sealed[..1712], 1712), (&long[..], 1714), (&[][..], 0)] {
            assert_eq!(
                key.open(&CANISTER_ID, bytes).unwrap_err(),
                OpenProvisionError::WrongLength { got }
            );
        }
    }

    #[test]
    fn a_31_byte_secret_is_rejected() {
        let key = provisioning_key();
        let sealed = sealed_to(&key, &CANISTER_ID, &S[..31]);
        assert_eq!(sealed.len(), PROVISION_CIPHERTEXT_LEN - 1);
        assert_eq!(
            key.open(&CANISTER_ID, &sealed).unwrap_err(),
            OpenProvisionError::WrongLength { got: 1712 }
        );
    }

    #[test]
    fn open_rejects_tampering_another_key_and_another_canister() {
        let key = provisioning_key();
        let sealed = sealed_to(&key, &CANISTER_ID, &S);

        for offset in [
            0,
            MLKEM1024_CT_LEN - 1,
            MLKEM1024_CT_LEN,
            envelope::ENCAPPED_KEY_LEN - 1,
            envelope::ENCAPPED_KEY_LEN,
            sealed.len() - 1,
        ] {
            let mut tampered = sealed.clone();
            tampered[offset] ^= 1;
            assert_eq!(
                key.open(&CANISTER_ID, &tampered).unwrap_err(),
                OpenProvisionError::DecryptionFailed,
                "flip at byte {offset}"
            );
        }

        let other_key = EphemeralProvisioningKey::from_seed(&[0x22; 32]);
        assert_eq!(
            other_key.open(&CANISTER_ID, &sealed).unwrap_err(),
            OpenProvisionError::DecryptionFailed
        );
        let mut other_canister = CANISTER_ID;
        other_canister[9] ^= 1;
        assert_eq!(
            key.open(&other_canister, &sealed).unwrap_err(),
            OpenProvisionError::DecryptionFailed
        );
        assert_eq!(
            key.open(&CANISTER_ID[..9], &sealed).unwrap_err(),
            OpenProvisionError::DecryptionFailed
        );
    }

    #[test]
    fn an_off_curve_p384_point_parses_then_fails_to_open() {
        let key = provisioning_key();
        let mut sealed = sealed_to(&key, &CANISTER_ID, &S);
        let mut point = [0u8; 97];
        point[0] = 0x04;
        point[48] = 1;
        point[96] = 1;
        sealed[MLKEM1024_CT_LEN..envelope::ENCAPPED_KEY_LEN].copy_from_slice(&point);

        envelope::EncappedKey::from_bytes(&sealed[..envelope::ENCAPPED_KEY_LEN])
            .expect("0x04 || x=1 || y=1 is valid SEC1 syntax");
        assert_eq!(
            key.open(&CANISTER_ID, &sealed).unwrap_err(),
            OpenProvisionError::DecryptionFailed
        );
    }
}
