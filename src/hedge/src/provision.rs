use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::MlKem1024P384, rand_core::CryptoRng,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::secret::{HedgeSecret, SECRET_LEN};

pub const PROVISION_PUBLIC_KEY_LEN: usize = 1665;
const AEAD_TAG_LEN: usize = 16;
pub const PROVISION_CIPHERTEXT_LEN: usize = ENCAPPED_KEY_LEN + SECRET_LEN + AEAD_TAG_LEN;

const PROVISION_INFO_PREFIX: &[u8] = b"teevm/v0/hedge-provision";

type Kem = MlKem1024P384;
type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type PublicKey = <Kem as hpke::Kem>::PublicKey;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

const ENCAPPED_KEY_LEN: usize = PROVISION_PUBLIC_KEY_LEN;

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

/// `PrivateKey::drop` zeroizes its seed and expanded keys.
pub struct EphemeralProvisioningKey {
    private_key: PrivateKey,
    public_key: [u8; PROVISION_PUBLIC_KEY_LEN],
}

impl EphemeralProvisioningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let private_key = PrivateKey::from_bytes(seed).expect("MLKEM1024-P384 private key seed is 32 bytes");
        let encoded = Kem::sk_to_pk(&private_key).to_bytes();
        let public_key = encoded.as_slice().try_into().expect("MLKEM1024-P384 public key");
        Self {
            private_key,
            public_key,
        }
    }

    pub fn public_key(&self) -> &[u8; PROVISION_PUBLIC_KEY_LEN] {
        &self.public_key
    }

    pub fn open(&self, canister_id: &[u8], sealed: &[u8]) -> Result<HedgeSecret, OpenProvisionError> {
        if sealed.len() != PROVISION_CIPHERTEXT_LEN {
            return Err(OpenProvisionError::WrongLength { got: sealed.len() });
        }
        let (encapped, ciphertext) = sealed
            .split_at_checked(ENCAPPED_KEY_LEN)
            .ok_or(OpenProvisionError::DecryptionFailed)?;
        let encapped = EncappedKey::from_bytes(encapped).map_err(|_| OpenProvisionError::DecryptionFailed)?;
        let plaintext = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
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
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        secret.copy_from_slice(&plaintext);
        Ok(HedgeSecret::from_zeroizing(secret))
    }
}

pub fn seal_provision<R: CryptoRng>(
    provisioning_pk: &[u8],
    canister_id: &[u8],
    secret: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, hpke::HpkeError> {
    let public_key = PublicKey::from_bytes(provisioning_pk)?;
    let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        &public_key,
        &provision_info(canister_id, provisioning_pk),
        secret,
        &[],
        rng,
    )?;
    Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
}

enum State {
    Missing,
    Generating,
    Ready(Box<EphemeralProvisioningKey>),
}

#[derive(Debug)]
pub enum Draw {
    Ready(Vec<u8>),
    Busy,
    Begin,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OpenFailure {
    NotReady,
    Open(OpenProvisionError),
}

pub struct ProvisioningKey {
    state: State,
}

impl ProvisioningKey {
    pub const fn missing() -> Self {
        Self { state: State::Missing }
    }

    pub fn begin(&mut self) -> Draw {
        match &self.state {
            State::Ready(key) => Draw::Ready(key.public_key().to_vec()),
            State::Generating => Draw::Busy,
            State::Missing => {
                self.state = State::Generating;
                Draw::Begin
            }
        }
    }

    pub fn cancel(&mut self) {
        if matches!(self.state, State::Generating) {
            self.state = State::Missing;
        }
    }

    pub fn finish(&mut self, seed: &[u8; 32]) -> Vec<u8> {
        let key = Box::new(EphemeralProvisioningKey::from_seed(seed));
        let public_key = key.public_key().to_vec();
        self.state = State::Ready(key);
        public_key
    }

    pub fn open(&self, canister_id: &[u8], sealed: &[u8]) -> Result<HedgeSecret, OpenFailure> {
        match &self.state {
            State::Ready(key) => key.open(canister_id, sealed).map_err(OpenFailure::Open),
            State::Missing | State::Generating => Err(OpenFailure::NotReady),
        }
    }

    pub fn clear(&mut self) {
        self.state = State::Missing;
    }

    pub fn is_drawn(&self) -> bool {
        matches!(self.state, State::Ready(_))
    }

    pub fn is_missing(&self) -> bool {
        matches!(self.state, State::Missing)
    }
}

pub struct CancelOnDrop<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> CancelOnDrop<F> {
    pub fn new(cancel: F) -> Self {
        Self(Some(cancel))
    }
}

impl<F: FnOnce()> Drop for CancelOnDrop<F> {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};
    use sha2::{Digest, Sha256};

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
        assert_eq!(key.open(&CANISTER_ID, &sealed).unwrap().as_bytes(), &S);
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
            ENCAPPED_KEY_LEN - 1,
            ENCAPPED_KEY_LEN,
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
        sealed[MLKEM1024_CT_LEN..ENCAPPED_KEY_LEN].copy_from_slice(&point);

        EncappedKey::from_bytes(&sealed[..ENCAPPED_KEY_LEN]).expect("0x04 || x=1 || y=1 is valid SEC1 syntax");
        assert_eq!(
            key.open(&CANISTER_ID, &sealed).unwrap_err(),
            OpenProvisionError::DecryptionFailed
        );
    }

    #[test]
    fn a_cancelled_draw_can_begin_again_and_clear_drops_the_key() {
        let mut keys = ProvisioningKey::missing();
        assert!(matches!(keys.begin(), Draw::Begin));
        assert!(matches!(keys.begin(), Draw::Busy));
        assert!(matches!(
            keys.open(&CANISTER_ID, &[0; PROVISION_CIPHERTEXT_LEN]),
            Err(OpenFailure::NotReady)
        ));
        keys.cancel();
        assert!(matches!(keys.begin(), Draw::Begin));
        let public_key = keys.finish(&[0x21; 32]);
        assert_eq!(public_key.len(), PROVISION_PUBLIC_KEY_LEN);
        assert!(keys.is_drawn());
        match keys.begin() {
            Draw::Ready(again) => assert_eq!(again, public_key),
            Draw::Busy | Draw::Begin => panic!("the key is drawn"),
        }
        keys.cancel();
        assert!(keys.is_drawn());
        keys.clear();
        assert!(!keys.is_drawn());
        assert!(matches!(keys.begin(), Draw::Begin));
    }
}
