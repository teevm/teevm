use std::cell::RefCell;

use candid::{CandidType, Principal};
use ic_stable_structures::memory_manager::{MemoryId, MemoryManager, VirtualMemory};
use ic_stable_structures::{DefaultMemoryImpl, Memory as _};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_hedge::{
    Accept, Draw, OpenFailure, OpenProvisionError, PROVISION_CIPHERTEXT_LEN, PROVISIONED_TAG, ProvisioningKey,
    RecordBytes, SECRET_LEN,
};

pub use teevm_hedge::{check_value, seal_provision};

const HEDGE_MEMORY: MemoryId = MemoryId::new(0);

type Memory = VirtualMemory<DefaultMemoryImpl>;

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum HedgeState {
    WaitingForProvisioningKey,
    AwaitingSecret,
    Ready,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HedgeStatus {
    pub state: HedgeState,
    pub check_value: Option<ByteBuf>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum HedgeError {
    NotReady,
    Unauthorized,
    DecryptionFailed,
    InvalidArgument(String),
}

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static PROVISIONING: RefCell<ProvisioningKey> = const { RefCell::new(ProvisioningKey::missing()) };
}

fn memory() -> Memory {
    MEMORY_MANAGER.with(|manager| manager.borrow().get(HEDGE_MEMORY))
}

fn ensure_page(memory: &Memory) {
    if memory.size() == 0 && memory.grow(1) < 0 {
        panic!("stable memory for the hedge secret could not grow");
    }
}

fn cancel_draw() {
    PROVISIONING.with_borrow_mut(ProvisioningKey::cancel);
}

fn wrong_length(got: usize) -> HedgeError {
    HedgeError::InvalidArgument(format!(
        "the sealed hedge secret must be {PROVISION_CIPHERTEXT_LEN} bytes, got {got}"
    ))
}

fn ready_status(secret: &[u8; SECRET_LEN]) -> HedgeStatus {
    HedgeStatus {
        state: HedgeState::Ready,
        check_value: Some(ByteBuf::from(check_value(secret).to_vec())),
    }
}

fn set_hedge_secret(secret: &[u8; SECRET_LEN]) {
    let record = RecordBytes::provisioned(secret);
    let memory = memory();
    ensure_page(&memory);
    memory.write(0, record.as_slice());
}

pub fn is_ready() -> bool {
    let memory = memory();
    if memory.size() == 0 {
        return false;
    }
    let mut tag = [0u8; 1];
    memory.read(0, &mut tag);
    tag[0] == PROVISIONED_TAG
}

pub fn load() -> Option<teevm_hedge::HedgeSecret> {
    let memory = memory();
    if memory.size() == 0 {
        return None;
    }
    let mut tag = [0u8; 1];
    memory.read(0, &mut tag);
    if tag[0] != PROVISIONED_TAG {
        return None;
    }
    let mut secret = zeroize::Zeroizing::new([0u8; SECRET_LEN]);
    memory.read(1, secret.as_mut());
    Some(teevm_hedge::HedgeSecret::from_zeroizing(secret))
}

fn require_controller() -> Result<(), HedgeError> {
    let caller = ic_cdk::api::msg_caller();
    if caller == Principal::anonymous() || !ic_cdk::api::is_controller(&caller) {
        Err(HedgeError::Unauthorized)
    } else {
        Ok(())
    }
}

fn open_error(error: OpenFailure) -> HedgeError {
    match error {
        OpenFailure::NotReady => HedgeError::NotReady,
        OpenFailure::Open(OpenProvisionError::WrongLength { got }) => wrong_length(got),
        OpenFailure::Open(OpenProvisionError::DecryptionFailed) => HedgeError::DecryptionFailed,
    }
}

pub async fn provisioning_key() -> Result<Vec<u8>, HedgeError> {
    require_controller()?;
    let draw = PROVISIONING.with_borrow_mut(ProvisioningKey::begin);
    match draw {
        Draw::Ready(public_key) => Ok(public_key),
        Draw::Busy => Err(HedgeError::NotReady),
        Draw::Begin => {
            let _guard = teevm_hedge::CancelOnDrop::new(cancel_draw);
            let seed = teevm_hedge::raw_rand_32().await.map_err(HedgeError::InvalidArgument)?;
            let public_key = PROVISIONING.with_borrow_mut(|key| key.finish(&seed));
            Ok(public_key)
        }
    }
}

pub fn provision(sealed: &[u8]) -> Result<HedgeStatus, HedgeError> {
    require_controller()?;
    if sealed.len() != PROVISION_CIPHERTEXT_LEN {
        return Err(wrong_length(sealed.len()));
    }
    let canister_id = ic_cdk::api::canister_self();
    let secret = PROVISIONING.with_borrow(|key| key.open(canister_id.as_slice(), sealed).map_err(open_error))?;
    let stored = load();
    match teevm_hedge::accept(
        stored.as_ref().map(teevm_hedge::HedgeSecret::as_bytes),
        secret.as_bytes(),
    ) {
        Ok(Accept::Store) => set_hedge_secret(secret.as_bytes()),
        Ok(Accept::Already(_)) => {}
        Err(teevm_hedge::DifferentSecret) => {
            return Err(HedgeError::InvalidArgument("hedge secret already set".to_string()));
        }
    }
    PROVISIONING.with_borrow_mut(ProvisioningKey::clear);
    Ok(ready_status(secret.as_bytes()))
}

pub fn status() -> Result<HedgeStatus, HedgeError> {
    require_controller()?;
    Ok(view_status())
}

fn view_status() -> HedgeStatus {
    if let Some(secret) = load() {
        return ready_status(secret.as_bytes());
    }
    let drawn = PROVISIONING.with_borrow(ProvisioningKey::is_drawn);
    HedgeStatus {
        state: if drawn {
            HedgeState::AwaitingSecret
        } else {
            HedgeState::WaitingForProvisioningKey
        },
        check_value: None,
    }
}

#[cfg(test)]
mod tests {
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};
    use sha2::{Digest, Sha256};
    use teevm_hedge::EphemeralProvisioningKey;

    use super::*;

    const S: [u8; 32] = [0x11; 32];
    const CANISTER_ID: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];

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
        assert_eq!(key.public_key().len(), teevm_hedge::PROVISION_PUBLIC_KEY_LEN);
        assert_eq!(
            hex::encode(Sha256::digest(key.public_key())),
            "5ca047c1fad63c251bea993c6573e03641607da598ba91e28f4ed46d92911beb"
        );
        let sealed = sealed_to(&key, &CANISTER_ID, &S);
        assert_eq!(sealed.len(), PROVISION_CIPHERTEXT_LEN);
        assert_eq!(hex::encode(&sealed[..16]), "eabca5f9bef13d4e8ea371179b2e41b6");
        assert_eq!(*key.open(&CANISTER_ID, &sealed).unwrap().as_bytes(), S);
    }

    #[test]
    fn open_rejects_a_wrong_length_and_a_flipped_byte() {
        let key = provisioning_key();
        let sealed = sealed_to(&key, &CANISTER_ID, &S);
        assert!(matches!(
            key.open(&CANISTER_ID, &sealed[..1712]),
            Err(OpenProvisionError::WrongLength { got: 1712 })
        ));
        let mut tampered = sealed.clone();
        tampered[sealed.len() - 1] ^= 1;
        assert_eq!(
            key.open(&CANISTER_ID, &tampered).unwrap_err(),
            OpenProvisionError::DecryptionFailed
        );
    }

    #[test]
    fn accept_is_write_once() {
        assert_eq!(teevm_hedge::accept(None, &S).unwrap(), Accept::Store);
        assert_eq!(teevm_hedge::accept(Some(&S), &S).unwrap(), Accept::Already(&S));
        assert!(teevm_hedge::accept(Some(&S), &[0x12; 32]).is_err());
    }

    #[test]
    fn secret_roundtrips_from_stable_memory() {
        assert!(load().is_none());
        set_hedge_secret(&S);
        assert_eq!(load().unwrap().as_bytes(), &S);
        assert!(is_ready());
    }
}
