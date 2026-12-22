use std::cell::RefCell;

use ic_stable_structures::memory_manager::{MemoryId, MemoryManager, VirtualMemory};
use ic_stable_structures::{DefaultMemoryImpl, Memory as _};
use teevm_hedge::canister::{self, HedgeSlot};
use teevm_hedge::{HedgeSecret, PROVISIONED_TAG, RecordBytes, SECRET_LEN};
use zeroize::Zeroizing;

pub use teevm_hedge::canister::{HedgeError, HedgeState, HedgeStatus};
pub use teevm_hedge::{check_value, seal_provision};

type Memory = VirtualMemory<DefaultMemoryImpl>;

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));
}

pub(crate) fn memory(id: u8) -> Memory {
    MEMORY_MANAGER.with(|manager| manager.borrow().get(MemoryId::new(id)))
}

fn ensure_page(memory: &Memory) {
    if memory.size() == 0 && memory.grow(1) < 0 {
        panic!("stable memory for the hedge secret could not grow");
    }
}

struct StableHedgeSlot;

impl HedgeSlot for StableHedgeSlot {
    fn read(&self) -> RecordBytes {
        let memory = memory(0);
        if memory.size() == 0 {
            return RecordBytes::unset();
        }
        let mut tag = [0u8; 1];
        memory.read(0, &mut tag);
        if tag[0] != PROVISIONED_TAG {
            return RecordBytes::unset();
        }
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        memory.read(1, secret.as_mut());
        RecordBytes::provisioned(&secret)
    }

    fn write(&self, record: &RecordBytes) {
        let memory = memory(0);
        ensure_page(&memory);
        memory.write(0, record.as_slice());
    }
}

pub fn is_ready() -> bool {
    canister::is_ready(&StableHedgeSlot)
}

pub fn load() -> Option<HedgeSecret> {
    canister::load(&StableHedgeSlot)
}

pub async fn provisioning_key() -> Result<Vec<u8>, HedgeError> {
    canister::provisioning_key().await
}

pub fn provision(sealed: &[u8]) -> Result<HedgeStatus, HedgeError> {
    canister::provision(&StableHedgeSlot, sealed)
}

pub fn status() -> Result<HedgeStatus, HedgeError> {
    canister::hedge_status(&StableHedgeSlot)
}

#[cfg(test)]
mod tests {
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};
    use sha2::{Digest, Sha256};
    use teevm_hedge::{Accept, EphemeralProvisioningKey, OpenProvisionError, PROVISION_CIPHERTEXT_LEN};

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
        StableHedgeSlot.write(&RecordBytes::provisioned(&S));
        assert_eq!(load().unwrap().as_bytes(), &S);
        assert!(is_ready());
    }
}
