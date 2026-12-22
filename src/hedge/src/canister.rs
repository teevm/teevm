use std::cell::RefCell;
use std::future::Future;

use candid::{CandidType, Principal};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use zeroize::Zeroizing;

use crate::provision::{
    CancelOnDrop, Draw, OpenFailure, OpenProvisionError, PROVISION_CIPHERTEXT_LEN, ProvisioningKey,
};
use crate::secret::{Accept, Decoded, DifferentSecret, HedgeSecret, RecordBytes, SECRET_LEN, accept, check_value};
use crate::vetkd::raw_rand_32;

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

pub trait HedgeSlot {
    fn read(&self) -> RecordBytes;
    fn write(&self, record: &RecordBytes);
}

thread_local! {
    static PROVISIONING: RefCell<ProvisioningKey> = const { RefCell::new(ProvisioningKey::missing()) };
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

fn check_controller(caller: Principal, controller: bool) -> Result<(), HedgeError> {
    if caller == Principal::anonymous() || !controller {
        Err(HedgeError::Unauthorized)
    } else {
        Ok(())
    }
}

fn require_controller() -> Result<(), HedgeError> {
    let caller = ic_cdk::api::msg_caller();
    check_controller(caller, ic_cdk::api::is_controller(&caller))
}

fn open_error(error: OpenFailure) -> HedgeError {
    match error {
        OpenFailure::NotReady => HedgeError::NotReady,
        OpenFailure::Open(OpenProvisionError::WrongLength { got }) => wrong_length(got),
        OpenFailure::Open(OpenProvisionError::DecryptionFailed) => HedgeError::DecryptionFailed,
    }
}

async fn draw_provisioning_key<F, Fut>(draw_seed: F) -> Result<Vec<u8>, HedgeError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Zeroizing<[u8; 32]>, String>>,
{
    let draw = PROVISIONING.with_borrow_mut(ProvisioningKey::begin);
    match draw {
        Draw::Ready(public_key) => Ok(public_key),
        Draw::Busy => Err(HedgeError::NotReady),
        Draw::Begin => {
            let _guard = CancelOnDrop::new(cancel_draw);
            let seed = draw_seed().await.map_err(HedgeError::InvalidArgument)?;
            let public_key = PROVISIONING.with_borrow_mut(|key| key.finish(&seed));
            Ok(public_key)
        }
    }
}

fn provision_with_canister_id(
    slot: &impl HedgeSlot,
    canister_id: &[u8],
    sealed: &[u8],
) -> Result<HedgeStatus, HedgeError> {
    if sealed.len() != PROVISION_CIPHERTEXT_LEN {
        return Err(wrong_length(sealed.len()));
    }
    let secret = PROVISIONING.with_borrow(|key| key.open(canister_id, sealed).map_err(open_error))?;
    let stored = load(slot);
    match accept(stored.as_ref().map(HedgeSecret::as_bytes), secret.as_bytes()) {
        Ok(Accept::Store) => {
            let record = RecordBytes::provisioned(secret.as_bytes());
            slot.write(&record);
        }
        Ok(Accept::Already(_)) => {}
        Err(DifferentSecret) => {
            return Err(HedgeError::InvalidArgument("hedge secret already set".to_string()));
        }
    }
    PROVISIONING.with_borrow_mut(ProvisioningKey::clear);
    Ok(ready_status(secret.as_bytes()))
}

fn view_status(slot: &impl HedgeSlot) -> HedgeStatus {
    if let Some(secret) = load(slot) {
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

pub fn is_ready(slot: &impl HedgeSlot) -> bool {
    load(slot).is_some()
}

pub fn load(slot: &impl HedgeSlot) -> Option<HedgeSecret> {
    let record = slot.read();
    match RecordBytes::decode(record.as_slice()) {
        Decoded::Unset => None,
        Decoded::Secret(secret) => Some(secret),
    }
}

async fn prefetch_with<F, Fut>(slot: &impl HedgeSlot, draw_seed: F) -> Result<(), HedgeError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Zeroizing<[u8; 32]>, String>>,
{
    if is_ready(slot) {
        return Ok(());
    }
    draw_provisioning_key(draw_seed).await?;
    if is_ready(slot) {
        PROVISIONING.with_borrow_mut(ProvisioningKey::clear);
    }
    Ok(())
}

pub async fn prefetch_provisioning_key(slot: &impl HedgeSlot) -> Result<(), HedgeError> {
    prefetch_with(slot, raw_rand_32).await
}

pub async fn provisioning_key() -> Result<Vec<u8>, HedgeError> {
    require_controller()?;
    draw_provisioning_key(raw_rand_32).await
}

pub fn provision(slot: &impl HedgeSlot, sealed: &[u8]) -> Result<HedgeStatus, HedgeError> {
    require_controller()?;
    let canister_id = ic_cdk::api::canister_self();
    provision_with_canister_id(slot, canister_id.as_slice(), sealed)
}

pub fn hedge_status(slot: &impl HedgeSlot) -> Result<HedgeStatus, HedgeError> {
    require_controller()?;
    Ok(view_status(slot))
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use candid::{Decode, Encode};
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;
    use crate::provision::{PROVISION_PUBLIC_KEY_LEN, seal_provision};

    const S: [u8; 32] = [0x11; 32];
    const CANISTER_ID: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];

    struct MemorySlot(RefCell<RecordBytes>);

    impl MemorySlot {
        fn new() -> Self {
            Self(RefCell::new(RecordBytes::unset()))
        }
    }

    impl HedgeSlot for MemorySlot {
        fn read(&self) -> RecordBytes {
            self.0.borrow().clone()
        }

        fn write(&self, record: &RecordBytes) {
            *self.0.borrow_mut() = record.clone();
        }
    }

    fn reset_provisioning() {
        PROVISIONING.with_borrow_mut(ProvisioningKey::clear);
    }

    fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        let mut future = pin!(future);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        future.as_mut().poll(&mut cx)
    }

    fn ready<F: Future>(future: F) -> F::Output {
        match poll_once(future) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("future was unexpectedly pending"),
        }
    }

    fn seal(public_key: &[u8], canister_id: &[u8], secret: &[u8], seed: u8) -> Vec<u8> {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        seal_provision(public_key, canister_id, secret, &mut rng).unwrap()
    }

    #[test]
    fn controller_check_rejects_anonymous_and_non_controllers() {
        let caller = Principal::from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            check_controller(Principal::anonymous(), true),
            Err(HedgeError::Unauthorized)
        );
        assert_eq!(
            check_controller(Principal::anonymous(), false),
            Err(HedgeError::Unauthorized)
        );
        assert_eq!(check_controller(caller, false), Err(HedgeError::Unauthorized));
        assert_eq!(check_controller(caller, true), Ok(()));
    }

    #[test]
    fn slot_roundtrips_unset_and_provisioned() {
        let slot = MemorySlot::new();
        assert!(!is_ready(&slot));
        assert!(load(&slot).is_none());

        slot.write(&RecordBytes::provisioned(&S));
        assert!(is_ready(&slot));
        assert_eq!(load(&slot).unwrap().as_bytes(), &S);
    }

    #[test]
    fn provisioning_lifecycle_enforces_write_once_and_clears_key() {
        reset_provisioning();
        let slot = MemorySlot::new();

        assert_eq!(
            view_status(&slot),
            HedgeStatus {
                state: HedgeState::WaitingForProvisioningKey,
                check_value: None,
            }
        );
        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID, &[0; PROVISION_CIPHERTEXT_LEN]),
            Err(HedgeError::NotReady)
        );
        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID, &[0; 1712]),
            Err(HedgeError::InvalidArgument(
                "the sealed hedge secret must be 1713 bytes, got 1712".to_string()
            ))
        );

        let pk = ready(draw_provisioning_key(|| async { Ok(Zeroizing::new([0x21; 32])) })).unwrap();
        assert_eq!(pk.len(), PROVISION_PUBLIC_KEY_LEN);
        assert_eq!(
            ready(draw_provisioning_key(|| async { Ok(Zeroizing::new([0x99; 32])) })).unwrap(),
            pk
        );
        assert_eq!(
            view_status(&slot),
            HedgeStatus {
                state: HedgeState::AwaitingSecret,
                check_value: None,
            }
        );

        let sealed = seal(&pk, &CANISTER_ID, &S, 0x33);
        let mut tampered = sealed.clone();
        tampered[PROVISION_CIPHERTEXT_LEN - 1] ^= 1;
        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID, &tampered),
            Err(HedgeError::DecryptionFailed)
        );
        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID[..9], &sealed),
            Err(HedgeError::DecryptionFailed)
        );
        assert!(!is_ready(&slot));

        let expected_ready = HedgeStatus {
            state: HedgeState::Ready,
            check_value: Some(ByteBuf::from(check_value(&S).to_vec())),
        };
        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID, &sealed),
            Ok(expected_ready.clone())
        );
        assert!(is_ready(&slot));
        assert_eq!(load(&slot).unwrap().as_bytes(), &S);
        assert_eq!(view_status(&slot), expected_ready);
        assert!(PROVISIONING.with_borrow(ProvisioningKey::is_missing));

        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID, &sealed),
            Err(HedgeError::NotReady)
        );

        let next_pk = ready(draw_provisioning_key(|| async { Ok(Zeroizing::new([0x22; 32])) })).unwrap();
        assert_ne!(next_pk, pk);
        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID, &sealed),
            Err(HedgeError::DecryptionFailed)
        );

        let re_sealed = seal(&next_pk, &CANISTER_ID, &S, 0x34);
        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID, &re_sealed),
            Ok(expected_ready.clone())
        );
        assert!(PROVISIONING.with_borrow(ProvisioningKey::is_missing));

        let third_pk = ready(draw_provisioning_key(|| async { Ok(Zeroizing::new([0x23; 32])) })).unwrap();
        let different = seal(&third_pk, &CANISTER_ID, &[0x12; 32], 0x35);
        assert_eq!(
            provision_with_canister_id(&slot, &CANISTER_ID, &different),
            Err(HedgeError::InvalidArgument("hedge secret already set".to_string()))
        );
        assert_eq!(load(&slot).unwrap().as_bytes(), &S);
        assert_eq!(view_status(&slot), expected_ready);
    }

    #[test]
    fn interrupted_or_failed_draw_resets_via_cancel_on_drop() {
        reset_provisioning();

        let pending = draw_provisioning_key(std::future::pending::<Result<Zeroizing<[u8; 32]>, String>>);
        {
            let mut pinned = pin!(pending);
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(pinned.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(
                ready(draw_provisioning_key(|| async { Ok(Zeroizing::new([0x21; 32])) })),
                Err(HedgeError::NotReady)
            );
        }
        assert!(PROVISIONING.with_borrow(ProvisioningKey::is_missing));

        assert_eq!(
            ready(draw_provisioning_key(|| async { Err("rand failed".to_string()) })),
            Err(HedgeError::InvalidArgument("rand failed".to_string()))
        );
        assert!(PROVISIONING.with_borrow(ProvisioningKey::is_missing));

        let pk = ready(draw_provisioning_key(|| async { Ok(Zeroizing::new([0x21; 32])) })).unwrap();
        assert_eq!(pk.len(), PROVISION_PUBLIC_KEY_LEN);
    }

    #[test]
    fn prefetch_draws_only_while_unset() {
        reset_provisioning();
        let slot = MemorySlot::new();

        assert_eq!(
            view_status(&slot),
            HedgeStatus {
                state: HedgeState::WaitingForProvisioningKey,
                check_value: None,
            }
        );
        assert_eq!(
            ready(prefetch_with(&slot, || async { Ok(Zeroizing::new([0x21; 32])) })),
            Ok(())
        );
        assert_eq!(
            view_status(&slot),
            HedgeStatus {
                state: HedgeState::AwaitingSecret,
                check_value: None,
            }
        );
        let pk = ready(draw_provisioning_key(|| async { Ok(Zeroizing::new([0x99; 32])) })).unwrap();
        let sealed = seal(&pk, &CANISTER_ID, &S, 0x33);
        assert!(provision_with_canister_id(&slot, &CANISTER_ID, &sealed).is_ok());
        assert!(PROVISIONING.with_borrow(ProvisioningKey::is_missing));

        assert_eq!(
            ready(prefetch_with(&slot, || async { Ok(Zeroizing::new([0x22; 32])) })),
            Ok(())
        );
        assert!(PROVISIONING.with_borrow(ProvisioningKey::is_missing));
    }

    #[test]
    fn candid_types_roundtrip() {
        for state in [
            HedgeState::WaitingForProvisioningKey,
            HedgeState::AwaitingSecret,
            HedgeState::Ready,
        ] {
            let bytes = Encode!(&state).unwrap();
            assert_eq!(Decode!(&bytes, HedgeState).unwrap(), state);
        }

        let status = HedgeStatus {
            state: HedgeState::Ready,
            check_value: Some(ByteBuf::from(check_value(&S).to_vec())),
        };
        let bytes = Encode!(&status).unwrap();
        assert_eq!(Decode!(&bytes, HedgeStatus).unwrap(), status);

        for error in [
            HedgeError::NotReady,
            HedgeError::Unauthorized,
            HedgeError::DecryptionFailed,
            HedgeError::InvalidArgument("bad".to_string()),
        ] {
            let bytes = Encode!(&error).unwrap();
            assert_eq!(Decode!(&bytes, HedgeError).unwrap(), error);
        }
    }
}
