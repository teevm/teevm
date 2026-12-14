use candid::{CandidType, Deserialize, Int, Nat, Principal};
use ic_cdk::call::Call;
use ic_stable_structures::Memory as _;
use serde::de::DeserializeOwned;

use crate::cycles;
use crate::install;
use crate::{Fail, Payment, SignError};

pub enum Meter {
    Schnorr,
    VetKd,
}

pub struct Receipt {
    caller: Principal,
    credits: Option<u64>,
    _hold: cycles::CycleHold,
}

impl Receipt {
    /// Releases this call's credit reservation. `used` is the part the call spent.
    /// `used` equal to the reservation credits nothing. `used` of 0 credits the charge back.
    /// A failed `settle` leaves the reservation in place.
    pub async fn settle(self, used: u64) {
        if let Some(reserved) = self.credits {
            let _ = settle(self.caller, reserved, used).await;
        }
    }
}

pub async fn collect(caller: Principal, payment: Payment, usd: u64, meter: Meter) -> Result<Receipt, SignError> {
    let cost = management_cost(meter)?;
    let hold = cycles::CycleHold::reserve(match payment {
        Payment::Credits => cost,
        Payment::AttachedCycles | Payment::CyclesLedger => 0,
    })?;
    let credits = match payment {
        Payment::Credits => {
            charge(caller, usd).await?;
            Some(usd)
        }
        Payment::AttachedCycles => {
            cycles::accept_attached(cost)?;
            None
        }
        Payment::CyclesLedger => {
            pull_cycles(caller, cost).await?;
            None
        }
    };
    Ok(Receipt {
        caller,
        credits,
        _hold: hold,
    })
}

fn management_cost(meter: Meter) -> Result<u128, SignError> {
    let cost = match meter {
        Meter::Schnorr => ic_cdk::api::cost_sign_with_schnorr(crate::SCHNORR_KEY_NAME, 0),
        Meter::VetKd => ic_cdk::api::cost_vetkd_derive_key(crate::VETKD_KEY_NAME, 0),
    };
    cost.map_err(|err| SignError::Call(err.to_string()))
}

#[derive(CandidType, Deserialize)]
struct ChargeRequest {
    account: Principal,
    amount: Nat,
}

#[derive(CandidType, Deserialize, Debug)]
enum LedgerError {
    Unauthorized(String),
    InvalidArgument(String),
    NoAccount,
    NotAccepted(String),
    PaymentFailed(String),
    NothingToClaim,
    PurchaseTooSmall(Nat),
}

async fn charge(account: Principal, amount: u64) -> Result<(), SignError> {
    let result: Result<Int, LedgerError> = ledger_call(
        install::credits_ledger(),
        "charge",
        ChargeRequest {
            account,
            amount: Nat::from(amount),
        },
    )
    .await?;
    match result {
        Ok(_) => Ok(()),
        Err(_) => Err(Fail::Payment.into()),
    }
}

#[derive(CandidType, Deserialize)]
struct SettleRequest {
    account: Principal,
    reserved: Nat,
    used: Nat,
}

async fn settle(account: Principal, reserved: u64, used: u64) -> Result<(), SignError> {
    let result: Result<Int, LedgerError> = ledger_call(
        install::credits_ledger(),
        "settle",
        SettleRequest {
            account,
            reserved: Nat::from(reserved),
            used: Nat::from(used),
        },
    )
    .await?;
    match result {
        Ok(_) => Ok(()),
        Err(_) => Err(Fail::Payment.into()),
    }
}

#[derive(CandidType, Deserialize)]
struct Account {
    owner: Principal,
    subaccount: Option<Vec<u8>>,
}

#[derive(CandidType)]
struct TransferFromArgs {
    spender_subaccount: Option<Vec<u8>>,
    from: Account,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[derive(CandidType)]
struct TransferArgs {
    from_subaccount: Option<Vec<u8>>,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[derive(CandidType)]
struct WithdrawArgs {
    amount: Nat,
    from_subaccount: Option<Vec<u8>>,
    to: Principal,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize, Debug)]
enum RejectionCode {
    NoError,
    CanisterError,
    SysTransient,
    DestinationInvalid,
    Unknown,
    SysFatal,
    CanisterReject,
}

#[derive(CandidType, Deserialize, Debug)]
enum TransferFromError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    InsufficientAllowance { allowance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

#[derive(CandidType, Deserialize, Debug)]
enum WithdrawError {
    GenericError {
        message: String,
        error_code: Nat,
    },
    TemporarilyUnavailable,
    FailedToWithdraw {
        fee_block: Option<Nat>,
        rejection_code: RejectionCode,
        rejection_reason: String,
    },
    Duplicate {
        duplicate_of: Nat,
    },
    BadFee {
        expected_fee: Nat,
    },
    InvalidReceiver {
        receiver: Principal,
    },
    CreatedInFuture {
        ledger_time: u64,
    },
    TooOld,
    InsufficientFunds {
        balance: Nat,
    },
}

async fn pull_cycles(caller: Principal, cost: u128) -> Result<(), SignError> {
    if !flush_refund().await {
        return Err(Fail::Payment.into());
    }
    let fee = cycles_fee().await?;
    if load_refunds().len() >= REFUND_LIMIT {
        return Err(Fail::Payment.into());
    }
    let transfer_amount = cost.checked_add(fee).ok_or(Fail::Payment)?;
    let ledger = install::cycles_ledger();
    let self_id = ic_cdk::api::canister_self();
    let transferred = match ledger_call::<_, Result<Nat, TransferFromError>>(
        ledger,
        "icrc2_transfer_from",
        TransferFromArgs {
            spender_subaccount: None,
            from: Account {
                owner: caller,
                subaccount: None,
            },
            to: Account {
                owner: self_id,
                subaccount: None,
            },
            amount: Nat::from(transfer_amount),
            fee: Some(Nat::from(fee)),
            memo: None,
            created_at_time: None,
        },
    )
    .await
    {
        Ok(value) => value,
        Err(_) => return Err(Fail::Payment.into()),
    };
    if transferred.is_err() {
        return Err(Fail::Payment.into());
    }
    let withdrawn = ledger_call::<WithdrawArgs, Result<Nat, WithdrawError>>(
        ledger,
        "withdraw",
        WithdrawArgs {
            amount: Nat::from(cost),
            from_subaccount: None,
            to: self_id,
            created_at_time: None,
        },
    )
    .await;
    match withdrawn {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(_)) | Err(_) => {
            remember_refund(caller, cost, fee);
            let _ = flush_refund().await;
            Err(Fail::Payment.into())
        }
    }
}

const REFUND_MEMORY: u8 = 2;
const REFUND_LIMIT: usize = 32;
const PAGE_BYTES: u64 = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Refund {
    caller: Principal,
    amount: u128,
    fee: u128,
    created_at_time: u64,
}

fn remember_refund(caller: Principal, amount: u128, fee: u128) {
    let mut queued = load_refunds();
    let mut created_at_time = ic_cdk::api::time();
    while queued.iter().any(|refund| {
        refund.caller == caller
            && refund.amount == amount
            && refund.fee == fee
            && refund.created_at_time == created_at_time
    }) {
        created_at_time = created_at_time.saturating_add(1);
    }
    queued.push(Refund {
        caller,
        amount,
        fee,
        created_at_time,
    });
    store_refunds(&queued);
}

fn remove_refund(refund: &Refund) {
    let mut queued = load_refunds();
    if let Some(index) = queued.iter().position(|saved| saved == refund) {
        queued.remove(index);
        store_refunds(&queued);
    }
}

fn store_refunds(refunds: &[Refund]) {
    let bytes = encode_refunds(refunds);
    let memory = crate::hedge::memory(REFUND_MEMORY);
    let need_pages = (bytes.len() as u64).div_ceil(PAGE_BYTES);
    let have = memory.size();
    if have < need_pages && memory.grow(need_pages - have) < 0 {
        panic!("refund memory");
    }
    memory.write(0, &bytes);
}

fn encode_refunds(refunds: &[Refund]) -> Vec<u8> {
    if refunds.is_empty() {
        return vec![0];
    }
    let mut bytes = Vec::new();
    bytes.push(1);
    bytes.extend(u16::try_from(refunds.len()).expect("refund queue").to_be_bytes());
    for refund in refunds {
        let principal = refund.caller.as_slice();
        bytes.push(u8::try_from(principal.len()).expect("principal length"));
        bytes.extend(principal);
        bytes.extend(refund.amount.to_be_bytes());
        bytes.extend(refund.fee.to_be_bytes());
        bytes.extend(refund.created_at_time.to_be_bytes());
    }
    bytes
}

fn load_refunds() -> Vec<Refund> {
    let memory = crate::hedge::memory(REFUND_MEMORY);
    if memory.size() == 0 {
        return Vec::new();
    }
    let mut tag = [0u8; 1];
    memory.read(0, &mut tag);
    if tag[0] != 1 {
        return Vec::new();
    }
    let mut count = [0u8; 2];
    memory.read(1, &mut count);
    let count = usize::from(u16::from_be_bytes(count));
    let mut queued = Vec::with_capacity(count);
    let mut offset = 3u64;
    for _ in 0..count {
        let mut len = [0u8; 1];
        memory.read(offset, &mut len);
        let len = usize::from(len[0]);
        assert!(len <= 29, "refund principal");
        offset += 1;
        let mut principal = vec![0u8; len];
        memory.read(offset, &mut principal);
        offset += len as u64;
        let mut amount = [0u8; 16];
        let mut fee = [0u8; 16];
        let mut created = [0u8; 8];
        memory.read(offset, &mut amount);
        memory.read(offset + 16, &mut fee);
        memory.read(offset + 32, &mut created);
        offset += 40;
        queued.push(Refund {
            caller: Principal::try_from_slice(&principal).expect("refund principal"),
            amount: u128::from_be_bytes(amount),
            fee: u128::from_be_bytes(fee),
            created_at_time: u64::from_be_bytes(created),
        });
    }
    queued
}

pub async fn flush_refund() -> bool {
    loop {
        let Some(refund) = load_refunds().into_iter().next() else {
            return true;
        };
        match refund_cycles(refund.caller, refund.amount, refund.fee, refund.created_at_time).await {
            Ok(()) => {
                remove_refund(&refund);
                let _ = Call::bounded_wait(ic_cdk::api::canister_self(), "prices").await;
            }
            Err(_) => return false,
        }
    }
}

async fn refund_cycles(caller: Principal, amount: u128, fee: u128, created_at_time: u64) -> Result<(), SignError> {
    let result: Result<Nat, TransferFromError> = ledger_call(
        install::cycles_ledger(),
        "icrc1_transfer",
        TransferArgs {
            from_subaccount: None,
            to: Account {
                owner: caller,
                subaccount: None,
            },
            amount: Nat::from(amount),
            fee: Some(Nat::from(fee)),
            memo: None,
            created_at_time: Some(created_at_time),
        },
    )
    .await?;
    match result {
        Ok(_) | Err(TransferFromError::Duplicate { .. }) => Ok(()),
        Err(_) => Err(Fail::Payment.into()),
    }
}

async fn cycles_fee() -> Result<u128, SignError> {
    let response = Call::unbounded_wait(install::cycles_ledger(), "icrc1_fee")
        .await
        .map_err(|_| Fail::Payment)?;
    let fee: Nat = response.candid().map_err(|_| Fail::Payment)?;
    u128::try_from(fee.0).map_err(|_| Fail::Payment.into())
}

async fn ledger_call<A, R>(canister: Principal, method: &str, arg: A) -> Result<R, SignError>
where
    A: CandidType,
    R: DeserializeOwned + CandidType,
{
    let response = Call::unbounded_wait(canister, method)
        .with_arg(arg)
        .await
        .map_err(|_| Fail::Payment)?;
    response.candid().map_err(|_| SignError::from(Fail::Payment))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refund(bytes: &[u8], amount: u128, created_at_time: u64) -> Refund {
        Refund {
            caller: Principal::from_slice(bytes),
            amount,
            fee: 1,
            created_at_time,
        }
    }

    #[test]
    fn a_second_refund_stays_behind_the_first() {
        store_refunds(&[]);
        let first = refund(&[1, 2, 3], 10, 100);
        let second = refund(&[4, 5, 6], 20, 100);
        store_refunds(&[first.clone(), second.clone()]);
        assert_eq!(load_refunds(), vec![first.clone(), second.clone()]);
        remove_refund(&first);
        assert_eq!(load_refunds(), vec![second]);
    }
}
