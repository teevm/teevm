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
    if !flush_refund().await || refund_busy() {
        return Err(Fail::Payment.into());
    }
    let fee = cycles_fee().await?;
    if !flush_refund().await || refund_busy() {
        return Err(Fail::Payment.into());
    }
    let transfer_amount = cost.checked_add(fee).ok_or(Fail::Payment)?;
    let created_at_time = ic_cdk::api::time();
    write_refund(2, caller, cost, fee, created_at_time);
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
        Err(_) => {
            clear_refund();
            return Err(Fail::Payment.into());
        }
    };
    if transferred.is_err() {
        clear_refund();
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
        Ok(Ok(_)) => {
            clear_refund();
            Ok(())
        }
        Ok(Err(_)) | Err(_) => {
            write_refund(1, caller, cost, fee, created_at_time);
            let _ = flush_refund().await;
            Err(Fail::Payment.into())
        }
    }
}

const REFUND_MEMORY: u8 = 2;

fn refund_busy() -> bool {
    refund_tag() == Some(2)
}

fn refund_tag() -> Option<u8> {
    let memory = crate::hedge::memory(REFUND_MEMORY);
    if memory.size() == 0 {
        return None;
    }
    let mut tag = [0u8; 1];
    memory.read(0, &mut tag);
    if tag[0] == 0 { None } else { Some(tag[0]) }
}

fn write_refund(tag: u8, caller: Principal, amount: u128, fee: u128, created_at_time: u64) {
    let principal = caller.as_slice();
    let mut bytes = Vec::with_capacity(1 + 1 + principal.len() + 40);
    bytes.push(tag);
    bytes.push(u8::try_from(principal.len()).expect("principal length"));
    bytes.extend(principal);
    bytes.extend(amount.to_be_bytes());
    bytes.extend(fee.to_be_bytes());
    bytes.extend(created_at_time.to_be_bytes());
    let memory = crate::hedge::memory(REFUND_MEMORY);
    if memory.size() == 0 && memory.grow(1) < 0 {
        panic!("refund memory");
    }
    memory.write(0, &bytes);
}

fn clear_refund() {
    let memory = crate::hedge::memory(REFUND_MEMORY);
    if memory.size() > 0 {
        memory.write(0, &[0]);
    }
}

fn load_refund() -> Option<(Principal, u128, u128, u64)> {
    if refund_tag() != Some(1) {
        return None;
    }
    let memory = crate::hedge::memory(REFUND_MEMORY);
    let mut len = [0u8; 1];
    memory.read(1, &mut len);
    let len = usize::from(len[0]);
    let mut principal = vec![0u8; len];
    memory.read(2, &mut principal);
    let caller = Principal::try_from_slice(&principal).ok()?;
    let mut amount = [0u8; 16];
    let mut fee = [0u8; 16];
    let mut created = [0u8; 8];
    let base = 2 + len as u64;
    memory.read(base, &mut amount);
    memory.read(base + 16, &mut fee);
    memory.read(base + 32, &mut created);
    Some((
        caller,
        u128::from_be_bytes(amount),
        u128::from_be_bytes(fee),
        u64::from_be_bytes(created),
    ))
}

pub async fn flush_refund() -> bool {
    let Some((caller, amount, fee, created_at_time)) = load_refund() else {
        return true;
    };
    match refund_cycles(caller, amount, fee, created_at_time).await {
        Ok(()) => {
            clear_refund();
            true
        }
        Err(_) => false,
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
