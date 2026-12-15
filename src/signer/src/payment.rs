use candid::{CandidType, Deserialize, Int, Nat, Principal};
use ic_cdk::call::Call;
use serde::de::DeserializeOwned;

use crate::cycles;
use crate::install;
use crate::{Fail, SignError};

pub enum Meter {
    Schnorr,
    VetKd,
}

pub struct Receipt {
    caller: Principal,
    reserved: u64,
    _hold: cycles::CycleHold,
}

impl Receipt {
    /// Releases this call's credit reservation. `used` is the part the call spent.
    /// `used` equal to the reservation credits nothing. `used` of 0 credits the charge back.
    /// A failed `settle` leaves the reservation in place.
    pub async fn settle(self, used: u64) {
        let _ = settle(self.caller, self.reserved, used).await;
    }
}

pub async fn collect(caller: Principal, usd: u64, meter: Meter) -> Result<Receipt, SignError> {
    let cost = management_cost(meter)?;
    let hold = cycles::CycleHold::reserve(cost)?;
    charge(caller, usd).await?;
    Ok(Receipt {
        caller,
        reserved: usd,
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
