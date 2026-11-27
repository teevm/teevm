//! Charges callers through the credit ledger canister.
//!
//! A paid method first checks the request, which is free if it fails. `deploy` then charges once,
//! before it validates the module, so an invalid module stays charged. `prepare` and `public_key`
//! charge once, just before their work. Each of those is one ledger call that checks and debits
//! together. `run` asks the ledger for the balance before the guest starts and debits once after
//! it, for the fuel it burned. No charge is refunded.
//!
//! A paid call reads the balance once before it starts and continues only when that balance is above
//! zero. That read does not charge. `deploy`, `prepare`, and `public_key` then call `charge`, which
//! refuses a balance already below zero and otherwise takes the whole amount. A run calls
//! `charge_run` after the guest. That debit takes the whole price even when another charge has
//! already left the balance below zero.

use candid::{CandidType, Int, Nat, Principal};
use ic_cdk::call::Call;
use teevm_ledger_api::{BalanceResult, ChargeRequest, Error as LedgerError, LEDGER_ID_VAR};

use crate::api::Error;

/// The caller of a paid method. The anonymous principal is shared by everyone, so it has no account.
/// Otherwise this reads the ledger balance once and refuses unless it is above zero. The read does
/// not charge.
pub async fn paying_caller() -> Result<Principal, Error> {
    let caller = ic_cdk::api::msg_caller();
    if caller == Principal::anonymous() {
        return Err(Error::Unauthorized(
            "paid methods need an authenticated caller".to_string(),
        ));
    }
    let balance = call_ledger("balance_of", caller).await?;
    if balance <= 0 {
        return Err(Error::BalanceBelowZero(balance));
    }
    Ok(caller)
}

/// Charges `amount` microcents to `account` now, in one ledger call that checks and debits together.
pub async fn charge(account: Principal, amount: u128) -> Result<(), Error> {
    debit(account, amount).await
}

pub struct AdmittedRun(Principal);

pub async fn admit_run(account: Principal) -> Result<AdmittedRun, Error> {
    call_ledger("reserve_run", account).await?;
    Ok(AdmittedRun(account))
}

impl AdmittedRun {
    /// Debits `amount` microcents once, after the guest ran, even if the balance is already below
    /// zero. The ledger clears the reservation in that charge.
    pub async fn debit(self, amount: u128) -> Result<(), Error> {
        let request = ChargeRequest {
            account: self.0,
            amount: Nat::from(amount),
        };
        call_ledger("charge_run", request).await.map(drop)
    }

    /// Drops the ledger reservation when the run will not be charged.
    pub async fn release(self) -> Result<(), Error> {
        release_run(self.0).await
    }
}

async fn release_run(account: Principal) -> Result<(), Error> {
    let ledger = ledger_id()?;
    let response = Call::unbounded_wait(ledger, "release_run")
        .with_arg(account)
        .await
        .map_err(|error| Error::BillingFailed(format!("the ledger call failed: {error}")))?;
    let result: Result<(), LedgerError> = response
        .candid()
        .map_err(|error| Error::BillingFailed(format!("the ledger replied with an unexpected type: {error}")))?;
    result.map_err(|error| Error::BillingFailed(format!("the ledger refused to release the run: {error:?}")))
}

async fn debit(account: Principal, amount: u128) -> Result<(), Error> {
    let request = ChargeRequest {
        account,
        amount: Nat::from(amount),
    };
    call_ledger("charge", request).await.map(drop)
}

/// Calls a ledger method that answers with a balance.
async fn call_ledger(method: &str, arg: impl CandidType) -> Result<Int, Error> {
    let ledger = ledger_id()?;
    // An unbounded-wait call has no unknown outcome: when it fails, the ledger committed no debit.
    let response = Call::unbounded_wait(ledger, method)
        .with_arg(arg)
        .await
        .map_err(|error| Error::BillingFailed(format!("the ledger call failed: {error}")))?;
    let result: BalanceResult = response
        .candid()
        .map_err(|error| Error::BillingFailed(format!("the ledger replied with an unexpected type: {error}")))?;
    match result {
        Ok(balance) => Ok(balance),
        Err(LedgerError::NoAccount) => Err(Error::NoCreditAccount),
        Err(LedgerError::BalanceBelowZero(balance)) => Err(Error::BalanceBelowZero(balance)),
        Err(LedgerError::Unauthorized(reason)) => {
            Err(Error::BillingFailed(format!("the ledger refused teeVM: {reason}")))
        }
        Err(LedgerError::InvalidArgument(reason)) => Err(Error::BillingFailed(reason)),
        Err(
            error @ (LedgerError::NotAccepted(_)
            | LedgerError::PaymentFailed(_)
            | LedgerError::NothingToClaim
            | LedgerError::PurchaseTooSmall(_)
            | LedgerError::RunAdmitted),
        ) => Err(Error::BillingFailed(format!("unexpected ledger error: {error:?}"))),
    }
}

/// Canister environment variables are canister settings, so only a controller can change this.
fn ledger_id() -> Result<Principal, Error> {
    if !ic_cdk::api::env_var_name_exists(LEDGER_ID_VAR) {
        return Err(Error::BillingFailed(format!("{LEDGER_ID_VAR} is not set")));
    }
    Principal::from_text(ic_cdk::api::env_var_value(LEDGER_ID_VAR))
        .map_err(|error| Error::BillingFailed(format!("{LEDGER_ID_VAR} is not a principal: {error}")))
}
