//! Charges callers through the credit ledger canister.
//!
//! A paid method first checks the request, which is free if it fails. `deploy` charges before it
//! validates the module, so an invalid module stays charged. `run` does not read the balance, and
//! it charges before the module is compiled. `charge` is refused when the balance after it would
//! be below zero, and nothing is written. After the guest returns, `run` credits back the unused
//! part.
//!
//! `deploy`, `prepare`, and `public_keys` read the balance once and continue only when it is above
//! zero. That read does not charge.

use candid::{CandidType, Int, Nat, Principal};
use ic_cdk::call::Call;
use teevm_ledger_api::{BalanceResult, ChargeRequest, CreditRequest, Error as LedgerError, LEDGER_ID_VAR};

use crate::api::Error;

/// The caller of a paid method. The anonymous principal is shared by everyone, so it has no account.
/// This does not read a balance.
pub fn caller() -> Result<Principal, Error> {
    let caller = ic_cdk::api::msg_caller();
    if caller == Principal::anonymous() {
        return Err(Error::Unauthorized(
            "paid methods need an authenticated caller".to_string(),
        ));
    }
    Ok(caller)
}

/// [`caller`], then one balance read. The call continues only when that balance is above zero.
/// The read does not charge.
pub async fn paying_caller() -> Result<Principal, Error> {
    let caller = caller()?;
    let balance = call_ledger("balance_of", caller).await?;
    if balance <= 0 {
        return Err(Error::BalanceBelowZero(balance));
    }
    Ok(caller)
}

/// Charges `amount` microcents to `account` now. The ledger takes the debit only when the balance
/// after it is zero or above. A negative result is [`Error::BillingFailed`], and the balance is
/// unchanged.
pub async fn charge(account: Principal, amount: u128) -> Result<(), Error> {
    let request = ChargeRequest {
        account,
        amount: Nat::from(amount),
    };
    call_ledger("charge", request).await.map(drop)
}

/// Returns `amount` microcents of an unused run reservation to `account`. The ledger does not learn why.
pub async fn credit_unused(account: Principal, amount: u128) -> Result<(), Error> {
    let request = CreditRequest {
        account,
        amount: Nat::from(amount),
    };
    call_ledger("credit_unused", request).await.map(drop)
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
        Err(LedgerError::Unauthorized(reason)) => {
            Err(Error::BillingFailed(format!("the ledger refused teeVM: {reason}")))
        }
        Err(LedgerError::InvalidArgument(reason)) => Err(Error::BillingFailed(reason)),
        Err(
            error @ (LedgerError::NotAccepted(_)
            | LedgerError::PaymentFailed(_)
            | LedgerError::NothingToClaim
            | LedgerError::PurchaseTooSmall(_)),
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
