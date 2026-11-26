//! Charges callers through the credit ledger canister.
//!
//! A paid method first checks the request, which is free if it fails. It then charges once, just
//! before the work the price pays for, and never refunds: a guest that fails after the charge was
//! still run.

use candid::{Nat, Principal};
use ic_cdk::call::Call;
use teevm_ledger_api::{BalanceResult, ChargeRequest, Error as LedgerError, LEDGER_ID_VAR};

use crate::api::Error;

/// The caller of a paid method. The anonymous principal is shared by everyone, so it has no account.
pub fn paying_caller() -> Result<Principal, Error> {
    let caller = ic_cdk::api::msg_caller();
    if caller == Principal::anonymous() {
        return Err(Error::Unauthorized(
            "paid methods need an authenticated caller".to_string(),
        ));
    }
    Ok(caller)
}

/// Charges `amount` picodollars to `account` in one ledger call that checks and debits together.
/// The ledger refuses an account it does not know or whose balance is already below zero, and
/// otherwise takes the whole amount, even if that leaves the balance below zero. An account that
/// never received a grant must cover the whole amount.
pub async fn charge(account: Principal, amount: u128) -> Result<(), Error> {
    let ledger = ledger_id()?;
    let request = ChargeRequest {
        account,
        amount: Nat::from(amount),
    };
    // An unbounded-wait call has no unknown outcome: when it fails, the ledger committed no debit.
    let response = Call::unbounded_wait(ledger, "charge")
        .with_arg(request)
        .await
        .map_err(|error| Error::BillingFailed(format!("the ledger call failed: {error}")))?;
    let result: BalanceResult = response
        .candid()
        .map_err(|error| Error::BillingFailed(format!("the ledger replied with an unexpected type: {error}")))?;
    match result {
        Ok(_) => Ok(()),
        Err(LedgerError::NoAccount) => Err(Error::NoCreditAccount),
        Err(LedgerError::BalanceBelowZero(balance)) => Err(Error::BalanceBelowZero(balance)),
        Err(LedgerError::InsufficientBalance(balance)) => Err(Error::InsufficientCredits(balance)),
        Err(LedgerError::Unauthorized(reason)) => {
            Err(Error::BillingFailed(format!("the ledger refused teeVM: {reason}")))
        }
        Err(LedgerError::InvalidArgument(reason)) => Err(Error::BillingFailed(reason)),
        Err(error @ (LedgerError::NotAccepted(_) | LedgerError::PaymentFailed(_) | LedgerError::NothingToClaim)) => {
            Err(Error::BillingFailed(format!("unexpected ledger error: {error:?}")))
        }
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
