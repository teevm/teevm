//! Charges callers through the credit ledger canister.
//!
//! A paid method first checks the request, which is free if it fails. `deploy` then charges once,
//! before it validates the module, so an invalid module stays charged. `prepare` and `public_keys`
//! charge once, just before their work. Each of those is one ledger call that checks and debits
//! together. `run` reads the balance again immediately before the guest and, once that balance is
//! at least [`MIN_RUN_BALANCE`], debits the maximum run price only if the ledger has `credit`.
//! After the guest returns it credits back the part of that debit the call did not use. The ledger
//! applies every charge it is asked for, even when the balance is already below zero.
//!
//! A paid call reads the balance once before it starts and continues only when that balance is above
//! zero. That read does not charge. `deploy`, `prepare`, and `public_keys` then call `charge` only
//! after that read. A run calls `charge` only at [`MIN_RUN_BALANCE`] or above, and only before the
//! guest starts.

use candid::{CandidType, Int, Nat, Principal};
use ic_cdk::call::Call;
use teevm_ledger_api::{BalanceResult, ChargeRequest, CreditRequest, Error as LedgerError, LEDGER_ID_VAR};

use crate::api::{Error, MIN_RUN_BALANCE};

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

/// Charges `amount` microcents to `account` now. The ledger applies the debit even when the
/// balance is already below zero.
pub async fn charge(account: Principal, amount: u128) -> Result<(), Error> {
    let request = ChargeRequest {
        account,
        amount: Nat::from(amount),
    };
    call_ledger("charge", request).await.map(drop)
}

/// Adds `amount` microcents to `account`. The ledger does not learn why.
pub async fn credit(account: Principal, amount: u128) -> Result<(), Error> {
    let request = CreditRequest {
        account,
        amount: Nat::from(amount),
    };
    call_ledger("credit", request).await.map(drop)
}

/// The ledger can give credits back. An older ledger still answers `balance_of` and `charge`.
///
/// A non-positive amount is refused and does not change a balance, which is how a ledger that has
/// `credit` is told from one that does not. The call is rejected when the method is missing.
/// Nothing is debited.
pub async fn require_credit(account: Principal) -> Result<(), Error> {
    let ledger = ledger_id()?;
    let request = CreditRequest {
        account,
        amount: Nat::from(0u64),
    };
    let response = Call::unbounded_wait(ledger, "credit")
        .with_arg(request)
        .await
        .map_err(|_| Error::BillingFailed("the ledger cannot credit an account".to_string()))?;
    let result: BalanceResult = response
        .candid()
        .map_err(|error| Error::BillingFailed(format!("the ledger replied with an unexpected type: {error}")))?;
    match result {
        Err(LedgerError::InvalidArgument(_)) => Ok(()),
        Ok(balance) => Err(Error::BillingFailed(format!(
            "a zero credit changed the balance to {balance}"
        ))),
        Err(LedgerError::NoAccount) => Err(Error::NoCreditAccount),
        Err(LedgerError::Unauthorized(reason)) => {
            Err(Error::BillingFailed(format!("the ledger refused teeVM: {reason}")))
        }
        Err(
            error @ (LedgerError::NotAccepted(_)
            | LedgerError::PaymentFailed(_)
            | LedgerError::NothingToClaim
            | LedgerError::PurchaseTooSmall(_)),
        ) => Err(Error::BillingFailed(format!("unexpected ledger error: {error:?}"))),
    }
}

/// Reads the balance again, immediately before the guest. A run starts only at [`MIN_RUN_BALANCE`]
/// or above. A lower positive balance is [`Error::BalanceBelowRunMinimum`]. Zero and below are
/// [`Error::BalanceBelowZero`]. Nothing is charged.
pub async fn require_run_minimum(account: Principal) -> Result<(), Error> {
    let balance = call_ledger("balance_of", account).await?;
    if balance <= 0 {
        return Err(Error::BalanceBelowZero(balance));
    }
    if balance < Int::from(MIN_RUN_BALANCE) {
        return Err(Error::BalanceBelowRunMinimum(balance));
    }
    Ok(())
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
