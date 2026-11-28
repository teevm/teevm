//! Charges callers through the credit ledger canister.
//!
//! A paid method first checks the request, which is free if it fails. `deploy` then charges once,
//! before it validates the module, so an invalid module stays charged. `prepare` and `public_keys`
//! charge once, just before their work. Each of those is one ledger `charge`, which applies even
//! when the result is below zero. `run` reads the balance before it loads the module and continues
//! only when that balance covers the reservation. It then debits the maximum run price with
//! `charge_covered`, only if the ledger has `credit` and the balance after that debit would be zero
//! or above. A negative result is refused, nothing is debited, and the guest does not start. After
//! the guest returns, `run` credits back the part of that debit the call did not use.
//!
//! A paid call reads the balance once before it starts and continues only when that balance is above
//! zero. That read does not charge. `deploy`, `prepare`, and `public_keys` then call `charge` only
//! after that read. A run calls `charge_covered` for the reservation only before the guest starts.

use candid::{CandidType, Int, Nat, Principal};
use ic_cdk::call::Call;
use teevm_ledger_api::{BalanceResult, ChargeRequest, CreditRequest, Error as LedgerError, LEDGER_ID_VAR};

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

/// Charges `amount` microcents to `account` now. The ledger applies the debit even when the
/// balance is already below zero.
pub async fn charge(account: Principal, amount: u128) -> Result<(), Error> {
    let request = ChargeRequest {
        account,
        amount: Nat::from(amount),
    };
    call_ledger("charge", request).await.map(drop)
}

/// The balance covers `amount`. Nothing is debited. A short or negative balance is the same
/// refusal as [`charge_covered`]: [`Error::BillingFailed`] and the caller is not charged.
pub async fn require_covered(account: Principal, amount: u128) -> Result<(), Error> {
    let needed = i64::try_from(amount)
        .map_err(|_| Error::BillingFailed("the run price does not fit in a 64-bit balance".to_string()))?;
    let balance = call_ledger("balance_of", account).await?;
    if balance < Int::from(needed) {
        return Err(Error::BillingFailed("the balance would be below zero".to_string()));
    }
    Ok(())
}

/// Charges `amount` microcents only when the balance after it is zero or above. A negative result
/// is [`Error::BillingFailed`], and the ledger leaves the balance unchanged.
pub async fn charge_covered(account: Principal, amount: u128) -> Result<(), Error> {
    let request = ChargeRequest {
        account,
        amount: Nat::from(amount),
    };
    call_ledger("charge_covered", request).await.map(drop)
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
