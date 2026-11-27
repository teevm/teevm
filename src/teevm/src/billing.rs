//! Charges callers through the credit ledger canister.
//!
//! A paid method first checks the request, which is free if it fails. `deploy` then charges once,
//! before it validates the module, so an invalid module stays charged. `prepare` and `public_key`
//! charge once, just before their work. Each of those is one ledger call that checks and debits
//! together. `run` asks the ledger for the balance before the guest starts and debits once after
//! it, for the fuel it burned. No charge is refunded.
//!
//! A paid call reads the balance once before it starts and continues only when that balance is above
//! zero. That read does not charge. The later `charge` still debits, refuses a balance already below
//! zero, and otherwise takes the whole amount, even if that leaves the balance below zero. A run's
//! debit must not be refused that way after the work is done, so while a run waits between its check
//! and its debit, every other paid call from the same caller is refused. One-step charges may
//! overlap each other.

use std::{cell::RefCell, collections::BTreeMap};

use candid::{CandidType, Int, Nat, Principal};
use ic_cdk::call::Call;
use teevm_ledger_api::{BalanceResult, ChargeRequest, Error as LedgerError, LEDGER_ID_VAR};

use crate::api::Error;

#[derive(Clone, Copy)]
enum InFlight {
    /// One-step charges.
    Charges(u32),
    /// A run between its balance check and its debit.
    Run,
}

thread_local! {
    static IN_FLIGHT: RefCell<BTreeMap<Principal, InFlight>> = const { RefCell::new(BTreeMap::new()) };
}

/// Marks a paid call as waiting on the ledger until dropped. A call that traps in a callback is
/// dropped too, during cleanup.
struct InFlightGuard {
    account: Principal,
}

impl InFlightGuard {
    fn charge(account: Principal) -> Result<Self, Error> {
        IN_FLIGHT.with_borrow_mut(|calls| {
            let charges = match calls.get(&account) {
                Some(InFlight::Run) => return Err(Error::PaidCallInProgress),
                Some(InFlight::Charges(charges)) => charges + 1,
                None => 1,
            };
            calls.insert(account, InFlight::Charges(charges));
            Ok(())
        })?;
        Ok(Self { account })
    }

    fn run(account: Principal) -> Result<Self, Error> {
        IN_FLIGHT.with_borrow_mut(|calls| match calls.get(&account) {
            Some(InFlight::Run | InFlight::Charges(_)) => Err(Error::PaidCallInProgress),
            None => {
                calls.insert(account, InFlight::Run);
                Ok(())
            }
        })?;
        Ok(Self { account })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        IN_FLIGHT.with_borrow_mut(|calls| match calls.get(&self.account).copied() {
            Some(InFlight::Charges(charges)) if charges > 1 => {
                calls.insert(self.account, InFlight::Charges(charges - 1));
            }
            Some(InFlight::Charges(_) | InFlight::Run) | None => {
                calls.remove(&self.account);
            }
        });
    }
}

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
    let _in_flight = InFlightGuard::charge(account)?;
    debit(account, amount).await
}

/// A run the ledger may charge: its caller has an account whose balance is not below zero. Until it
/// is debited or dropped, the caller's other paid calls are refused.
pub struct AdmittedRun(InFlightGuard);

/// Checks, before the guest starts, that the ledger may charge `account` for a run, and reserves
/// that account on the ledger so a claim cannot debit it before the charge.
pub async fn admit_run(account: Principal) -> Result<AdmittedRun, Error> {
    let in_flight = InFlightGuard::run(account)?;
    // `reserve_run` refuses a balance that is not above zero and records the reservation in that
    // same ledger message.
    call_ledger("reserve_run", account).await?;
    Ok(AdmittedRun(in_flight))
}

impl AdmittedRun {
    /// Debits `amount` microcents once, after the guest ran. The ledger clears the reservation in
    /// that charge.
    pub async fn debit(self, amount: u128) -> Result<(), Error> {
        let guard = self.0;
        let result = debit(guard.account, amount).await;
        drop(guard);
        result
    }

    /// Drops the ledger reservation when the run will not be charged.
    pub async fn release(self) -> Result<(), Error> {
        let guard = self.0;
        let result = release_run(guard.account).await;
        drop(guard);
        result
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

#[cfg(test)]
mod tests {
    use super::*;

    fn in_flight(account: Principal) -> Option<&'static str> {
        IN_FLIGHT.with_borrow(|calls| match calls.get(&account) {
            Some(InFlight::Charges(_)) => Some("charges"),
            Some(InFlight::Run) => Some("run"),
            None => None,
        })
    }

    #[test]
    fn a_run_excludes_every_other_paid_call_from_its_caller() {
        let (alice, bob) = (Principal::self_authenticating([1]), Principal::self_authenticating([2]));

        let first = InFlightGuard::charge(alice).unwrap();
        let second = InFlightGuard::charge(alice).unwrap();
        assert!(matches!(InFlightGuard::run(alice), Err(Error::PaidCallInProgress)));
        drop(first);
        assert!(matches!(InFlightGuard::run(alice), Err(Error::PaidCallInProgress)));
        drop(second);
        assert_eq!(in_flight(alice), None);

        let run = InFlightGuard::run(alice).unwrap();
        assert!(matches!(InFlightGuard::run(alice), Err(Error::PaidCallInProgress)));
        assert!(matches!(InFlightGuard::charge(alice), Err(Error::PaidCallInProgress)));
        assert_eq!(in_flight(alice), Some("run"));
        let other = InFlightGuard::run(bob).unwrap();
        drop(run);
        assert_eq!(in_flight(alice), None);
        assert_eq!(in_flight(bob), Some("run"));
        drop(other);
        InFlightGuard::charge(alice).unwrap();
    }
}
