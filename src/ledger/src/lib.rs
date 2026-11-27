//! teeVM's credit ledger: one USD balance per principal, in microcents. Controllers grant credits,
//! and anyone can buy them with USDC or USDT on Ethereum. Only the teeVM canister charges them.

mod ethereum;
mod payments;
mod transaction;

use std::{borrow::Cow, cell::RefCell};

// getrandom backend that always fails: replicated execution must never read OS randomness.
#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

use candid::{Int, Nat, Principal};
use ic_cdk::{query, update};
use ic_cdk_management_canister::{HttpRequestResult, TransformArgs};
use ic_stable_structures::{
    DefaultMemoryImpl, StableBTreeMap, Storable,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
};
use teevm_ledger_api::{
    BalanceResult, ChargeRequest, DepositAddressResult, Error, GrantRequest, POINTLESS_CLAIM_FEE, PaymentConfig,
    PaymentConfigResult, PurchaseResult, ReleaseRunResult, SetPaymentConfigResult, TEEVM_ID_VAR, WithdrawRequest,
    WithdrawResult,
};

type Memory = VirtualMemory<DefaultMemoryImpl>;

const BALANCES_MEMORY: MemoryId = MemoryId::new(0);
// Memories 1 and 2 belong to `payments`. Memory 3 held scan cursors in an earlier build, so it stays
// unused. Memory 4 is run reservations; 8719e40 did not use it, so an upgrade finds it empty.
const ADMITTED_RUNS_MEMORY: MemoryId = MemoryId::new(4);

/// Microcents. Below zero after a charge larger than the balance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Balance(i64);

impl Storable for Balance {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.0.to_be_bytes().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Balance(i64::from_be_bytes(
            bytes.as_ref().try_into().expect("a stored balance is 8 bytes"),
        ))
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 8,
        is_fixed_size: true,
    };
}

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static BALANCES: RefCell<StableBTreeMap<Principal, Balance, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(BALANCES_MEMORY)));

    /// Accounts whose run teeVM has admitted and not yet charged. A new memory id, so an upgrade
    /// from 8719e40, which has no reservations, starts this map empty.
    static ADMITTED_RUNS: RefCell<StableBTreeMap<Principal, AdmittedRun, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(ADMITTED_RUNS_MEMORY)));
}

/// Marker stored for an admitted run. The key is the account.
#[derive(Clone, Copy, Debug)]
struct AdmittedRun;

impl Storable for AdmittedRun {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(vec![0])
    }

    fn into_bytes(self) -> Vec<u8> {
        vec![0]
    }

    fn from_bytes(_bytes: Cow<[u8]>) -> Self {
        AdmittedRun
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 1,
        is_fixed_size: true,
    };
}

fn memory(id: MemoryId) -> Memory {
    MEMORY_MANAGER.with_borrow(|manager| manager.get(id))
}

fn require_controller(action: &str) -> Result<(), Error> {
    if ic_cdk::api::is_controller(&ic_cdk::api::msg_caller()) {
        Ok(())
    } else {
        Err(Error::Unauthorized(format!("only a controller can {action}")))
    }
}

#[update]
fn grant(request: GrantRequest) -> BalanceResult {
    require_controller("grant credits")?;
    credit(request.account, amount(request.amount)?)
}

/// Checks and debits in one message, so concurrent charges for one account cannot all pass the
/// check before any of them debits. Clears a run reservation for the account in that same message,
/// so a claim cannot debit between this charge's check and its debit.
#[update]
fn charge(request: ChargeRequest) -> BalanceResult {
    if Some(ic_cdk::api::msg_caller()) != charger() {
        return Err(Error::Unauthorized(format!(
            "only the canister named by {TEEVM_ID_VAR} can charge"
        )));
    }
    let debited = amount(request.amount)?;
    clear_admitted_run(request.account);
    debit(request.account, debited)
}

/// Debits a run teeVM admitted while the balance was above zero. Takes the whole amount even when
/// another charge has already left the balance below zero. Clears a run reservation in that same
/// message.
#[update]
fn charge_run(request: ChargeRequest) -> BalanceResult {
    if Some(ic_cdk::api::msg_caller()) != charger() {
        return Err(Error::Unauthorized(format!(
            "only the canister named by {TEEVM_ID_VAR} can charge a run"
        )));
    }
    let debited = amount(request.amount)?;
    clear_admitted_run(request.account);
    debit_admitted_run(request.account, debited)
}

fn clear_admitted_run(account: Principal) {
    ADMITTED_RUNS.with_borrow_mut(|runs| {
        runs.remove(&account);
    });
}

/// Records that teeVM has admitted a run for `account`. The balance must be above zero. Until
/// `charge`, `charge_run`, or `release_run`, a claim for this account does not debit and does not
/// read the chain.
#[update]
fn reserve_run(account: Principal) -> BalanceResult {
    if Some(ic_cdk::api::msg_caller()) != charger() {
        return Err(Error::Unauthorized(format!(
            "only the canister named by {TEEVM_ID_VAR} can reserve a run"
        )));
    }
    let balance = stored_balance(account).ok_or(Error::NoAccount)?;
    if balance <= 0 {
        return Err(Error::BalanceBelowZero(balance));
    }
    ADMITTED_RUNS.with_borrow_mut(|runs| {
        runs.insert(account, AdmittedRun);
    });
    Ok(balance)
}

/// Drops a run reservation when the run will not be charged.
#[update]
fn release_run(account: Principal) -> ReleaseRunResult {
    if Some(ic_cdk::api::msg_caller()) != charger() {
        return Err(Error::Unauthorized(format!(
            "only the canister named by {TEEVM_ID_VAR} can release a run"
        )));
    }
    ADMITTED_RUNS.with_borrow_mut(|runs| {
        runs.remove(&account);
    });
    Ok(())
}

pub(crate) fn run_is_admitted(account: Principal) -> bool {
    ADMITTED_RUNS.with_borrow(|runs| runs.contains_key(&account))
}

/// Only the account itself, a controller, and teeVM may read a balance. A run's charge follows the
/// fuel its guest burned, which can depend on the run's private input, so a public balance would
/// leak it.
#[query]
fn balance_of(account: Principal) -> BalanceResult {
    let caller = ic_cdk::api::msg_caller();
    if caller != account && !ic_cdk::api::is_controller(&caller) && Some(caller) != charger() {
        return Err(Error::Unauthorized(
            "only the account, a controller, or teeVM can read a balance".to_string(),
        ));
    }
    stored_balance(account).ok_or(Error::NoAccount)
}

fn stored_balance(account: Principal) -> Option<Int> {
    BALANCES
        .with_borrow(|balances| balances.get(&account))
        .map(|balance| Int::from(balance.0))
}

#[update]
fn set_payment_config(config: PaymentConfig) -> SetPaymentConfigResult {
    require_controller("configure payments")?;
    payments::set_config(config)
}

/// Only a controller may read the payment config. `rpc_url` may contain an API key, so every
/// other caller is refused with `Unauthorized`. The refusal does not include the URL. Reading an
/// empty config, which is how the deployed ledger starts, is the same check and does not migrate
/// stable memory.
#[query]
fn payment_config() -> PaymentConfigResult {
    require_controller("read the payment config")?;
    Ok(payments::config())
}

#[update]
async fn deposit_address() -> DepositAddressResult {
    ethereum::caller_deposit_address().await
}

/// Credits the USDC and USDT the transactions `tx_hashes` sent to the caller's deposit address, once
/// their blocks are finalized, if together they reach the minimum purchase. Each transfer is
/// credited once. If Ethereum payments are not configured, the call returns `NotAccepted` before
/// any debit, for a new or existing account. An existing account pays `POINTLESS_CLAIM_FEE` for a
/// call that credits nothing, even when the balance is zero or negative. A caller with no account
/// is refused with `NoAccount` before any debit or outcall, and no account is created. A credit
/// adds the fee back. An admitted run is refused with `RunAdmitted` before any debit or outcall.
/// Anonymous callers are refused and not charged.
#[update]
async fn claim_deposits(tx_hashes: Vec<String>) -> PurchaseResult {
    ethereum::claim(tx_hashes).await
}

/// Sends USDC or USDT from a deposit address to any Ethereum address. Only a controller may.
#[update]
async fn withdraw(request: WithdrawRequest) -> WithdrawResult {
    require_controller("withdraw")?;
    ethereum::withdraw(request).await
}

#[query(hidden = true)]
fn transform_rpc(args: TransformArgs) -> HttpRequestResult {
    ethereum::transform(args)
}

#[query(hidden = true)]
fn transform_send(args: TransformArgs) -> HttpRequestResult {
    ethereum::transform_send(args)
}

/// Canister environment variables are canister settings, so only a controller can change this.
fn charger() -> Option<Principal> {
    if !ic_cdk::api::env_var_name_exists(TEEVM_ID_VAR) {
        return None;
    }
    Principal::from_text(ic_cdk::api::env_var_value(TEEVM_ID_VAR)).ok()
}

fn amount(amount: Nat) -> Result<i64, Error> {
    i64::try_from(&amount.0)
        .map_err(|_| Error::InvalidArgument(format!("amount {amount} does not fit in a 64-bit balance")))
}

/// The balance `account` would have after receiving `amount`, without storing it.
fn credited_balance(account: Principal, amount: i64) -> Result<i64, Error> {
    if account == Principal::anonymous() {
        return Err(Error::InvalidArgument(
            "the anonymous principal cannot hold credits".to_string(),
        ));
    }
    if amount <= 0 {
        return Err(Error::InvalidArgument("amount must be positive".to_string()));
    }
    let balance = BALANCES
        .with_borrow(|balances| balances.get(&account))
        .map_or(0, |balance| balance.0);
    balance
        .checked_add(amount)
        .ok_or_else(|| Error::InvalidArgument("the balance would not fit in 64 bits".to_string()))
}

fn credit(account: Principal, amount: i64) -> BalanceResult {
    let next = credited_balance(account, amount)?;
    BALANCES.with_borrow_mut(|balances| balances.insert(account, Balance(next)));
    Ok(Int::from(next))
}

const CLAIM_FEE: i64 = {
    assert!(POINTLESS_CLAIM_FEE <= i64::MAX as u64);
    POINTLESS_CLAIM_FEE as i64
};

pub(crate) fn charge_pointless_claim(account: Principal) -> Result<(), Error> {
    if account == Principal::anonymous() {
        return Err(Error::Unauthorized(
            "buying credits needs an authenticated caller".to_string(),
        ));
    }
    BALANCES.with_borrow_mut(|balances| {
        let balance = balances.get(&account).ok_or(Error::NoAccount)?.0;
        let next = balance.checked_sub(CLAIM_FEE).ok_or_else(|| {
            Error::InvalidArgument("the pointless-claim fee would not fit in a 64-bit balance".to_string())
        })?;
        balances.insert(account, Balance(next));
        Ok(())
    })
}

pub(crate) fn credit_and_refund_claim_fee(account: Principal, amount: i64) -> BalanceResult {
    if amount <= 0 {
        return Err(Error::InvalidArgument("amount must be positive".to_string()));
    }
    BALANCES.with_borrow_mut(|balances| {
        let balance = balances.get(&account).ok_or(Error::NoAccount)?.0;
        let next = balance
            .checked_add(amount)
            .and_then(|sum| sum.checked_add(CLAIM_FEE))
            .ok_or_else(|| Error::InvalidArgument("the balance would not fit in 64 bits".to_string()))?;
        balances.insert(account, Balance(next));
        Ok(Int::from(next))
    })
}

/// Takes the whole `amount` from an account whose balance is not below zero. The balance can end
/// below zero by at most `amount`, so an account never owes more than its last charge.
fn debit(account: Principal, amount: i64) -> BalanceResult {
    BALANCES.with_borrow_mut(|balances| {
        let balance = balances.get(&account).ok_or(Error::NoAccount)?.0;
        if balance < 0 {
            return Err(Error::BalanceBelowZero(Int::from(balance)));
        }
        // `balance` is at least 0 and `amount` at most `i64::MAX`, so this cannot overflow.
        let next = balance - amount;
        balances.insert(account, Balance(next));
        Ok(Int::from(next))
    })
}

/// Takes the whole `amount` from a run that was admitted above zero. The balance may already be
/// below zero. The result must fit in an `i64`.
fn debit_admitted_run(account: Principal, amount: i64) -> BalanceResult {
    BALANCES.with_borrow_mut(|balances| {
        let balance = balances.get(&account).ok_or(Error::NoAccount)?.0;
        let next = balance
            .checked_sub(amount)
            .ok_or_else(|| Error::InvalidArgument("the balance would not fit in 64 bits".to_string()))?;
        balances.insert(account, Balance(next));
        Ok(Int::from(next))
    })
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use candid_parser::utils::{CandidSource, service_equal};

    use super::*;

    fn account(tag: u8) -> Principal {
        Principal::self_authenticating([tag])
    }

    fn int(value: i64) -> Int {
        Int::from(value)
    }

    #[test]
    fn candid_interface_matches_did_file() {
        let committed = include_str!("../ledger.did");
        service_equal(CandidSource::Text(committed), CandidSource::Text(&__export_service()))
            .expect("ledger.did is out of date; regenerate it with candid-extractor");
    }

    #[test]
    fn balance_is_eight_big_endian_bytes() {
        for value in [i64::MIN, -1, 0, 1, i64::MAX] {
            let bytes = Balance(value).to_bytes().into_owned();
            assert_eq!(bytes, value.to_be_bytes());
            assert_eq!(Balance::from_bytes(Cow::Owned(bytes)), Balance(value));
        }
    }

    #[test]
    fn amounts_must_fit_in_an_i64() {
        assert_eq!(amount(Nat::from(i64::MAX as u64)), Ok(i64::MAX));
        assert!(matches!(
            amount(Nat::from(i64::MAX as u64 + 1)),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn grants_create_accounts_and_add_up() {
        let alice = account(1);
        assert_eq!(stored_balance(alice), None);
        assert_eq!(credit(alice, 5), Ok(int(5)));
        assert_eq!(credit(alice, 7), Ok(int(12)));
        assert_eq!(stored_balance(alice), Some(int(12)));

        assert!(matches!(credit(alice, 0), Err(Error::InvalidArgument(_))));
        assert!(matches!(
            credit(Principal::anonymous(), 1),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(credit(alice, i64::MAX), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(12)));
        assert_eq!(credit(alice, i64::MAX - 12), Ok(int(i64::MAX)));
        assert!(matches!(credit(alice, 1), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX)));
    }

    #[test]
    fn a_charge_may_overdraw_once_and_then_the_account_is_refused() {
        let bob = account(2);
        assert_eq!(debit(bob, 1), Err(Error::NoAccount));

        credit(bob, 10).unwrap();
        assert_eq!(debit(bob, 4), Ok(int(6)));
        assert_eq!(debit(bob, 100), Ok(int(-94)));
        assert_eq!(debit(bob, 1), Err(Error::BalanceBelowZero(int(-94))));
        assert_eq!(debit(bob, 0), Err(Error::BalanceBelowZero(int(-94))));

        assert_eq!(credit(bob, 94), Ok(int(0)));
        assert_eq!(
            debit(bob, 3),
            Ok(int(-3)),
            "a balance of exactly zero may still be charged"
        );
        assert_eq!(debit(bob, 3), Err(Error::BalanceBelowZero(int(-3))));
    }

    #[test]
    fn an_admitted_run_is_charged_again_below_zero() {
        let bob = account(4);
        assert_eq!(debit_admitted_run(bob, 1), Err(Error::NoAccount));

        credit(bob, 1).unwrap();
        assert_eq!(debit_admitted_run(bob, 5), Ok(int(-4)));
        assert_eq!(debit(bob, 1), Err(Error::BalanceBelowZero(int(-4))));
        assert_eq!(debit_admitted_run(bob, 7), Ok(int(-11)));
        assert!(matches!(
            debit_admitted_run(bob, i64::MAX),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(bob), Some(int(-11)));
    }

    #[test]
    fn the_largest_charge_from_zero_does_not_overflow() {
        let carol = account(3);
        credit(carol, 1).unwrap();
        debit(carol, 1).unwrap();
        assert_eq!(debit(carol, i64::MAX), Ok(int(-i64::MAX)));
    }

    #[test]
    fn a_pointless_claim_fee_does_not_open_an_account_and_can_repeat() {
        let dave = account(4);
        assert_eq!(POINTLESS_CLAIM_FEE, 25_000_000);
        assert_eq!(stored_balance(dave), None);
        assert_eq!(charge_pointless_claim(dave), Err(Error::NoAccount));
        assert_eq!(stored_balance(dave), None);

        assert_eq!(
            charge_pointless_claim(Principal::anonymous()),
            Err(Error::Unauthorized(
                "buying credits needs an authenticated caller".to_string()
            ))
        );
        assert_eq!(stored_balance(Principal::anonymous()), None);

        assert_eq!(credit(dave, CLAIM_FEE), Ok(int(CLAIM_FEE)));
        charge_pointless_claim(dave).unwrap();
        assert_eq!(stored_balance(dave), Some(int(0)));
        charge_pointless_claim(dave).unwrap();
        assert_eq!(stored_balance(dave), Some(int(-CLAIM_FEE)), "a zero balance pays");
        charge_pointless_claim(dave).unwrap();
        assert_eq!(
            stored_balance(dave),
            Some(int(-2 * CLAIM_FEE)),
            "a negative balance pays again"
        );
    }

    #[test]
    fn a_pointless_claim_fee_that_does_not_fit_changes_nothing() {
        let eve = account(5);
        BALANCES.with_borrow_mut(|balances| balances.insert(eve, Balance(i64::MIN)));
        assert!(matches!(charge_pointless_claim(eve), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(eve), Some(int(i64::MIN)));
    }

    #[test]
    fn a_credit_refunds_the_pointless_claim_fee_in_one_write() {
        let frank = account(6);
        credit(frank, CLAIM_FEE).unwrap();
        charge_pointless_claim(frank).unwrap();
        charge_pointless_claim(frank).unwrap();
        assert_eq!(credit_and_refund_claim_fee(frank, 40), Ok(int(40)));
        assert_eq!(stored_balance(frank), Some(int(40)));

        charge_pointless_claim(frank).unwrap();
        BALANCES.with_borrow_mut(|balances| balances.insert(frank, Balance(i64::MAX - 10)));
        assert!(matches!(
            credit_and_refund_claim_fee(frank, i64::MAX - 20),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            stored_balance(frank),
            Some(int(i64::MAX - 10)),
            "overflow leaves the fee"
        );
        assert_eq!(credit_and_refund_claim_fee(account(7), 1), Err(Error::NoAccount));
    }
}
