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
    BalanceResult, ChargeRequest, CreditRequest, DepositAddressResult, Error, GrantRequest, POINTLESS_CLAIM_FEE,
    PaymentConfig, PaymentConfigResult, PurchaseResult, SetPaymentConfigResult, TEEVM_ID_VAR, WithdrawRequest,
    WithdrawResult,
};

type Memory = VirtualMemory<DefaultMemoryImpl>;

const BALANCES_MEMORY: MemoryId = MemoryId::new(0);
// Memories 1 and 2 belong to `payments`. Memories 3 and 4 are unused. An upgrade does not read them.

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
    credit_account(request.account, amount(request.amount)?)
}

/// Applies `amount` in one message, even when the balance is already below zero.
#[update]
fn charge(request: ChargeRequest) -> BalanceResult {
    if Some(ic_cdk::api::msg_caller()) != charger() {
        return Err(Error::Unauthorized(format!(
            "only the canister named by {TEEVM_ID_VAR} can charge"
        )));
    }
    debit(request.account, amount(request.amount)?)
}

/// Takes `amount` only when the balance after it is zero or above. A negative result is refused
/// and the balance is left as it was. Only teeVM may.
#[update]
fn charge_covered(request: ChargeRequest) -> BalanceResult {
    if Some(ic_cdk::api::msg_caller()) != charger() {
        return Err(Error::Unauthorized(format!(
            "only the canister named by {TEEVM_ID_VAR} can charge"
        )));
    }
    debit_covered(request.account, amount(request.amount)?)
}

/// Adds `amount` to an existing account. Only teeVM may. The amount must be positive, and the
/// balance after it must fit in an `i64`.
#[update]
fn credit(request: CreditRequest) -> BalanceResult {
    if Some(ic_cdk::api::msg_caller()) != charger() {
        return Err(Error::Unauthorized(format!(
            "only the canister named by {TEEVM_ID_VAR} can credit"
        )));
    }
    credit_existing(request.account, amount(request.amount)?)
}

/// Only the account itself, a controller, and teeVM may read a balance. A charge can depend on
/// private work, so a public balance would leak it.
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
/// adds the fee back. Anonymous callers are refused and not charged.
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

fn credit_account(account: Principal, amount: i64) -> BalanceResult {
    let next = credited_balance(account, amount)?;
    BALANCES.with_borrow_mut(|balances| balances.insert(account, Balance(next)));
    Ok(Int::from(next))
}

/// Adds `amount` to an account that already exists.
pub(crate) fn credit_existing(account: Principal, amount: i64) -> BalanceResult {
    if amount <= 0 {
        return Err(Error::InvalidArgument("amount must be positive".to_string()));
    }
    BALANCES.with_borrow_mut(|balances| {
        let balance = balances.get(&account).ok_or(Error::NoAccount)?.0;
        let next = balance
            .checked_add(amount)
            .ok_or_else(|| Error::InvalidArgument("the balance would not fit in 64 bits".to_string()))?;
        balances.insert(account, Balance(next));
        Ok(Int::from(next))
    })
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

/// Takes the whole `amount`. The balance may already be below zero. The result must fit in an `i64`.
fn debit(account: Principal, amount: i64) -> BalanceResult {
    BALANCES.with_borrow_mut(|balances| {
        let balance = balances.get(&account).ok_or(Error::NoAccount)?.0;
        let next = balance
            .checked_sub(amount)
            .ok_or_else(|| Error::InvalidArgument("the balance would not fit in 64 bits".to_string()))?;
        balances.insert(account, Balance(next));
        Ok(Int::from(next))
    })
}

/// Takes `amount` only when the balance after it is zero or above. A negative result, a
/// non-positive amount, or a result that does not fit in an `i64` changes nothing.
fn debit_covered(account: Principal, amount: i64) -> BalanceResult {
    if amount <= 0 {
        return Err(Error::InvalidArgument("amount must be positive".to_string()));
    }
    BALANCES.with_borrow_mut(|balances| {
        let balance = balances.get(&account).ok_or(Error::NoAccount)?.0;
        let next = balance
            .checked_sub(amount)
            .ok_or_else(|| Error::InvalidArgument("the balance would not fit in 64 bits".to_string()))?;
        if next < 0 {
            return Err(Error::InvalidArgument("the balance would be below zero".to_string()));
        }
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
        assert_eq!(credit_account(alice, 5), Ok(int(5)));
        assert_eq!(credit_account(alice, 7), Ok(int(12)));
        assert_eq!(stored_balance(alice), Some(int(12)));

        assert!(matches!(credit_account(alice, 0), Err(Error::InvalidArgument(_))));
        assert!(matches!(
            credit_account(Principal::anonymous(), 1),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            credit_account(alice, i64::MAX),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(12)));
        assert_eq!(credit_account(alice, i64::MAX - 12), Ok(int(i64::MAX)));
        assert!(matches!(credit_account(alice, 1), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX)));
    }

    #[test]
    fn an_existing_account_can_be_credited_and_a_missing_one_cannot() {
        let alice = account(8);
        assert_eq!(credit_existing(alice, 1), Err(Error::NoAccount));
        assert_eq!(stored_balance(alice), None);
        credit_account(alice, 4).unwrap();
        assert_eq!(credit_existing(alice, 6), Ok(int(10)));
        assert!(matches!(credit_existing(alice, 0), Err(Error::InvalidArgument(_))));
        assert!(matches!(credit_existing(alice, -1), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(10)));
        assert!(matches!(
            credit_existing(alice, i64::MAX),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(10)));
    }

    #[test]
    fn a_charge_is_applied_even_when_the_balance_is_below_zero() {
        let bob = account(2);
        assert_eq!(debit(bob, 1), Err(Error::NoAccount));

        credit_account(bob, 10).unwrap();
        assert_eq!(debit(bob, 4), Ok(int(6)));
        assert_eq!(debit(bob, 100), Ok(int(-94)));
        assert_eq!(debit(bob, 1), Ok(int(-95)));
        assert_eq!(debit(bob, 0), Ok(int(-95)));

        assert_eq!(credit_account(bob, 95), Ok(int(0)));
        assert_eq!(debit(bob, 3), Ok(int(-3)));
        assert_eq!(debit(bob, 3), Ok(int(-6)));
        assert!(matches!(debit(bob, i64::MAX), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(bob), Some(int(-6)));
    }

    #[test]
    fn a_covered_charge_stops_at_zero() {
        let bob = account(7);
        assert_eq!(debit_covered(bob, 1), Err(Error::NoAccount));
        assert!(matches!(debit_covered(bob, 0), Err(Error::InvalidArgument(_))));
        assert!(matches!(debit_covered(bob, -1), Err(Error::InvalidArgument(_))));

        credit_account(bob, 10).unwrap();
        assert_eq!(debit_covered(bob, 4), Ok(int(6)));
        assert_eq!(debit_covered(bob, 6), Ok(int(0)));
        assert_eq!(
            debit_covered(bob, 1),
            Err(Error::InvalidArgument("the balance would be below zero".to_string()))
        );
        assert_eq!(stored_balance(bob), Some(int(0)), "a refused charge writes nothing");

        assert_eq!(debit(bob, 3), Ok(int(-3)));
        assert!(matches!(debit_covered(bob, 1), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(bob), Some(int(-3)));
    }

    #[test]
    fn the_largest_charge_from_zero_does_not_overflow() {
        let carol = account(3);
        credit_account(carol, 1).unwrap();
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

        assert_eq!(credit_account(dave, CLAIM_FEE), Ok(int(CLAIM_FEE)));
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
        credit_account(frank, CLAIM_FEE).unwrap();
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
