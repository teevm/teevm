//! teeVM's credit ledger: one USD balance per principal, in microcents. Controllers and the
//! granters they assign add credits, and anyone can buy them with ICP, BTC, ETH, USDC, or USDT.
//! Only the teeVM canister charges them.

mod bitcoin;
mod ethereum;
mod icp;
mod payments;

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
    BalanceResult, BuyWithIcpRequest, ChargeRequest, ClaimEthRequest, DepositAddressResult, Error, GrantRequest,
    PaymentConfig, PurchaseResult, Rate, SetGrantersResult, SetPaymentConfigResult, SetRatesResult, TEEVM_ID_VAR,
};

type Memory = VirtualMemory<DefaultMemoryImpl>;

const BALANCES_MEMORY: MemoryId = MemoryId::new(0);
const GRANTERS_MEMORY: MemoryId = MemoryId::new(1);
// Memories 2 and 3 belong to `payments`.
const GRANTED_MEMORY: MemoryId = MemoryId::new(4);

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

    /// An account exists once it has received a grant or bought credits, and is never removed.
    static BALANCES: RefCell<StableBTreeMap<Principal, Balance, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(BALANCES_MEMORY)));

    /// Used as a set: the identities, besides controllers, that may grant credits.
    static GRANTERS: RefCell<StableBTreeMap<Principal, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(GRANTERS_MEMORY)));

    /// Used as a set: accounts that have received a grant. Only they may be charged below zero,
    /// because anyone can open an account by buying a few microcents of credit.
    static GRANTED: RefCell<StableBTreeMap<Principal, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(GRANTED_MEMORY)));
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
    let caller = ic_cdk::api::msg_caller();
    if !ic_cdk::api::is_controller(&caller) && !is_granter(&caller) {
        return Err(Error::Unauthorized(
            "only a controller or a granter can grant credits".to_string(),
        ));
    }
    grant_credits(request.account, amount(request.amount)?)
}

fn grant_credits(account: Principal, amount: i64) -> BalanceResult {
    let balance = credit(account, amount)?;
    GRANTED.with_borrow_mut(|granted| granted.insert(account, ()));
    Ok(balance)
}

/// Checks and debits in one message, so concurrent charges for one account cannot all pass the
/// check before any of them debits.
#[update]
fn charge(request: ChargeRequest) -> BalanceResult {
    if Some(ic_cdk::api::msg_caller()) != charger() {
        return Err(Error::Unauthorized(format!(
            "only the canister named by {TEEVM_ID_VAR} can charge"
        )));
    }
    debit(request.account, amount(request.amount)?)
}

#[query]
fn balance_of(account: Principal) -> Option<Int> {
    BALANCES
        .with_borrow(|balances| balances.get(&account))
        .map(|balance| Int::from(balance.0))
}

/// Replaces the granters.
#[update]
fn set_granters(granters: Vec<Principal>) -> SetGrantersResult {
    require_controller("set granters")?;
    if granters.contains(&Principal::anonymous()) {
        return Err(Error::InvalidArgument(
            "the anonymous principal cannot be a granter".to_string(),
        ));
    }
    GRANTERS.with_borrow_mut(|stored| {
        stored.clear_new();
        for granter in granters {
            stored.insert(granter, ());
        }
    });
    Ok(())
}

#[query]
fn granters() -> Vec<Principal> {
    GRANTERS.with_borrow(|granters| granters.keys().collect())
}

#[update]
fn set_payment_config(config: PaymentConfig) -> SetPaymentConfigResult {
    require_controller("configure payments")?;
    payments::set_config(config)
}

#[query]
fn payment_config() -> PaymentConfig {
    payments::config()
}

/// Replaces every rate. An asset left out cannot be bought.
#[update]
fn set_rates(rates: Vec<Rate>) -> SetRatesResult {
    require_controller("set rates")?;
    payments::set_rates(rates)
}

#[query]
fn rates() -> Vec<Rate> {
    payments::rates()
}

#[update]
async fn buy_with_icp(request: BuyWithIcpRequest) -> PurchaseResult {
    icp::buy(request.amount).await
}

#[update]
async fn btc_deposit_address() -> DepositAddressResult {
    bitcoin::caller_deposit_address().await
}

#[update]
async fn claim_btc() -> PurchaseResult {
    bitcoin::claim().await
}

#[update]
async fn eth_deposit_address() -> DepositAddressResult {
    ethereum::caller_deposit_address().await
}

#[update]
async fn claim_eth(request: ClaimEthRequest) -> PurchaseResult {
    ethereum::claim(request.tx_hash).await
}

#[query(hidden = true)]
fn transform_rpc(args: TransformArgs) -> HttpRequestResult {
    ethereum::transform(args)
}

fn is_granter(principal: &Principal) -> bool {
    GRANTERS.with_borrow(|granters| granters.contains_key(principal))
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

/// Takes the whole `amount` from an account whose balance is not below zero. The balance can end
/// below zero by at most `amount`, so an account never owes more than its last charge. Only an
/// account that received a grant may end below zero; one that only bought credits must cover the
/// whole amount.
fn debit(account: Principal, amount: i64) -> BalanceResult {
    let granted = GRANTED.with_borrow(|granted| granted.contains_key(&account));
    BALANCES.with_borrow_mut(|balances| {
        let balance = balances.get(&account).ok_or(Error::NoAccount)?.0;
        if balance < 0 {
            return Err(Error::BalanceBelowZero(Int::from(balance)));
        }
        if !granted && balance < amount {
            return Err(Error::InsufficientBalance(Int::from(balance)));
        }
        // `balance` is at least 0 and `amount` at most `i64::MAX`, so this cannot overflow.
        let next = balance - amount;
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
        assert_eq!(balance_of(alice), None);
        assert_eq!(credit(alice, 5), Ok(int(5)));
        assert_eq!(credit(alice, 7), Ok(int(12)));
        assert_eq!(balance_of(alice), Some(int(12)));

        assert!(matches!(credit(alice, 0), Err(Error::InvalidArgument(_))));
        assert!(matches!(
            credit(Principal::anonymous(), 1),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(credit(alice, i64::MAX), Err(Error::InvalidArgument(_))));
        assert_eq!(balance_of(alice), Some(int(12)));
        assert_eq!(credit(alice, i64::MAX - 12), Ok(int(i64::MAX)));
        assert!(matches!(credit(alice, 1), Err(Error::InvalidArgument(_))));
        assert_eq!(balance_of(alice), Some(int(i64::MAX)));
    }

    #[test]
    fn a_charge_may_overdraw_once_and_then_the_account_is_refused() {
        let bob = account(2);
        assert_eq!(debit(bob, 1), Err(Error::NoAccount));

        grant_credits(bob, 10).unwrap();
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
    fn an_account_that_only_bought_credits_cannot_overdraw() {
        let dave = account(4);
        credit(dave, 10).unwrap();
        assert_eq!(debit(dave, 11), Err(Error::InsufficientBalance(int(10))));
        assert_eq!(debit(dave, 10), Ok(int(0)));
        assert_eq!(debit(dave, 1), Err(Error::InsufficientBalance(int(0))));
        assert_eq!(balance_of(dave), Some(int(0)));

        grant_credits(dave, 1).unwrap();
        assert_eq!(debit(dave, 5), Ok(int(-4)), "a grant extends the overdraft");
    }

    #[test]
    fn the_largest_charge_from_zero_does_not_overflow() {
        let carol = account(3);
        grant_credits(carol, 1).unwrap();
        debit(carol, 1).unwrap();
        assert_eq!(debit(carol, i64::MAX), Ok(int(-i64::MAX)));
    }
}
