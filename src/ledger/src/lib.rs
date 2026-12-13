//! teeVM's credit ledger: one USD balance per principal, in microcents. Controllers grant credits,
//! and anyone can buy them with USDC or USDT on Ethereum.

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
    BalanceResult, ChargeRequest, ChargerSetResult, CreditRequest, DepositAddressResult, Error, GrantRequest,
    POINTLESS_CLAIM_FEE, PaymentConfig, PaymentConfigResult, PurchaseResult, SetPaymentConfigResult, TEEVM_ID_VAR,
    WithdrawRequest, WithdrawResult,
};

type Memory = VirtualMemory<DefaultMemoryImpl>;

const BALANCES_MEMORY: MemoryId = MemoryId::new(0);
// 3 held scanned accounts. 4 held admitted runs. Both can still be populated after upgrade.
const CHARGERS_MEMORY: MemoryId = MemoryId::new(5);
const REMAINDERS_MEMORY: MemoryId = MemoryId::new(6);
// Memories 1 and 2 belong to `payments`.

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Remainder(i64);

impl Storable for Remainder {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.0.to_be_bytes().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Remainder(i64::from_be_bytes(
            bytes.as_ref().try_into().expect("a stored remainder is 8 bytes"),
        ))
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 8,
        is_fixed_size: true,
    };
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RefundKey {
    charger: Principal,
    account: Principal,
}

impl Storable for RefundKey {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        let charger = self.charger.as_slice();
        let account = self.account.as_slice();
        let mut bytes = Vec::with_capacity(2 + charger.len() + account.len());
        bytes.push(u8::try_from(charger.len()).expect("a principal length fits in one byte"));
        bytes.extend_from_slice(charger);
        bytes.push(u8::try_from(account.len()).expect("a principal length fits in one byte"));
        bytes.extend_from_slice(account);
        Cow::Owned(bytes)
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let bytes = bytes.as_ref();
        let charger_len = usize::from(*bytes.first().expect("a refund key starts with a length"));
        let account_len_at = 1 + charger_len;
        let account_len = usize::from(*bytes.get(account_len_at).expect("a refund key has an account length"));
        let account_start = account_len_at + 1;
        let account_end = account_start + account_len;
        assert_eq!(
            bytes.len(),
            account_end,
            "a refund key's length does not match its prefixes"
        );
        Self {
            charger: Principal::from_slice(&bytes[1..account_len_at]),
            account: Principal::from_slice(&bytes[account_start..account_end]),
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 60,
        is_fixed_size: false,
    };
}

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static BALANCES: RefCell<StableBTreeMap<Principal, Balance, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(BALANCES_MEMORY)));

    static CHARGERS: RefCell<StableBTreeMap<Principal, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(CHARGERS_MEMORY)));

    static REMAINDERS: RefCell<StableBTreeMap<RefundKey, Remainder, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(REMAINDERS_MEMORY)));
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

/// Takes a positive `amount` only when the balance after it is zero or above. A zero amount or a
/// negative result is refused and nothing is written. teeVM may call this, and so may a canister
/// in the authorized set. A successful debit increases that caller's refundable remainder.
#[update]
fn charge(request: ChargeRequest) -> BalanceResult {
    let charger = require_charger("charge")?;
    debit(charger, request.account, amount(request.amount)?)
}

/// Returns `amount` of the caller's refundable remainder for an existing account. The amount must
/// be positive and no larger than that remainder, and the balance after it must fit in an `i64`.
/// Otherwise nothing is written. An authorized charger may call this. A caller who is not
/// authorized may call it only for an account where that caller still has a remainder, and only up
/// to that remainder. A caller with no remainder is refused.
#[update]
fn credit_unused(request: CreditRequest) -> BalanceResult {
    let caller = ic_cdk::api::msg_caller();
    if is_charger(caller) {
        return credit_unused_from(caller, request.account, amount(request.amount)?);
    }
    // Revocation removes the right to charge. A remainder already recorded is still refundable.
    let remainder = remainder_of(caller, request.account);
    if remainder <= 0 {
        return Err(Error::Unauthorized(
            "only an authorized charger can credit_unused".to_string(),
        ));
    }
    let amount = amount(request.amount)?;
    if amount > remainder {
        return Err(Error::InvalidArgument(
            "the credit would exceed the refundable remainder".to_string(),
        ));
    }
    credit_unused_from(caller, request.account, amount)
}

/// Records a canister principal as a charger. Only a controller may. The same principal again
/// leaves the set unchanged.
#[update]
fn authorize_charger(charger: Principal) -> ChargerSetResult {
    require_controller("authorize a charger")?;
    if !is_canister_principal(charger) {
        return Err(Error::InvalidArgument(
            "a charger must be a canister principal".to_string(),
        ));
    }
    CHARGERS.with_borrow_mut(|chargers| {
        chargers.insert(charger, ());
    });
    Ok(())
}

/// Removes a principal from the charger set. Only a controller may. A principal that is absent
/// leaves the set unchanged. Remainders stay with that principal.
#[update]
fn revoke_charger(charger: Principal) -> ChargerSetResult {
    require_controller("revoke a charger")?;
    CHARGERS.with_borrow_mut(|chargers| {
        chargers.remove(&charger);
    });
    Ok(())
}

/// Only the account itself, a controller, and the teeVM canister named by [`TEEVM_ID_VAR`] may
/// read a balance. A charge can depend on private work, so a public balance would leak it.
#[query]
fn balance_of(account: Principal) -> BalanceResult {
    let caller = ic_cdk::api::msg_caller();
    if caller != account && !ic_cdk::api::is_controller(&caller) && Some(caller) != teevm_charger() {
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
fn teevm_charger() -> Option<Principal> {
    if !ic_cdk::api::env_var_name_exists(TEEVM_ID_VAR) {
        return None;
    }
    Principal::from_text(ic_cdk::api::env_var_value(TEEVM_ID_VAR)).ok()
}

fn is_charger(caller: Principal) -> bool {
    Some(caller) == teevm_charger() || CHARGERS.with_borrow(|chargers| chargers.contains_key(&caller))
}

fn require_charger(action: &str) -> Result<Principal, Error> {
    let caller = ic_cdk::api::msg_caller();
    if is_charger(caller) {
        Ok(caller)
    } else {
        Err(Error::Unauthorized(format!("only an authorized charger can {action}")))
    }
}

/// Opaque principals are the ids the IC assigns to canisters.
fn is_canister_principal(principal: Principal) -> bool {
    const SELF_AUTHENTICATING_TAG: u8 = 0x02;
    const DERIVED_TAG: u8 = 0x03;
    const RESERVED_TAG: u8 = 0x7f;

    if principal == Principal::management_canister() || principal == Principal::anonymous() {
        return false;
    }
    let bytes = principal.as_slice();
    match bytes.last() {
        Some(&SELF_AUTHENTICATING_TAG) | Some(&DERIVED_TAG) if bytes.len() == 29 => false,
        Some(&RESERVED_TAG) => false,
        _ => true,
    }
}

fn remainder_of(charger: Principal, account: Principal) -> i64 {
    let key = RefundKey { charger, account };
    REMAINDERS.with_borrow(|remainders| remainders.get(&key).map(|remainder| remainder.0).unwrap_or(0))
}

fn store_remainder(charger: Principal, account: Principal, remainder: i64) {
    let key = RefundKey { charger, account };
    REMAINDERS.with_borrow_mut(|remainders| {
        if remainder == 0 {
            remainders.remove(&key);
        } else {
            remainders.insert(key, Remainder(remainder));
        }
    });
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

fn credit_unused_from(charger: Principal, account: Principal, amount: i64) -> BalanceResult {
    if amount <= 0 {
        return Err(Error::InvalidArgument("amount must be positive".to_string()));
    }
    if BALANCES.with_borrow(|balances| balances.get(&account)).is_none() {
        return Err(Error::NoAccount);
    }
    let remainder = remainder_of(charger, account);
    if amount > remainder {
        return Err(Error::InvalidArgument(
            "the credit would exceed the refundable remainder".to_string(),
        ));
    }
    let credited = credit_existing(account, amount)?;
    store_remainder(charger, account, remainder - amount);
    Ok(credited)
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

fn debit(charger: Principal, account: Principal, amount: i64) -> BalanceResult {
    if amount <= 0 {
        return Err(Error::InvalidArgument("amount must be positive".to_string()));
    }
    let next = {
        let balance = BALANCES
            .with_borrow(|balances| balances.get(&account))
            .ok_or(Error::NoAccount)?
            .0;
        let next = balance
            .checked_sub(amount)
            .ok_or_else(|| Error::InvalidArgument("the balance would not fit in 64 bits".to_string()))?;
        if next < 0 {
            return Err(Error::InvalidArgument("the balance would be below zero".to_string()));
        }
        next
    };
    let next_remainder = remainder_of(charger, account)
        .checked_add(amount)
        .ok_or_else(|| Error::InvalidArgument("the refundable remainder would not fit in 64 bits".to_string()))?;
    BALANCES.with_borrow_mut(|balances| balances.insert(account, Balance(next)));
    store_remainder(charger, account, next_remainder);
    Ok(Int::from(next))
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use candid_parser::utils::{CandidSource, service_equal};

    use super::*;

    fn account(tag: u8) -> Principal {
        Principal::self_authenticating([tag])
    }

    fn payer() -> Principal {
        account(0xD1)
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
    fn an_existing_account_can_be_credited_and_a_missing_one_cannot() {
        let alice = account(8);
        assert_eq!(credit_existing(alice, 1), Err(Error::NoAccount));
        assert_eq!(stored_balance(alice), None);
        credit(alice, 4).unwrap();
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
    fn a_debit_stops_at_zero() {
        let bob = account(2);
        assert_eq!(debit(payer(), bob, 1), Err(Error::NoAccount));

        credit(bob, 10).unwrap();
        assert!(matches!(debit(payer(), bob, 0), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(bob), Some(int(10)));
        assert_eq!(debit(payer(), bob, 4), Ok(int(6)));
        assert_eq!(debit(payer(), bob, 6), Ok(int(0)));
        assert_eq!(
            debit(payer(), bob, 1),
            Err(Error::InvalidArgument("the balance would be below zero".to_string()))
        );
        assert_eq!(stored_balance(bob), Some(int(0)), "a refused debit writes nothing");
        assert_eq!(credit_unused_from(payer(), bob, 10), Ok(int(10)));
        assert!(matches!(
            credit_unused_from(payer(), bob, 1),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            stored_balance(bob),
            Some(int(10)),
            "a refused debit does not grow the remainder"
        );

        BALANCES.with_borrow_mut(|balances| balances.insert(bob, Balance(-3)));
        assert!(matches!(debit(payer(), bob, 1), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(bob), Some(int(-3)));
    }

    #[test]
    fn a_debit_that_does_not_fit_writes_nothing() {
        let carol = account(3);
        credit(carol, 1).unwrap();
        assert_eq!(debit(payer(), carol, 1), Ok(int(0)));
        assert!(matches!(
            debit(payer(), carol, i64::MAX),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(carol), Some(int(0)));
        assert!(matches!(
            credit_unused_from(payer(), carol, 2),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(credit_unused_from(payer(), carol, 1), Ok(int(1)));

        BALANCES.with_borrow_mut(|balances| balances.insert(carol, Balance(i64::MIN)));
        assert!(matches!(debit(payer(), carol, 1), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(carol), Some(int(i64::MIN)));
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

    #[test]
    fn one_charger_cannot_refund_another_and_a_short_balance_writes_nothing() {
        let alice = account(9);
        let tee = account(0x7E);
        let signer = account(0x51);
        credit(alice, 100).unwrap();

        assert_eq!(debit(tee, alice, 40), Ok(int(60)));
        assert_eq!(debit(signer, alice, 50), Ok(int(10)));
        assert!(matches!(debit(signer, alice, 11), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(10)), "a short balance writes nothing");

        assert!(matches!(
            credit_unused_from(signer, alice, 51),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(10)));
        assert!(matches!(
            credit_unused_from(tee, alice, 50),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(credit_unused_from(tee, alice, 40), Ok(int(50)));
        assert_eq!(credit_unused_from(signer, alice, 50), Ok(int(100)));
        assert!(matches!(
            credit_unused_from(tee, alice, 1),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(100)));
        assert!(matches!(
            credit_unused_from(account(4), alice, 1),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn a_remainder_that_would_overflow_writes_nothing() {
        let alice = account(11);
        let tee = account(1);
        credit(alice, i64::MAX).unwrap();
        assert_eq!(debit(tee, alice, i64::MAX), Ok(int(0)));
        credit(alice, i64::MAX).unwrap();
        assert!(matches!(debit(tee, alice, 1), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX)));

        charge_pointless_claim(alice).unwrap();
        assert_eq!(stored_balance(alice), Some(int(i64::MAX - CLAIM_FEE)));
        assert_eq!(credit_unused_from(tee, alice, CLAIM_FEE), Ok(int(i64::MAX)));
        assert!(matches!(
            credit_unused_from(tee, alice, 1),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX)));
    }

    #[test]
    fn canister_principals_are_the_opaque_ids() {
        assert!(!is_canister_principal(Principal::anonymous()));
        assert!(!is_canister_principal(Principal::management_canister()));
        assert!(!is_canister_principal(Principal::self_authenticating([1])));
        assert!(!is_canister_principal(Principal::from_slice(&[0x7f])));
        assert!(!is_canister_principal(Principal::from_slice(&[1, 2, 3, 0x7f])));

        let mut self_auth = [0u8; 29];
        self_auth[28] = 0x02;
        assert!(!is_canister_principal(Principal::from_slice(&self_auth)));
        let mut derived = [0u8; 29];
        derived[28] = 0x03;
        assert!(!is_canister_principal(Principal::from_slice(&derived)));

        let mut canister = [0u8; 10];
        canister[9] = 0x01;
        assert!(is_canister_principal(Principal::from_slice(&canister)));
        let mut unusual = [0u8; 29];
        unusual[28] = 0x01;
        assert!(is_canister_principal(Principal::from_slice(&unusual)));
    }

    #[test]
    fn a_credit_that_would_overflow_the_balance_leaves_the_remainder() {
        let alice = account(12);
        let tee = account(2);
        credit(alice, 10).unwrap();
        assert_eq!(debit(tee, alice, 10), Ok(int(0)));
        assert_eq!(credit(alice, i64::MAX - 5), Ok(int(i64::MAX - 5)));
        assert!(matches!(
            credit_unused_from(tee, alice, 10),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX - 5)));
        assert_eq!(credit_unused_from(tee, alice, 5), Ok(int(i64::MAX)));
        assert!(matches!(
            credit_unused_from(tee, alice, 1),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX)));
    }

    #[test]
    fn a_refund_key_roundtrips() {
        let tee = Principal::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 0x01]);
        let alice = Principal::self_authenticating([9]);
        let key = RefundKey {
            charger: tee,
            account: alice,
        };
        let restored = RefundKey::from_bytes(key.to_bytes());
        assert_eq!(restored, key);
        assert_eq!(Remainder(i64::MIN).to_bytes().as_ref(), &i64::MIN.to_be_bytes());
    }
}
