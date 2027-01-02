//! teeVM's credit ledger: one USD balance per principal, in microcents. Controllers grant credits,
//! and anyone can buy them with USDC or USDT on Ethereum or USDC on Base.

mod ethereum;
mod payments;
mod transaction;

use std::{borrow::Cow, cell::RefCell, ops::Bound as RangeBound};

#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

use candid::{Int, Nat, Principal};
use ic_cdk::{post_upgrade, query, update};
use ic_cdk_management_canister::{HttpRequestResult, TransformArgs};
use ic_stable_structures::{
    DefaultMemoryImpl, StableBTreeMap, Storable,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
};
use teevm_ledger_api::{
    AccountEntry, AccountsPage, AccountsRequest, AccountsResult, BalanceResult, ChargeRequest, ChargerSetResult,
    ClaimDepositsForRequest, ClaimDepositsRequest, ClaimerResult, CreditedDepositsResult, DelegatedPurchaseResult,
    DepositAddressResult, DepositAddressesRequest, DepositAddressesResult, DepositRootKeyResult, DepositsRequest,
    DepositsResult, Error, GrantRequest, POINTLESS_CLAIM_FEE, PaymentChain, PaymentConfig, PaymentConfigResult,
    PurchaseResult, SetClaimerResult, SetPaymentConfigResult, SettleRequest, TEEVM_ID_VAR, WithdrawEthRequest,
    WithdrawRequest, WithdrawResult,
};

type Memory = VirtualMemory<DefaultMemoryImpl>;

const BALANCES_MEMORY: MemoryId = MemoryId::new(0);
const CHARGERS_MEMORY: MemoryId = MemoryId::new(5);
const RESERVED_MEMORY: MemoryId = MemoryId::new(6);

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

/// Microcents charger C has charged account U and has not settled yet. Never negative.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reserved(i64);

impl Storable for Reserved {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.0.to_be_bytes().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Reserved(i64::from_be_bytes(
            bytes.as_ref().try_into().expect("a stored reserved amount is 8 bytes"),
        ))
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 8,
        is_fixed_size: true,
    };
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReservationKey {
    charger: Principal,
    account: Principal,
}

impl Storable for ReservationKey {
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
        let charger_len = usize::from(*bytes.first().expect("a reservation key starts with a length"));
        let account_len_at = 1 + charger_len;
        let account_len = usize::from(
            *bytes
                .get(account_len_at)
                .expect("a reservation key has an account length"),
        );
        let account_start = account_len_at + 1;
        let account_end = account_start + account_len;
        assert_eq!(
            bytes.len(),
            account_end,
            "a reservation key's length does not match its prefixes"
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

    static RESERVED: RefCell<StableBTreeMap<ReservationKey, Reserved, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(RESERVED_MEMORY)));
}

fn memory(id: MemoryId) -> Memory {
    MEMORY_MANAGER.with_borrow(|manager| manager.get(id))
}

#[post_upgrade]
fn post_upgrade() {
    payments::sync_legacy_ethereum_chain();
}

fn require_controller(action: &str) -> Result<(), Error> {
    if ic_cdk::api::is_controller(&ic_cdk::api::msg_caller()) {
        Ok(())
    } else {
        Err(Error::Unauthorized(format!("only a controller can {action}")))
    }
}

fn require_controller_or_claimer(action: &str) -> Result<ethereum::DelegatedCaller, Error> {
    let caller = ic_cdk::api::msg_caller();
    if ic_cdk::api::is_controller(&caller) {
        Ok(ethereum::DelegatedCaller::Controller)
    } else if payments::claimer() == Some(caller) {
        Ok(ethereum::DelegatedCaller::Claimer)
    } else {
        Err(Error::Unauthorized(format!(
            "only a controller or the configured claimer can {action}"
        )))
    }
}

#[update]
fn grant(request: GrantRequest) -> BalanceResult {
    require_controller("grant credits")?;
    credit(request.account, amount(request.amount)?)
}

/// Takes a positive `amount` only when the balance after it is zero or above. A zero amount or a
/// negative result is refused and nothing is written. teeVM may call this, and so may a canister
/// in the authorized set. A successful debit adds `amount` to `Reserved(caller, account)`.
#[update]
fn charge(request: ChargeRequest) -> BalanceResult {
    let charger = require_charger("charge")?;
    debit(charger, request.account, amount(request.amount)?)
}

/// Releases `reserved` microcents of the caller's reservation for `account` and credits back
/// `reserved - used`. `used == reserved` credits nothing. `used` must be at most `reserved`, and
/// `reserved` must be at most `Reserved(caller, account)`. Otherwise nothing is written. An
/// authorized charger may call this with no reservation and is refused when `reserved` does not
/// fit. A caller who is not authorized, including one whose charger grant was revoked, may call it
/// only while that caller still holds a reservation for the account, and only up to that amount.
#[update]
fn settle(request: SettleRequest) -> BalanceResult {
    let caller = ic_cdk::api::msg_caller();
    settle_for(
        caller,
        is_charger(caller),
        request.account,
        amount(request.reserved)?,
        amount(request.used)?,
    )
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
/// leaves the set unchanged. Reservations stay with that principal. Authorizing it again keeps them.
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

/// Attributes pre-upgrade Memory 2 claimed deposits to `chain_id` when payments were disabled
/// before upgrading, allowing a controller to re-enable payment chains safely.
#[update]
fn set_legacy_ethereum_chain(chain_id: u64) -> SetPaymentConfigResult {
    require_controller("attribute legacy Ethereum claims")?;
    payments::set_legacy_ethereum_chain(chain_id)
}

/// Returns the stored payment config to a controller. Refuses all other callers with
/// `Unauthorized` without revealing `rpc_url`.
#[query]
fn payment_config() -> PaymentConfigResult {
    require_controller("read the payment config")?;
    Ok(payments::config())
}

/// Sets or clears the delegated claimer principal. Only a controller may; refuses the anonymous
/// principal.
#[update]
fn set_claimer(claimer: Option<Principal>) -> SetClaimerResult {
    require_controller("set the claimer")?;
    payments::set_claimer(claimer)
}

/// Returns the configured delegated claimer principal to a controller.
#[query]
fn claimer() -> ClaimerResult {
    require_controller("read the claimer")?;
    Ok(payments::claimer())
}

#[update]
async fn deposit_address() -> DepositAddressResult {
    ethereum::caller_deposit_address().await
}

/// Returns the ledger's root threshold ECDSA public key and chain code (`derivation_path = []`)
/// for offline deposit-address derivation. Only a controller may.
#[update]
async fn deposit_root_key() -> DepositRootKeyResult {
    require_controller("read the deposit root key")?;
    ethereum::deposit_root_key().await
}

/// Credits the USDC and USDT the Ethereum transactions `tx_hashes` sent to the caller's deposit
/// address, once their blocks are finalized, if together they reach the minimum purchase. Each
/// transfer is credited once. Anonymous callers are refused with `Unauthorized`, unconfigured
/// payments return `NotAccepted`, and empty, malformed, or oversized `tx_hashes` are rejected
/// before any debit, rate-limit check, or outcall. An existing account pays `POINTLESS_CLAIM_FEE`
/// before outcalls (even when the balance is zero or negative), and a credit adds the fee back;
/// the fee is also waived or refunded when every submitted transaction is valid, finalized, and
/// all matching transfers to the caller's deposit address were already credited to the caller.
/// Claims that cannot prepay `POINTLESS_CLAIM_FEE` from an existing balance (brand-new accounts,
/// or existing accounts with balance below `POINTLESS_CLAIM_FEE`) are gated by a per-principal
/// cooldown and global rate limit; a qualifying credit opens or recovers the account and refunds
/// the rate-limit slot.
#[update]
async fn claim_deposits(tx_hashes: Vec<String>) -> PurchaseResult {
    ethereum::claim_on(PaymentChain::Ethereum, tx_hashes).await
}

/// Credits finalized stablecoin deposits on `request.chain` (`Ethereum` USDC/USDT or `Base` USDC)
/// sent to the caller's deposit address. Follows the same minimum purchase, deduplication,
/// self-serve, rate-limit, and `POINTLESS_CLAIM_FEE` rules as `claim_deposits`.
#[update]
async fn claim_deposits_on(request: ClaimDepositsRequest) -> PurchaseResult {
    ethereum::claim_on(request.chain, request.tx_hashes).await
}

/// Delegated Ethereum claim for `account`: credits finalized USDC/USDT transfers to `account`'s
/// deposit address without charging `POINTLESS_CLAIM_FEE` or applying self-serve rate limits.
/// Returns only the credited amount so the claimer does not learn private balances. Only a
/// controller or the configured claimer may call this.
#[update]
async fn claim_deposits_for(account: Principal, tx_hashes: Vec<String>) -> DelegatedPurchaseResult {
    let caller = require_controller_or_claimer("claim deposits for an account")?;
    ethereum::claim_for_on(caller, account, PaymentChain::Ethereum, tx_hashes).await
}

/// Delegated multi-chain claim for `request.account`: credits finalized stablecoin transfers on
/// `request.chain` (`Ethereum` USDC/USDT or `Base` USDC) to `request.account`'s deposit address
/// without charging `POINTLESS_CLAIM_FEE` or applying self-serve rate limits. Returns only the
/// credited amount so the claimer does not learn private balances. Only a controller or the
/// configured claimer may call this.
#[update]
async fn claim_deposits_for_on(request: ClaimDepositsForRequest) -> DelegatedPurchaseResult {
    let caller = require_controller_or_claimer("claim deposits for an account")?;
    ethereum::claim_for_on(caller, request.account, request.chain, request.tx_hashes).await
}

/// Returns the subset of `request.tx_hashes` already recorded as credited to `request.account` on
/// `request.chain`. Only a controller or the configured claimer may call this.
#[query]
fn credited_deposits_for(request: ClaimDepositsForRequest) -> CreditedDepositsResult {
    require_controller_or_claimer("query credited deposits for an account")?;
    ethereum::credited_for_on(request.account, request.chain, request.tx_hashes)
}

/// Returns credited deposit history recorded since upgrade, newest first. Only a controller may.
#[query]
fn deposits(request: DepositsRequest) -> DepositsResult {
    require_controller("read deposit history")?;
    payments::list_deposits(request)
}

/// Returns deposit addresses recorded since upgrade, newest first. Only a controller may.
#[query]
fn deposit_addresses(request: DepositAddressesRequest) -> DepositAddressesResult {
    require_controller("read deposit addresses")?;
    payments::list_deposit_addresses(request)
}

/// Returns stored accounts and their balances in ascending principal order. Only a controller may.
#[query]
fn accounts(request: AccountsRequest) -> AccountsResult {
    require_controller("list accounts")?;
    list_accounts(request)
}

fn list_accounts(request: AccountsRequest) -> AccountsResult {
    let limit = payments::page_limit(request.limit)?;
    let total = BALANCES.with_borrow(|balances| balances.len());
    if total == 0 {
        return Ok(AccountsPage {
            entries: Vec::new(),
            next: None,
            total: 0,
        });
    }
    let start_bound = match request.start {
        Some(principal) => RangeBound::Included(principal),
        None => RangeBound::Unbounded,
    };
    let mut entries: Vec<AccountEntry> = BALANCES.with_borrow(|balances| {
        balances
            .range((start_bound, RangeBound::Unbounded))
            .take(limit + 1)
            .map(|entry| AccountEntry {
                account: *entry.key(),
                balance: Int::from(entry.value().0),
            })
            .collect()
    });
    let next = if entries.len() > limit {
        entries.pop().map(|entry| entry.account)
    } else {
        None
    };
    Ok(AccountsPage { entries, next, total })
}

/// Sends an accepted stablecoin from a deposit address to any EVM address on the requested chain
/// (defaulting to Ethereum when `chain` is omitted). Only a controller may.
#[update]
async fn withdraw(request: WithdrawRequest) -> WithdrawResult {
    require_controller("withdraw")?;
    ethereum::withdraw(request).await
}

/// Sweeps native ETH from a deposit address to an externally owned Ethereum account, leaving only
/// the EIP-1559 21,000-gas maximum fee. Only a controller may.
#[update]
async fn withdraw_eth(request: WithdrawEthRequest) -> WithdrawResult {
    require_controller("withdraw ETH")?;
    ethereum::withdraw_eth(request).await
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

fn reserved_of(charger: Principal, account: Principal) -> i64 {
    let key = ReservationKey { charger, account };
    RESERVED.with_borrow(|reserved| reserved.get(&key).map(|reserved| reserved.0).unwrap_or(0))
}

fn store_reserved(charger: Principal, account: Principal, reserved: i64) {
    let key = ReservationKey { charger, account };
    RESERVED.with_borrow_mut(|reserved_amounts| {
        if reserved == 0 {
            reserved_amounts.remove(&key);
        } else {
            reserved_amounts.insert(key, Reserved(reserved));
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

pub(crate) fn balance_i64(account: Principal) -> Option<i64> {
    BALANCES.with_borrow(|balances| balances.get(&account).map(|balance| balance.0))
}

pub(crate) fn credit(account: Principal, amount: i64) -> BalanceResult {
    let next = credited_balance(account, amount)?;
    BALANCES.with_borrow_mut(|balances| balances.insert(account, Balance(next)));
    Ok(Int::from(next))
}

/// Credits `reserved - used` when that is positive, then lowers `Reserved(charger, account)` by
/// `reserved`. Checks run before either write. `authorized` is false for a revoked charger.
fn settle_for(charger: Principal, authorized: bool, account: Principal, reserved: i64, used: i64) -> BalanceResult {
    if reserved <= 0 {
        return Err(Error::InvalidArgument("reserved must be positive".to_string()));
    }
    if used < 0 || used > reserved {
        return Err(Error::InvalidArgument(
            "used is greater than the reservation".to_string(),
        ));
    }
    let held = reserved_of(charger, account);
    if !authorized && held == 0 {
        return Err(Error::Unauthorized("only an authorized charger can settle".to_string()));
    }
    if reserved > held {
        return Err(Error::InvalidArgument(
            "the reservation is greater than the amount reserved".to_string(),
        ));
    }
    let balance = BALANCES
        .with_borrow(|balances| balances.get(&account))
        .ok_or(Error::NoAccount)?
        .0;
    let refund = reserved - used;
    let next_balance = if refund == 0 {
        balance
    } else {
        balance
            .checked_add(refund)
            .ok_or_else(|| Error::InvalidArgument("the balance would not fit in 64 bits".to_string()))?
    };
    let next_reserved = held - reserved;
    if refund > 0 {
        credit_existing(account, refund)?;
    }
    store_reserved(charger, account, next_reserved);
    Ok(Int::from(next_balance))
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

pub(crate) const CLAIM_FEE: i64 = {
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
    let next_reserved = reserved_of(charger, account)
        .checked_add(amount)
        .ok_or_else(|| Error::InvalidArgument("the reserved amount would not fit in 64 bits".to_string()))?;
    BALANCES.with_borrow_mut(|balances| balances.insert(account, Balance(next)));
    store_reserved(charger, account, next_reserved);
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
    fn candid_interface_is_backward_compatible_with_main() {
        use candid_parser::types::subtype::{Gamma, OptReport, subtype_with_config};

        let main_did = r#"
type GrantRequest = record { account : principal; amount : nat };
type ChargeRequest = record { account : principal; amount : nat };
type SettleRequest = record { account : principal; reserved : nat; used : nat };
type Error = variant {
  Unauthorized : text;
  InvalidArgument : text;
  NoAccount;
  NotAccepted : text;
  PaymentFailed : text;
  NothingToClaim;
  PurchaseTooSmall : nat;
};
type BalanceResult = variant { Ok : int; Err : Error };
type PaymentConfig = record { ethereum : opt EthereumPayments };
type EthereumPayments = record {
  rpc_url : text;
  chain_id : nat64;
  ecdsa_key_name : text;
  usdc_contract : text;
  usdt_contract : text;
};
type SetPaymentConfigResult = variant { Ok; Err : Error };
type ChargerSetResult = variant { Ok; Err : Error };
type PaymentConfigResult = variant { Ok : PaymentConfig; Err : Error };
type DepositAddressResult = variant { Ok : text; Err : Error };
type Purchase = record { credited : nat; balance : int };
type PurchaseResult = variant { Ok : Purchase; Err : Error };
type Stablecoin = variant { Usdc; Usdt };
type WithdrawRequest = record {
  account : principal;
  token : Stablecoin;
  amount : nat;
  to : text;
  max_fee_per_gas : nat;
  max_priority_fee_per_gas : nat;
  nonce : nat64;
};
type WithdrawEthRequest = record {
  account : principal;
  to : text;
  max_fee_per_gas : nat;
  max_priority_fee_per_gas : nat;
  nonce : nat64;
};
type Withdrawal = record { from : text; tx_hash : text };
type WithdrawResult = variant { Ok : Withdrawal; Err : Error };
service : {
  balance_of : (principal) -> (BalanceResult) query;
  charge : (ChargeRequest) -> (BalanceResult);
  settle : (SettleRequest) -> (BalanceResult);
  authorize_charger : (principal) -> (ChargerSetResult);
  revoke_charger : (principal) -> (ChargerSetResult);
  claim_deposits : (vec text) -> (PurchaseResult);
  deposit_address : () -> (DepositAddressResult);
  grant : (GrantRequest) -> (BalanceResult);
  payment_config : () -> (PaymentConfigResult) query;
  set_payment_config : (PaymentConfig) -> (SetPaymentConfigResult);
  withdraw : (WithdrawRequest) -> (WithdrawResult);
  withdraw_eth : (WithdrawEthRequest) -> (WithdrawResult);
}
"#;
        let (mut new_env, new_actor) = CandidSource::Text(include_str!("../ledger.did")).load().unwrap();
        let (old_env, old_actor) = CandidSource::Text(main_did).load().unwrap();
        let new_actor = new_actor.expect("new ledger.did defines a service");
        let old_actor = old_actor.expect("main ledger.did defines a service");
        let old_actor = new_env.merge_type(old_env, old_actor);
        let mut gamma = Gamma::default();
        subtype_with_config(OptReport::Error, &mut gamma, &new_env, &new_actor, &old_actor)
            .expect("new ledger.did must remain a Candid subtype of main's ledger.did");

        let c15fc01_did = r#"
type GrantRequest = record { account : principal; amount : nat };
type ChargeRequest = record { account : principal; amount : nat };
type SettleRequest = record { account : principal; reserved : nat; used : nat };
type Error = variant {
  Unauthorized : text;
  InvalidArgument : text;
  NoAccount;
  NotAccepted : text;
  PaymentFailed : text;
  NothingToClaim;
  PurchaseTooSmall : nat;
};
type BalanceResult = variant { Ok : int; Err : Error };
type PaymentChain = variant { Ethereum; Base };
type PaymentConfig = record {
  ethereum : opt EthereumPayments;
  base : opt BasePayments;
};
type EthereumPayments = record {
  rpc_url : text;
  chain_id : nat64;
  ecdsa_key_name : text;
  usdc_contract : text;
  usdt_contract : text;
};
type BasePayments = record {
  rpc_url : text;
  chain_id : nat64;
  ecdsa_key_name : text;
  usdc_contract : text;
};
type ClaimDepositsRequest = record {
  chain : PaymentChain;
  tx_hashes : vec text;
};
type SetPaymentConfigResult = variant { Ok; Err : Error };
type ChargerSetResult = variant { Ok; Err : Error };
type PaymentConfigResult = variant { Ok : PaymentConfig; Err : Error };
type DepositAddressResult = variant { Ok : text; Err : Error };
type Purchase = record { credited : nat; balance : int };
type PurchaseResult = variant { Ok : Purchase; Err : Error };
type Stablecoin = variant { Usdc; Usdt };
type WithdrawRequest = record {
  account : principal;
  token : Stablecoin;
  amount : nat;
  to : text;
  max_fee_per_gas : nat;
  max_priority_fee_per_gas : nat;
  nonce : nat64;
  chain : opt PaymentChain;
};
type WithdrawEthRequest = record {
  account : principal;
  to : text;
  max_fee_per_gas : nat;
  max_priority_fee_per_gas : nat;
  nonce : nat64;
};
type Withdrawal = record { from : text; tx_hash : text };
type WithdrawResult = variant { Ok : Withdrawal; Err : Error };
service : {
  balance_of : (principal) -> (BalanceResult) query;
  charge : (ChargeRequest) -> (BalanceResult);
  settle : (SettleRequest) -> (BalanceResult);
  authorize_charger : (principal) -> (ChargerSetResult);
  revoke_charger : (principal) -> (ChargerSetResult);
  claim_deposits : (vec text) -> (PurchaseResult);
  claim_deposits_on : (ClaimDepositsRequest) -> (PurchaseResult);
  deposit_address : () -> (DepositAddressResult);
  grant : (GrantRequest) -> (BalanceResult);
  payment_config : () -> (PaymentConfigResult) query;
  set_legacy_ethereum_chain : (nat64) -> (SetPaymentConfigResult);
  set_payment_config : (PaymentConfig) -> (SetPaymentConfigResult);
  withdraw : (WithdrawRequest) -> (WithdrawResult);
  withdraw_eth : (WithdrawEthRequest) -> (WithdrawResult);
}
"#;
        let (mut new_env, new_actor) = CandidSource::Text(include_str!("../ledger.did")).load().unwrap();
        let (c15_env, c15_actor) = CandidSource::Text(c15fc01_did).load().unwrap();
        let new_actor = new_actor.expect("new ledger.did defines a service");
        let c15_actor = c15_actor.expect("c15fc01 ledger.did defines a service");
        let c15_actor = new_env.merge_type(c15_env, c15_actor);
        let mut gamma = Gamma::default();
        subtype_with_config(OptReport::Error, &mut gamma, &new_env, &new_actor, &c15_actor)
            .expect("new ledger.did must remain a Candid subtype of c15fc01's ledger.did");

        let v0_5_0_did = r#"
type GrantRequest = record { account : principal; amount : nat };
type ChargeRequest = record { account : principal; amount : nat };
type SettleRequest = record { account : principal; reserved : nat; used : nat };
type Error = variant {
  Unauthorized : text;
  InvalidArgument : text;
  NoAccount;
  NotAccepted : text;
  PaymentFailed : text;
  NothingToClaim;
  PurchaseTooSmall : nat;
};
type BalanceResult = variant { Ok : int; Err : Error };
type PaymentChain = variant { Ethereum; Base };
type PaymentConfig = record {
  ethereum : opt EthereumPayments;
  base : opt BasePayments;
};
type EthereumPayments = record {
  rpc_url : text;
  chain_id : nat64;
  ecdsa_key_name : text;
  usdc_contract : text;
  usdt_contract : text;
};
type BasePayments = record {
  rpc_url : text;
  chain_id : nat64;
  ecdsa_key_name : text;
  usdc_contract : text;
};
type ClaimDepositsRequest = record {
  chain : PaymentChain;
  tx_hashes : vec text;
};
type ClaimDepositsForRequest = record {
  account : principal;
  chain : PaymentChain;
  tx_hashes : vec text;
};
type SetClaimerResult = variant { Ok; Err : Error };
type ClaimerResult = variant { Ok : opt principal; Err : Error };
type SetPaymentConfigResult = variant { Ok; Err : Error };
type ChargerSetResult = variant { Ok; Err : Error };
type PaymentConfigResult = variant { Ok : PaymentConfig; Err : Error };
type DepositAddressResult = variant { Ok : text; Err : Error };
type DepositRootKey = record {
  public_key : blob;
  chain_code : blob;
};
type DepositRootKeyResult = variant { Ok : DepositRootKey; Err : Error };
type Purchase = record { credited : nat; balance : int };
type PurchaseResult = variant { Ok : Purchase; Err : Error };
type DelegatedPurchase = record { credited : nat };
type DelegatedPurchaseResult = variant { Ok : DelegatedPurchase; Err : Error };
type CreditedDepositsResult = variant { Ok : vec text; Err : Error };
type Stablecoin = variant { Usdc; Usdt };
type WithdrawRequest = record {
  account : principal;
  token : Stablecoin;
  amount : nat;
  to : text;
  max_fee_per_gas : nat;
  max_priority_fee_per_gas : nat;
  nonce : nat64;
  chain : opt PaymentChain;
};
type WithdrawEthRequest = record {
  account : principal;
  to : text;
  max_fee_per_gas : nat;
  max_priority_fee_per_gas : nat;
  nonce : nat64;
};
type Withdrawal = record { from : text; tx_hash : text };
type WithdrawResult = variant { Ok : Withdrawal; Err : Error };
service : {
  balance_of : (principal) -> (BalanceResult) query;
  charge : (ChargeRequest) -> (BalanceResult);
  settle : (SettleRequest) -> (BalanceResult);
  authorize_charger : (principal) -> (ChargerSetResult);
  revoke_charger : (principal) -> (ChargerSetResult);
  claim_deposits : (vec text) -> (PurchaseResult);
  claim_deposits_on : (ClaimDepositsRequest) -> (PurchaseResult);
  claim_deposits_for : (principal, vec text) -> (DelegatedPurchaseResult);
  claim_deposits_for_on : (ClaimDepositsForRequest) -> (DelegatedPurchaseResult);
  credited_deposits_for : (ClaimDepositsForRequest) -> (CreditedDepositsResult) query;
  claimer : () -> (ClaimerResult) query;
  deposit_address : () -> (DepositAddressResult);
  deposit_root_key : () -> (DepositRootKeyResult);
  grant : (GrantRequest) -> (BalanceResult);
  payment_config : () -> (PaymentConfigResult) query;
  set_claimer : (opt principal) -> (SetClaimerResult);
  set_legacy_ethereum_chain : (nat64) -> (SetPaymentConfigResult);
  set_payment_config : (PaymentConfig) -> (SetPaymentConfigResult);
  withdraw : (WithdrawRequest) -> (WithdrawResult);
  withdraw_eth : (WithdrawEthRequest) -> (WithdrawResult);
}
"#;
        let (mut new_env, new_actor) = CandidSource::Text(include_str!("../ledger.did")).load().unwrap();
        let (v050_env, v050_actor) = CandidSource::Text(v0_5_0_did).load().unwrap();
        let new_actor = new_actor.expect("new ledger.did defines a service");
        let v050_actor = v050_actor.expect("v0.5.0 ledger.did defines a service");
        let v050_actor = new_env.merge_type(v050_env, v050_actor);
        let mut gamma = Gamma::default();
        subtype_with_config(OptReport::Error, &mut gamma, &new_env, &new_actor, &v050_actor)
            .expect("new ledger.did must remain a Candid subtype of v0.5.0's ledger.did");
    }

    #[test]
    fn accounts_lists_balances_and_pages_by_principal() {
        BALANCES.with_borrow_mut(|balances| balances.clear_new());

        assert_eq!(
            list_accounts(AccountsRequest::default()),
            Ok(AccountsPage {
                entries: Vec::new(),
                next: None,
                total: 0,
            })
        );
        assert!(matches!(
            list_accounts(AccountsRequest {
                start: None,
                limit: Some(0),
            }),
            Err(Error::InvalidArgument(_))
        ));

        let mut principals = [account(0x31), account(0x32), account(0x33)];
        principals.sort();
        credit(principals[0], 100).unwrap();
        credit(principals[1], 200).unwrap();
        credit(principals[2], 300).unwrap();
        BALANCES.with_borrow_mut(|balances| balances.insert(principals[1], Balance(-50)));

        let page1 = list_accounts(AccountsRequest {
            start: None,
            limit: Some(2),
        })
        .unwrap();
        assert_eq!(page1.total, 3);
        assert_eq!(page1.next, Some(principals[2]));
        assert_eq!(
            page1.entries,
            vec![
                AccountEntry {
                    account: principals[0],
                    balance: int(100),
                },
                AccountEntry {
                    account: principals[1],
                    balance: int(-50),
                },
            ]
        );

        let page2 = list_accounts(AccountsRequest {
            start: page1.next,
            limit: Some(2),
        })
        .unwrap();
        assert_eq!(page2.total, 3);
        assert_eq!(page2.next, None);
        assert_eq!(
            page2.entries,
            vec![AccountEntry {
                account: principals[2],
                balance: int(300),
            }]
        );
    }

    #[test]
    fn legacy_withdraw_request_without_chain_decodes_with_chain_none() {
        #[derive(candid::CandidType)]
        struct LegacyWithdrawRequest {
            account: Principal,
            token: teevm_ledger_api::Stablecoin,
            amount: Nat,
            to: String,
            max_fee_per_gas: Nat,
            max_priority_fee_per_gas: Nat,
            nonce: u64,
        }

        let legacy = LegacyWithdrawRequest {
            account: account(1),
            token: teevm_ledger_api::Stablecoin::Usdc,
            amount: Nat::from(10_000_000u64),
            to: format!("0x{}", "11".repeat(20)),
            max_fee_per_gas: Nat::from(10_000_000_000u64),
            max_priority_fee_per_gas: Nat::from(1_000_000_000u64),
            nonce: 3,
        };
        let encoded = candid::encode_one(&legacy).unwrap();
        let decoded: WithdrawRequest = candid::decode_one(&encoded).unwrap();
        assert_eq!(decoded.account, legacy.account);
        assert_eq!(decoded.token, legacy.token);
        assert_eq!(decoded.amount, legacy.amount);
        assert_eq!(decoded.to, legacy.to);
        assert_eq!(decoded.nonce, 3);
        assert_eq!(decoded.chain, None);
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
        assert_eq!(reserved_of(payer(), bob), 10);
        assert_eq!(settle_for(payer(), true, bob, 10, 0), Ok(int(10)));
        assert_eq!(reserved_of(payer(), bob), 0);
        assert!(matches!(
            settle_for(payer(), true, bob, 1, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            stored_balance(bob),
            Some(int(10)),
            "a refused settle does not change the balance"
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
        assert_eq!(reserved_of(payer(), carol), 1);
        assert!(matches!(
            settle_for(payer(), true, carol, 2, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(reserved_of(payer(), carol), 1, "an over-large settle writes nothing");
        assert_eq!(settle_for(payer(), true, carol, 1, 0), Ok(int(1)));
        assert_eq!(reserved_of(payer(), carol), 0);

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
            settle_for(signer, true, alice, 51, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(10)));
        assert_eq!(reserved_of(signer, alice), 50);
        assert!(matches!(
            settle_for(tee, true, alice, 50, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(reserved_of(tee, alice), 40);
        assert_eq!(settle_for(tee, true, alice, 40, 0), Ok(int(50)));
        assert_eq!(reserved_of(tee, alice), 0);
        assert_eq!(settle_for(signer, true, alice, 50, 0), Ok(int(100)));
        assert_eq!(reserved_of(signer, alice), 0);
        assert!(matches!(
            settle_for(tee, true, alice, 1, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(100)));
        assert!(matches!(
            settle_for(account(4), true, alice, 1, 0),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn a_reserved_amount_that_would_overflow_writes_nothing() {
        let alice = account(11);
        let tee = account(1);
        credit(alice, i64::MAX).unwrap();
        assert_eq!(debit(tee, alice, i64::MAX), Ok(int(0)));
        credit(alice, i64::MAX).unwrap();
        assert!(matches!(debit(tee, alice, 1), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX)));

        charge_pointless_claim(alice).unwrap();
        assert_eq!(stored_balance(alice), Some(int(i64::MAX - CLAIM_FEE)));
        assert!(matches!(
            settle_for(tee, true, alice, i64::MAX, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            reserved_of(tee, alice),
            i64::MAX,
            "an overflowing credit writes nothing"
        );
        assert_eq!(stored_balance(alice), Some(int(i64::MAX - CLAIM_FEE)));
        assert_eq!(
            settle_for(tee, true, alice, i64::MAX, i64::MAX - CLAIM_FEE),
            Ok(int(i64::MAX))
        );
        assert_eq!(reserved_of(tee, alice), 0);
        assert!(matches!(
            settle_for(tee, true, alice, 1, 0),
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
    fn a_credit_that_would_overflow_the_balance_leaves_the_reserved_amount() {
        let alice = account(12);
        let tee = account(2);
        credit(alice, 10).unwrap();
        assert_eq!(debit(tee, alice, 10), Ok(int(0)));
        assert_eq!(credit(alice, i64::MAX - 5), Ok(int(i64::MAX - 5)));
        assert!(matches!(
            settle_for(tee, true, alice, 10, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX - 5)));
        assert_eq!(reserved_of(tee, alice), 10, "overflow leaves the whole reservation");
        assert_eq!(settle_for(tee, true, alice, 10, 5), Ok(int(i64::MAX)));
        assert_eq!(reserved_of(tee, alice), 0);
        assert!(matches!(
            settle_for(tee, true, alice, 1, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX)));
    }

    #[test]
    fn a_reservation_key_roundtrips() {
        let tee = Principal::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 0x01]);
        let alice = Principal::self_authenticating([9]);
        let key = ReservationKey {
            charger: tee,
            account: alice,
        };
        let restored = ReservationKey::from_bytes(key.to_bytes());
        assert_eq!(restored, key);
        assert_eq!(Reserved(i64::MIN).to_bytes().as_ref(), &i64::MIN.to_be_bytes());
    }

    #[test]
    fn a_full_use_settle_releases_the_reservation() {
        let alice = account(13);
        let tee = account(0x13);
        credit(alice, 40).unwrap();
        assert_eq!(debit(tee, alice, 40), Ok(int(0)));
        assert_eq!(settle_for(tee, true, alice, 40, 40), Ok(int(0)));
        assert_eq!(stored_balance(alice), Some(int(0)));
        assert_eq!(reserved_of(tee, alice), 0);
        assert!(matches!(
            settle_for(tee, true, alice, 40, 40),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            settle_for(tee, true, alice, 40, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(0)));
    }

    #[test]
    fn a_settle_over_the_reserved_amount_writes_nothing() {
        let alice = account(14);
        let tee = account(0x14);
        credit(alice, 20).unwrap();
        assert_eq!(debit(tee, alice, 8), Ok(int(12)));
        assert!(matches!(
            settle_for(tee, true, alice, 9, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(12)));
        assert_eq!(reserved_of(tee, alice), 8);
        assert_eq!(settle_for(tee, true, alice, 8, 3), Ok(int(17)));
        assert_eq!(stored_balance(alice), Some(int(17)));
        assert_eq!(reserved_of(tee, alice), 0);
    }

    #[test]
    fn a_settle_whose_used_exceeds_reserved_writes_nothing() {
        let alice = account(15);
        let tee = account(0x15);
        credit(alice, 20).unwrap();
        assert_eq!(debit(tee, alice, 8), Ok(int(12)));
        assert!(matches!(
            settle_for(tee, true, alice, 8, 9),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            settle_for(tee, true, alice, 0, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(12)));
        assert_eq!(reserved_of(tee, alice), 8);
        assert_eq!(settle_for(tee, true, alice, 8, 8), Ok(int(12)));
        assert_eq!(stored_balance(alice), Some(int(12)));
        assert_eq!(reserved_of(tee, alice), 0);
    }

    #[test]
    fn a_revoked_charger_settles_up_to_its_reserved_amount() {
        let alice = account(16);
        let signer = account(0x16);
        credit(alice, 100).unwrap();
        assert_eq!(debit(signer, alice, 40), Ok(int(60)));
        assert!(matches!(
            settle_for(signer, false, alice, 41, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(60)));
        assert_eq!(reserved_of(signer, alice), 40);
        assert_eq!(settle_for(signer, false, alice, 40, 15), Ok(int(85)));
        assert_eq!(reserved_of(signer, alice), 0);
        assert!(matches!(
            settle_for(signer, false, alice, 1, 0),
            Err(Error::Unauthorized(_))
        ));
        assert_eq!(debit(signer, alice, 5), Ok(int(80)));
        assert_eq!(
            reserved_of(signer, alice),
            5,
            "a later charge keeps its own reservation"
        );
        assert_eq!(settle_for(signer, true, alice, 5, 5), Ok(int(80)));
        assert_eq!(reserved_of(signer, alice), 0);
    }

    #[test]
    fn another_charger_cannot_settle_a_reservation_it_does_not_hold() {
        let alice = account(17);
        let tee = account(0x17);
        let signer = account(0x18);
        credit(alice, 90).unwrap();
        assert_eq!(debit(tee, alice, 40), Ok(int(50)));
        assert!(matches!(
            settle_for(signer, true, alice, 40, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            settle_for(signer, false, alice, 40, 0),
            Err(Error::Unauthorized(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(50)));
        assert_eq!(reserved_of(tee, alice), 40);
        assert_eq!(reserved_of(signer, alice), 0);
        assert_eq!(settle_for(tee, true, alice, 40, 17), Ok(int(73)));
        assert!(matches!(
            settle_for(signer, true, alice, 23, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(stored_balance(alice), Some(int(73)));
        assert_eq!(reserved_of(tee, alice), 0);
    }

    #[test]
    fn a_charge_does_not_follow_a_pointless_claim_below_zero() {
        let alice = account(22);
        let tee = account(0x23);
        assert_eq!(credit(alice, 1), Ok(int(1)));
        charge_pointless_claim(alice).unwrap();
        let after_fee = 1 - CLAIM_FEE;
        assert_eq!(stored_balance(alice), Some(int(after_fee)));
        assert!(matches!(debit(tee, alice, 100), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(after_fee)));
    }

    #[test]
    fn amounts_beyond_64_bits_are_refused() {
        let alice = account(23);
        let tee = account(0x24);
        let too_large = i64::MAX as u64 + 1;
        let invalid = |result: Result<i64, Error>| matches!(result, Err(Error::InvalidArgument(_)));

        assert!(invalid(amount(Nat::from(too_large))));
        assert_eq!(stored_balance(alice), None);
        assert_eq!(credit(alice, i64::MAX - 1), Ok(int(i64::MAX - 1)));
        assert!(
            matches!(credit(alice, 2), Err(Error::InvalidArgument(_))),
            "the balance would pass i64::MAX"
        );

        assert!(invalid(amount(Nat::from(too_large))));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX - 1)));
        assert!(matches!(debit(tee, alice, i64::MAX), Err(Error::InvalidArgument(_))));
        assert_eq!(stored_balance(alice), Some(int(i64::MAX - 1)));
    }

    #[test]
    fn a_settle_with_no_account_writes_nothing() {
        let alice = account(19);
        let tee = account(0x19);
        store_reserved(tee, alice, 5);
        assert_eq!(settle_for(tee, true, alice, 5, 0), Err(Error::NoAccount));
        assert_eq!(settle_for(tee, true, alice, 5, 5), Err(Error::NoAccount));
        assert_eq!(reserved_of(tee, alice), 5);
        assert_eq!(stored_balance(alice), None);
    }

    #[test]
    fn overlapping_reservations_return_to_their_previous_total() {
        let alice = account(20);
        let bob = account(21);
        let tee = account(0x21);
        let signer = account(0x22);
        credit(alice, 100).unwrap();
        credit(bob, 50).unwrap();
        let alice_before = reserved_of(tee, alice);
        let bob_before = reserved_of(signer, bob);

        assert_eq!(debit(tee, alice, 40), Ok(int(60)));
        assert_eq!(debit(tee, alice, 25), Ok(int(35)));
        assert_eq!(debit(signer, alice, 10), Ok(int(25)));
        assert_eq!(debit(signer, bob, 15), Ok(int(35)));
        assert_eq!(reserved_of(tee, alice), alice_before + 65);
        assert_eq!(reserved_of(signer, alice), 10);
        assert_eq!(reserved_of(signer, bob), bob_before + 15);

        assert_eq!(settle_for(tee, true, alice, 40, 40), Ok(int(25)));
        assert_eq!(reserved_of(tee, alice), alice_before + 25);
        assert_eq!(settle_for(signer, true, alice, 10, 4), Ok(int(31)));
        assert_eq!(reserved_of(signer, alice), 0);
        assert_eq!(settle_for(tee, true, alice, 25, 11), Ok(int(45)));
        assert_eq!(reserved_of(tee, alice), alice_before);
        assert_eq!(settle_for(signer, false, bob, 15, 0), Ok(int(50)));
        assert_eq!(reserved_of(signer, bob), bob_before);
        assert_eq!(stored_balance(alice), Some(int(45)));
        assert_eq!(stored_balance(bob), Some(int(50)));
    }

    #[test]
    fn reserved_returns_across_random_charge_and_settle_sequences() {
        for (seed, tag_base) in [(1u64, 0x90u8), (2, 0x96), (7, 0x9C), (99, 0xA2), (1_000, 0xA8)] {
            run_reservation_sequence(seed, tag_base);
        }
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[derive(Clone, Copy)]
    struct OpenCall {
        charger: Principal,
        account: Principal,
        amount: i64,
    }

    fn run_reservation_sequence(seed: u64, tag_base: u8) {
        let mut rng = Rng(seed);
        let chargers = [account(tag_base), account(tag_base + 1), account(tag_base + 2)];
        let accounts = [account(tag_base + 3), account(tag_base + 4), account(tag_base + 5)];
        let initial = 20_000i64;
        for account in accounts {
            credit(account, initial).unwrap();
        }
        let mut open = Vec::<OpenCall>::new();
        let mut charged: i128 = 0;
        let mut used_total: i128 = 0;
        let mut credited: i128 = 0;
        let mut used_on = [0i128; 3];
        let reserved_before: Vec<((Principal, Principal), i64)> = chargers
            .into_iter()
            .flat_map(|charger| {
                accounts
                    .into_iter()
                    .map(move |account| ((charger, account), reserved_of(charger, account)))
            })
            .collect();

        for step in 0u64..8 {
            let charger = chargers[rng.below(3) as usize];
            let account = accounts[rng.below(3) as usize];
            let amount = i64::try_from(rng.below(20) + 1).unwrap();
            let before_balance = balance_of_i64(account);
            let before_reserved = reserved_of(charger, account);
            let result = debit(charger, account, amount);
            assert!(result.is_ok(), "seed {seed} opening charge {step}: {result:?}");
            assert_eq!(balance_of_i64(account), before_balance - amount);
            assert_eq!(reserved_of(charger, account), before_reserved + amount);
            open.push(OpenCall {
                charger,
                account,
                amount,
            });
            charged += i128::from(amount);
            assert_books(
                seed, step, initial, &open, &chargers, &accounts, &used_on, charged, used_total, credited,
            );
        }
        assert_reserved_matches(seed, 8, &open, &chargers, &accounts);

        let mut step = 8u64;
        while !open.is_empty() {
            let index = rng.below(open.len() as u64) as usize;
            let call = open[index];
            let used = if rng.below(3) == 0 {
                call.amount
            } else {
                i64::try_from(rng.below(call.amount as u64 + 1)).unwrap()
            };
            settle_open(
                seed,
                step,
                &mut open,
                index,
                used,
                rng.below(5) != 0,
                &accounts,
                &mut used_on,
                &mut used_total,
                &mut credited,
            );
            step += 1;
            assert_books(
                seed, step, initial, &open, &chargers, &accounts, &used_on, charged, used_total, credited,
            );
        }
        for ((charger, account), before) in reserved_before {
            assert_eq!(
                reserved_of(charger, account),
                before,
                "seed {seed}: Reserved did not return to its value before the overlapping charges"
            );
        }

        for step in 0u64..200 {
            match rng.below(10) {
                0..=3 => {
                    let charger = chargers[rng.below(3) as usize];
                    let account = accounts[rng.below(3) as usize];
                    let amount = i64::try_from(rng.below(30) + 1).unwrap();
                    let before_balance = balance_of_i64(account);
                    let before_reserved = reserved_of(charger, account);
                    match debit(charger, account, amount) {
                        Ok(balance) => {
                            assert_eq!(balance, int(before_balance - amount));
                            assert_eq!(reserved_of(charger, account), before_reserved + amount);
                            open.push(OpenCall {
                                charger,
                                account,
                                amount,
                            });
                            charged += i128::from(amount);
                        }
                        Err(Error::InvalidArgument(_)) => {
                            assert_eq!(balance_of_i64(account), before_balance);
                            assert_eq!(reserved_of(charger, account), before_reserved);
                        }
                        Err(error) => panic!("seed {seed} step {step}: {error:?}"),
                    }
                }
                4..=6 if !open.is_empty() => {
                    let index = rng.below(open.len() as u64) as usize;
                    let amount = open[index].amount;
                    let used = match rng.below(4) {
                        0 => amount,
                        1 => 0,
                        _ => i64::try_from(rng.below(amount as u64 + 1)).unwrap(),
                    };
                    let authorized = rng.below(6) != 0;
                    settle_open(
                        seed,
                        step,
                        &mut open,
                        index,
                        used,
                        authorized,
                        &accounts,
                        &mut used_on,
                        &mut used_total,
                        &mut credited,
                    );
                }
                7 => {
                    let charger = chargers[rng.below(3) as usize];
                    let account = accounts[rng.below(3) as usize];
                    let before_balance = balance_of_i64(account);
                    let before_reserved = reserved_of(charger, account);
                    assert!(matches!(
                        settle_for(charger, true, account, 4, 5),
                        Err(Error::InvalidArgument(_))
                    ));
                    assert_eq!(balance_of_i64(account), before_balance);
                    assert_eq!(reserved_of(charger, account), before_reserved);
                }
                8 => {
                    let charger = chargers[rng.below(3) as usize];
                    let account = accounts[rng.below(3) as usize];
                    let held = reserved_of(charger, account);
                    let before_balance = balance_of_i64(account);
                    if held < i64::MAX {
                        assert!(matches!(
                            settle_for(charger, true, account, held + 1, 0),
                            Err(Error::InvalidArgument(_))
                        ));
                        assert_eq!(balance_of_i64(account), before_balance);
                        assert_eq!(reserved_of(charger, account), held);
                    }
                }
                _ => {
                    if open.is_empty() {
                        let stranger = account(0xFE);
                        let account = accounts[0];
                        let before_balance = balance_of_i64(account);
                        assert!(matches!(
                            settle_for(stranger, false, account, 1, 0),
                            Err(Error::Unauthorized(_))
                        ));
                        assert_eq!(balance_of_i64(account), before_balance);
                    } else {
                        let index = rng.below(open.len() as u64) as usize;
                        let call = open[index];
                        let other = chargers.into_iter().find(|charger| *charger != call.charger).unwrap();
                        let before_balance = balance_of_i64(call.account);
                        let before_reserved = reserved_of(call.charger, call.account);
                        let before_other = reserved_of(other, call.account);
                        let probe = before_other.saturating_add(1);
                        assert!(settle_for(other, true, call.account, probe, 0).is_err());
                        assert_eq!(balance_of_i64(call.account), before_balance);
                        assert_eq!(reserved_of(call.charger, call.account), before_reserved);
                        assert_eq!(reserved_of(other, call.account), before_other);
                    }
                }
            }
            assert_books(
                seed, step, initial, &open, &chargers, &accounts, &used_on, charged, used_total, credited,
            );
        }

        let mut step = 1_000u64;
        while !open.is_empty() {
            let amount = open[0].amount;
            let used = amount / 2;
            settle_open(
                seed,
                step,
                &mut open,
                0,
                used,
                true,
                &accounts,
                &mut used_on,
                &mut used_total,
                &mut credited,
            );
            step += 1;
            assert_books(
                seed, step, initial, &open, &chargers, &accounts, &used_on, charged, used_total, credited,
            );
        }
        for charger in chargers {
            for account in accounts {
                assert_eq!(reserved_of(charger, account), 0, "seed {seed}");
            }
        }
        for account in accounts {
            let spent: i128 = i128::from(initial) - i128::from(balance_of_i64(account));
            assert!(spent >= 0, "seed {seed}");
        }
        assert!(
            credited <= charged - used_total,
            "seed {seed}: credited {credited} charged {charged} used {used_total}"
        );
        assert_eq!(credited, charged - used_total, "seed {seed}");
    }

    fn balance_of_i64(account: Principal) -> i64 {
        BALANCES.with_borrow(|balances| balances.get(&account).map(|balance| balance.0).unwrap())
    }

    fn assert_books(
        seed: u64,
        step: u64,
        initial: i64,
        open: &[OpenCall],
        chargers: &[Principal],
        accounts: &[Principal],
        used_on: &[i128; 3],
        charged: i128,
        used_total: i128,
        credited: i128,
    ) {
        assert!(
            credited <= charged - used_total,
            "seed {seed} step {step}: credited {credited} charged {charged} used {used_total}"
        );
        assert_reserved_matches(seed, step, open, chargers, accounts);
        for (index, account) in accounts.iter().enumerate() {
            let open_sum: i128 = open
                .iter()
                .filter(|call| call.account == *account)
                .map(|call| i128::from(call.amount))
                .sum();
            let balance = i128::from(balance_of_i64(*account));
            assert!(balance >= 0, "seed {seed} step {step}: balance {balance}");
            assert_eq!(
                balance,
                i128::from(initial) - open_sum - used_on[index],
                "seed {seed} step {step}"
            );
        }
        for charger in chargers {
            for account in accounts {
                assert!(reserved_of(*charger, *account) >= 0, "seed {seed} step {step}");
            }
        }
    }

    fn assert_reserved_matches(
        seed: u64,
        step: u64,
        open: &[OpenCall],
        chargers: &[Principal],
        accounts: &[Principal],
    ) {
        for charger in chargers {
            for account in accounts {
                let expected: i64 = open
                    .iter()
                    .filter(|call| call.charger == *charger && call.account == *account)
                    .map(|call| call.amount)
                    .sum();
                assert_eq!(reserved_of(*charger, *account), expected, "seed {seed} step {step}");
            }
        }
    }

    fn settle_open(
        seed: u64,
        step: u64,
        open: &mut Vec<OpenCall>,
        index: usize,
        used: i64,
        authorized: bool,
        accounts: &[Principal],
        used_on: &mut [i128; 3],
        used_total: &mut i128,
        credited: &mut i128,
    ) {
        let call = open[index];
        let before_balance = balance_of_i64(call.account);
        let before_reserved = reserved_of(call.charger, call.account);
        let result = settle_for(call.charger, authorized, call.account, call.amount, used);
        assert!(result.is_ok(), "seed {seed} step {step}: {result:?}");
        let refund = call.amount - used;
        assert_eq!(balance_of_i64(call.account), before_balance + refund);
        assert_eq!(reserved_of(call.charger, call.account), before_reserved - call.amount);
        let again = settle_for(call.charger, authorized, call.account, before_reserved, 0);
        assert!(again.is_err(), "seed {seed} step {step}: a second settle wrote");
        assert_eq!(balance_of_i64(call.account), before_balance + refund);
        assert_eq!(reserved_of(call.charger, call.account), before_reserved - call.amount);
        let account_index = accounts.iter().position(|account| *account == call.account).unwrap();
        used_on[account_index] += i128::from(used);
        open.remove(index);
        *used_total += i128::from(used);
        *credited += i128::from(refund);
    }
}
