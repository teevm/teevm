//! Where payments arrive, what a stablecoin deposit is worth, and which deposits were credited.

use std::{borrow::Cow, cell::RefCell};

use candid::{CandidType, Deserialize, Principal};
use ic_cdk_management_canister::{
    EcdsaCurve, EcdsaKeyId, EcdsaPublicKeyArgs, SignWithEcdsaArgs, ecdsa_public_key, sign_with_ecdsa,
};
use ic_stable_structures::{Cell, StableBTreeMap, Storable, memory_manager::MemoryId, storable::Bound};
use teevm_ledger_api::{Error, MICRODOLLAR, MINIMUM_PURCHASE, PaymentConfig, Purchase, PurchaseResult};

use crate::{Memory, memory};

const CONFIG_MEMORY: MemoryId = MemoryId::new(1);
const CREDITED_DEPOSITS_MEMORY: MemoryId = MemoryId::new(2);
const NEW_ACCOUNT_RATE_LIMIT_MEMORY: MemoryId = MemoryId::new(7);

/// Global GCRA spacing per HTTPS outcall for claims that cannot prepay `POINTLESS_CLAIM_FEE`.
pub const NEW_ACCOUNT_OUTCALL_INTERVAL_NS: u64 = 20_000_000_000;
/// Global burst capacity in HTTPS outcalls for claims that cannot prepay `POINTLESS_CLAIM_FEE`.
pub const NEW_ACCOUNT_OUTCALL_BURST: u64 = 30;
const NEW_ACCOUNT_BURST_WINDOW_NS: u64 = NEW_ACCOUNT_OUTCALL_BURST * NEW_ACCOUNT_OUTCALL_INTERVAL_NS;
/// Per-principal cooldown for claims that cannot prepay `POINTLESS_CLAIM_FEE`.
pub const NEW_ACCOUNT_PRINCIPAL_COOLDOWN_NS: u64 = 60_000_000_000;
const MAX_TRACKED_NEW_PRINCIPALS: usize = 128;

const _: () = assert!(NEW_ACCOUNT_OUTCALL_BURST >= 2 + crate::ethereum::MAX_CLAIM_TRANSACTIONS as u64);

#[derive(Default)]
struct NewAccountPrincipalCooldowns {
    entries: Vec<(Principal, u64)>,
}

impl NewAccountPrincipalCooldowns {
    fn check(&self, account: Principal, now_ns: u64) -> Result<(), Error> {
        if self
            .entries
            .iter()
            .any(|&(principal, until_ns)| principal == account && now_ns < until_ns)
        {
            return Err(Error::PaymentFailed(
                "unpaid claim cooldown active; try again later".to_string(),
            ));
        }
        Ok(())
    }

    fn record(&mut self, account: Principal, now_ns: u64) {
        self.entries
            .retain(|&(principal, until_ns)| principal != account && now_ns < until_ns);
        if self.entries.len() == MAX_TRACKED_NEW_PRINCIPALS {
            self.entries.remove(0);
        }
        let until_ns = now_ns.saturating_add(NEW_ACCOUNT_PRINCIPAL_COOLDOWN_NS);
        self.entries.push((account, until_ns));
    }

    fn clear(&mut self, account: Principal) {
        self.entries.retain(|&(principal, _)| principal != account);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct NewAccountRateLimit {
    tat_ns: u64,
}

impl Storable for NewAccountRateLimit {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.tat_ns.to_be_bytes().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.tat_ns.to_be_bytes().to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        NewAccountRateLimit {
            tat_ns: u64::from_be_bytes(
                bytes
                    .as_ref()
                    .try_into()
                    .expect("a stored new-account rate limit is 8 bytes"),
            ),
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 8,
        is_fixed_size: true,
    };
}

impl NewAccountRateLimit {
    fn try_acquire(&mut self, now_ns: u64, outcalls: u64) -> Result<u64, Error> {
        let increment_ns = outcalls.saturating_mul(NEW_ACCOUNT_OUTCALL_INTERVAL_NS);
        let base = self.tat_ns.max(now_ns);
        let next_tat = u128::from(base) + u128::from(increment_ns);
        let limit = u128::from(now_ns) + u128::from(NEW_ACCOUNT_BURST_WINDOW_NS);
        if next_tat > limit {
            return Err(Error::PaymentFailed(
                "too many unpaid claims; try again later".to_string(),
            ));
        }
        self.tat_ns = u64::try_from(next_tat).unwrap_or(u64::MAX);
        Ok(increment_ns)
    }

    fn refund(&mut self, increment_ns: u64) {
        self.tat_ns = self.tat_ns.saturating_sub(increment_ns);
    }
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
struct StoredConfig(PaymentConfig);

impl Storable for StoredConfig {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(candid::encode_one(self).expect("the payment config encodes"))
    }

    fn into_bytes(self) -> Vec<u8> {
        candid::encode_one(&self).expect("the payment config encodes")
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        candid::decode_one(&bytes).expect("stable memory holds a payment config this canister encoded")
    }

    const BOUND: Bound = Bound::Unbounded;
}

/// A credited deposit: a 32-byte transaction hash and the index of its transfer log.
pub type DepositKey = [u8; 36];

pub fn deposit_key(transaction: &[u8; 32], log_index: u32) -> DepositKey {
    let mut key = [0; 36];
    key[..32].copy_from_slice(transaction);
    key[32..].copy_from_slice(&log_index.to_be_bytes());
    key
}

thread_local! {
    static CONFIG: RefCell<Cell<StoredConfig, Memory>> =
        RefCell::new(Cell::init(memory(CONFIG_MEMORY), StoredConfig::default()));

    /// Every deposit credited so far. A deposit is credited at most once.
    static CREDITED_DEPOSITS: RefCell<StableBTreeMap<DepositKey, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(CREDITED_DEPOSITS_MEMORY)));

    /// Global rate limiter for claims from principals without an existing account.
    static NEW_ACCOUNT_RATE_LIMIT: RefCell<Cell<NewAccountRateLimit, Memory>> =
        RefCell::new(Cell::init(memory(NEW_ACCOUNT_RATE_LIMIT_MEMORY), NewAccountRateLimit::default()));

    /// Bounded per-principal cooldown cache for principals without an existing account.
    static NEW_ACCOUNT_PRINCIPAL_COOLDOWNS: RefCell<NewAccountPrincipalCooldowns> =
        RefCell::new(NewAccountPrincipalCooldowns::default());
}

pub fn config() -> PaymentConfig {
    CONFIG.with_borrow(|config| config.get().0.clone())
}

pub fn set_config(config: PaymentConfig) -> Result<(), Error> {
    if let Some(ethereum) = &config.ethereum {
        crate::ethereum::parse_address(&ethereum.usdc_contract)?;
        crate::ethereum::parse_address(&ethereum.usdt_contract)?;
    }
    CONFIG.with_borrow_mut(|stored| stored.set(StoredConfig(config)));
    Ok(())
}

/// Microcents that `base_units` of USDC or USDT buy. A base unit is a microdollar, so this is exact.
pub fn stablecoin_value(base_units: u128) -> Result<u128, Error> {
    base_units
        .checked_mul(u128::from(MICRODOLLAR))
        .ok_or_else(|| Error::InvalidArgument(format!("{base_units} base units is too large")))
}

pub fn is_credited(key: &DepositKey) -> bool {
    CREDITED_DEPOSITS.with_borrow(|deposits| deposits.contains_key(key))
}

pub fn acquire_new_account_claim_slot(account: Principal, now_ns: u64, outcalls: u64) -> Result<u64, Error> {
    NEW_ACCOUNT_PRINCIPAL_COOLDOWNS.with_borrow(|cooldowns| cooldowns.check(account, now_ns))?;
    let reserved = NEW_ACCOUNT_RATE_LIMIT.with_borrow_mut(|stored| {
        let mut state = *stored.get();
        let reserved = state.try_acquire(now_ns, outcalls)?;
        stored.set(state);
        Ok(reserved)
    })?;
    NEW_ACCOUNT_PRINCIPAL_COOLDOWNS.with_borrow_mut(|cooldowns| cooldowns.record(account, now_ns));
    Ok(reserved)
}

pub fn refund_new_account_claim_slot(account: Principal, reserved_ns: u64) {
    NEW_ACCOUNT_PRINCIPAL_COOLDOWNS.with_borrow_mut(|cooldowns| cooldowns.clear(account));
    NEW_ACCOUNT_RATE_LIMIT.with_borrow_mut(|stored| {
        let mut state = *stored.get();
        state.refund(reserved_ns);
        stored.set(state);
    });
}

/// Credits `account` for `deposits`, which together buy `credited` microcents, optionally refunds
/// the pointless-claim fee for an existing account, and records each deposit so it is never
/// credited again. Records nothing and opens no account if the credit fails or is below the
/// minimum.
pub fn credit_claimed_deposits(
    account: Principal,
    deposits: &[DepositKey],
    credited: u128,
    refund_claim_fee: bool,
) -> PurchaseResult {
    if credited == 0 {
        return Err(Error::NothingToClaim);
    }
    if credited < u128::from(MINIMUM_PURCHASE) {
        return Err(Error::PurchaseTooSmall(credited.into()));
    }
    let amount = i64::try_from(credited).map_err(|_| {
        Error::InvalidArgument(format!(
            "a credit of {credited} microcents does not fit in a 64-bit balance"
        ))
    })?;
    let balance = if refund_claim_fee {
        crate::credit_and_refund_claim_fee(account, amount)?
    } else {
        crate::credit(account, amount)?
    };
    CREDITED_DEPOSITS.with_borrow_mut(|stored| {
        for deposit in deposits {
            stored.insert(*deposit, ());
        }
    });
    Ok(Purchase {
        credited: credited.into(),
        balance,
    })
}

/// The anonymous principal is shared by everyone, so nothing can be credited to it.
pub fn buyer() -> Result<Principal, Error> {
    let caller = ic_cdk::api::msg_caller();
    if caller == Principal::anonymous() {
        return Err(Error::Unauthorized(
            "buying credits needs an authenticated caller".to_string(),
        ));
    }
    Ok(caller)
}

fn deposit_key_id(key_name: &str) -> EcdsaKeyId {
    EcdsaKeyId {
        curve: EcdsaCurve::Secp256k1,
        name: key_name.to_string(),
    }
}

fn deposit_derivation_path(tag: &[u8], account: Principal) -> Vec<Vec<u8>> {
    vec![tag.to_vec(), account.as_slice().to_vec()]
}

/// The SEC1-compressed public key of `account`'s deposit address. The ledger canister holds the
/// matching threshold key share, so only it can spend what arrives there.
pub async fn deposit_public_key(key_name: &str, tag: &[u8], account: Principal) -> Result<Vec<u8>, Error> {
    let args = EcdsaPublicKeyArgs {
        canister_id: None,
        derivation_path: deposit_derivation_path(tag, account),
        key_id: deposit_key_id(key_name),
    };
    let response = ecdsa_public_key(&args)
        .await
        .map_err(|error| Error::PaymentFailed(format!("deriving the deposit key failed: {error}")))?;
    Ok(response.public_key)
}

/// Signs `hash` with `account`'s deposit key. Returns the 64-byte `r ‖ s` signature.
pub async fn sign_with_deposit_key(
    key_name: &str,
    tag: &[u8],
    account: Principal,
    hash: [u8; 32],
) -> Result<Vec<u8>, Error> {
    let args = SignWithEcdsaArgs {
        message_hash: hash.to_vec(),
        derivation_path: deposit_derivation_path(tag, account),
        key_id: deposit_key_id(key_name),
    };
    let response = sign_with_ecdsa(&args)
        .await
        .map_err(|error| Error::PaymentFailed(format!("signing with the deposit key failed: {error}")))?;
    Ok(response.signature)
}

#[cfg(test)]
mod tests {
    use candid::{Int, Nat};
    use teevm_ledger_api::{DOLLAR, EthereumPayments, POINTLESS_CLAIM_FEE};

    use super::*;

    #[test]
    fn a_stablecoin_base_unit_buys_a_microdollar() {
        assert_eq!(MICRODOLLAR, 100);
        assert_eq!(stablecoin_value(0), Ok(0));
        assert_eq!(stablecoin_value(1), Ok(100));
        assert_eq!(stablecoin_value(25_000_000), Ok(u128::from(25 * DOLLAR)), "25 USDC");
        assert!(matches!(stablecoin_value(u128::MAX), Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn deposit_keys_separate_transactions_and_logs() {
        let keys = [
            deposit_key(&[7; 32], 0),
            deposit_key(&[7; 32], 1),
            deposit_key(&[6; 32], 0),
        ];
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);

        let alice = Principal::self_authenticating([9]);
        let fee = i64::try_from(POINTLESS_CLAIM_FEE).unwrap();
        let minimum = u128::from(MINIMUM_PURCHASE);
        crate::credit(alice, fee).unwrap();
        crate::charge_pointless_claim(alice).unwrap();
        credit_claimed_deposits(alice, &keys[..2], minimum, true).unwrap();
        assert!(is_credited(&keys[0]) && is_credited(&keys[1]) && !is_credited(&keys[2]));
    }

    #[test]
    fn a_claim_credits_at_least_the_minimum_purchase_or_nothing() {
        let carol = Principal::self_authenticating([11]);
        let keys = [deposit_key(&[5; 32], 0), deposit_key(&[5; 32], 1)];
        let fee = i64::try_from(POINTLESS_CLAIM_FEE).unwrap();
        let minimum = u128::from(MINIMUM_PURCHASE);
        assert_eq!(MINIMUM_PURCHASE, 10 * DOLLAR);
        crate::credit(carol, fee).unwrap();
        crate::charge_pointless_claim(carol).unwrap();

        assert_eq!(
            credit_claimed_deposits(carol, &keys, minimum - 1, true),
            Err(Error::PurchaseTooSmall((minimum - 1).into()))
        );
        assert!(!is_credited(&keys[0]), "a refused claim records nothing");
        assert_eq!(
            credit_claimed_deposits(carol, &keys[..0], 0, true),
            Err(Error::NothingToClaim)
        );
        assert_eq!(crate::stored_balance(carol), Some(Int::from(0)));

        let purchase = credit_claimed_deposits(carol, &keys, minimum, true).unwrap();
        assert_eq!(purchase.credited, minimum);
        assert!(is_credited(&keys[0]) && is_credited(&keys[1]));
    }

    #[test]
    fn an_empty_payment_config_decodes_from_the_bytes_stored_at_8719e40() {
        let bytes = hex::decode(
            "4449444c036c01f79ff98607016e026c05b6a9f6dc0271c3cefe8e067199e7a4cf0878d5d3dce20871f4e2b6e70971010000",
        )
        .unwrap();
        let decoded = StoredConfig::from_bytes(std::borrow::Cow::Owned(bytes.clone()));
        assert_eq!(decoded.0, PaymentConfig::default());
        assert_eq!(candid::encode_one(&StoredConfig::default()).unwrap(), bytes);
    }

    #[test]
    fn a_config_stored_with_a_start_block_still_decodes() {
        #[derive(CandidType)]
        struct EthereumPaymentsWithStartBlock {
            rpc_url: String,
            chain_id: u64,
            ecdsa_key_name: String,
            usdc_contract: String,
            usdt_contract: String,
            start_block: u64,
        }
        #[derive(CandidType)]
        struct PaymentConfigWithStartBlock {
            ethereum: Option<EthereumPaymentsWithStartBlock>,
        }
        #[derive(CandidType)]
        struct Stored(PaymentConfigWithStartBlock);

        let stored = Stored(PaymentConfigWithStartBlock {
            ethereum: Some(EthereumPaymentsWithStartBlock {
                rpc_url: "https://example.com".to_string(),
                chain_id: 1,
                ecdsa_key_name: "key".to_string(),
                usdc_contract: format!("0x{}", "11".repeat(20)),
                usdt_contract: format!("0x{}", "22".repeat(20)),
                start_block: 7,
            }),
        });
        let decoded = StoredConfig::from_bytes(Cow::Owned(candid::encode_one(&stored).unwrap()));
        assert_eq!(
            decoded.0.ethereum,
            Some(EthereumPayments {
                rpc_url: "https://example.com".to_string(),
                chain_id: 1,
                ecdsa_key_name: "key".to_string(),
                usdc_contract: format!("0x{}", "11".repeat(20)),
                usdt_contract: format!("0x{}", "22".repeat(20)),
            })
        );
    }

    #[test]
    fn purchases_that_do_not_fit_in_an_i64_are_refused() {
        let bob = Principal::self_authenticating([10]);
        let key = deposit_key(&[8; 32], 0);
        let fee = i64::try_from(POINTLESS_CLAIM_FEE).unwrap();
        crate::credit(bob, fee).unwrap();
        crate::charge_pointless_claim(bob).unwrap();

        assert!(matches!(
            credit_claimed_deposits(bob, &[key], i64::MAX as u128 + 1, true),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!is_credited(&key), "a refused credit records no deposit");

        credit_claimed_deposits(bob, &[deposit_key(&[8; 32], 1)], u128::from(MINIMUM_PURCHASE), true).unwrap();
        assert!(
            matches!(
                credit_claimed_deposits(bob, &[key], i64::MAX as u128, true),
                Err(Error::InvalidArgument(_))
            ),
            "the balance after the credit must fit too"
        );
        assert!(!is_credited(&key));
    }

    #[test]
    fn a_claimed_credit_returns_the_fee_and_a_short_claim_keeps_it() {
        let account = Principal::self_authenticating([12]);
        let key = deposit_key(&[4; 32], 0);
        let fee = i64::try_from(POINTLESS_CLAIM_FEE).unwrap();
        let minimum = u128::from(MINIMUM_PURCHASE);
        crate::credit(account, fee).unwrap();
        crate::charge_pointless_claim(account).unwrap();
        crate::charge_pointless_claim(account).unwrap();

        assert_eq!(
            credit_claimed_deposits(account, &[key], minimum - 1, true),
            Err(Error::PurchaseTooSmall((minimum - 1).into()))
        );
        assert!(!is_credited(&key));
        assert_eq!(crate::stored_balance(account), Some(Int::from(-fee)));
        assert_eq!(
            credit_claimed_deposits(account, &[key], 0, true),
            Err(Error::NothingToClaim)
        );

        let purchase = credit_claimed_deposits(account, &[key], minimum, true).unwrap();
        assert_eq!(purchase.credited, Nat::from(MINIMUM_PURCHASE));
        assert_eq!(purchase.balance, Int::from(i64::try_from(MINIMUM_PURCHASE).unwrap()));
        assert!(is_credited(&key));
        assert_eq!(
            credit_claimed_deposits(
                Principal::self_authenticating([13]),
                &[deposit_key(&[3; 32], 0)],
                minimum,
                true,
            ),
            Err(Error::NoAccount)
        );
    }

    #[test]
    fn a_self_serve_claim_opens_a_new_account_only_at_or_above_minimum() {
        let newcomer = Principal::self_authenticating([14]);
        let key = deposit_key(&[2; 32], 0);
        let key_second = deposit_key(&[2; 32], 1);
        let minimum = u128::from(MINIMUM_PURCHASE);

        assert_eq!(crate::stored_balance(newcomer), None);
        assert_eq!(
            credit_claimed_deposits(newcomer, &[key], 0, false),
            Err(Error::NothingToClaim)
        );
        assert_eq!(
            credit_claimed_deposits(newcomer, &[key], minimum - 1, false),
            Err(Error::PurchaseTooSmall((minimum - 1).into()))
        );
        assert_eq!(crate::stored_balance(newcomer), None);
        assert!(!is_credited(&key));

        let purchase = credit_claimed_deposits(newcomer, &[key], minimum, false).unwrap();
        assert_eq!(purchase.credited, Nat::from(MINIMUM_PURCHASE));
        assert_eq!(purchase.balance, Int::from(i64::try_from(MINIMUM_PURCHASE).unwrap()));
        assert_eq!(
            crate::stored_balance(newcomer),
            Some(Int::from(i64::try_from(MINIMUM_PURCHASE).unwrap()))
        );
        assert!(is_credited(&key));

        let concurrent = credit_claimed_deposits(newcomer, &[key_second], minimum, false).unwrap();
        assert_eq!(concurrent.credited, Nat::from(MINIMUM_PURCHASE));
        assert_eq!(
            concurrent.balance,
            Int::from(2 * i64::try_from(MINIMUM_PURCHASE).unwrap())
        );
        assert!(is_credited(&key_second));
    }

    #[test]
    fn new_account_rate_limit_roundtrips_and_enforces_burst_refill_and_refund() {
        for value in [0, 1, 1_700_000_000_000_000_000, u64::MAX] {
            let state = NewAccountRateLimit { tat_ns: value };
            let bytes = state.to_bytes().into_owned();
            assert_eq!(bytes, value.to_be_bytes());
            assert_eq!(NewAccountRateLimit::from_bytes(Cow::Owned(bytes)), state);
        }

        let mut limiter = NewAccountRateLimit::default();
        let t0 = 1_000_000_000_000u64;
        for _ in 0..10 {
            let reserved = limiter.try_acquire(t0, 3).unwrap();
            assert_eq!(reserved, 3 * NEW_ACCOUNT_OUTCALL_INTERVAL_NS);
        }
        assert!(matches!(limiter.try_acquire(t0, 3), Err(Error::PaymentFailed(_))));

        let almost_ready = t0 + 3 * NEW_ACCOUNT_OUTCALL_INTERVAL_NS - 1;
        assert!(matches!(
            limiter.try_acquire(almost_ready, 3),
            Err(Error::PaymentFailed(_))
        ));

        let ready = t0 + 3 * NEW_ACCOUNT_OUTCALL_INTERVAL_NS;
        let reserved = limiter.try_acquire(ready, 3).unwrap();
        assert!(matches!(limiter.try_acquire(ready, 3), Err(Error::PaymentFailed(_))));

        limiter.refund(reserved);
        limiter.try_acquire(ready, 3).unwrap();

        let later = ready + NEW_ACCOUNT_BURST_WINDOW_NS * 2;
        limiter.try_acquire(later, 22).unwrap();
        assert!(matches!(limiter.try_acquire(later, 9), Err(Error::PaymentFailed(_))));
        limiter.try_acquire(later, 8).unwrap();

        let mut near_max = NewAccountRateLimit { tat_ns: u64::MAX - 1 };
        assert!(matches!(
            near_max.try_acquire(u64::MAX - 1, 3),
            Ok(reserved) if reserved == 3 * NEW_ACCOUNT_OUTCALL_INTERVAL_NS
        ));
        assert_eq!(near_max.tat_ns, u64::MAX);
    }

    #[test]
    fn new_account_principal_cooldown_blocks_repeats_clears_and_stays_bounded() {
        let mut cooldowns = NewAccountPrincipalCooldowns::default();
        let alice = Principal::self_authenticating([20]);
        let bob = Principal::self_authenticating([21]);
        let t0 = 1_000_000_000_000u64;

        cooldowns.check(alice, t0).unwrap();
        cooldowns.record(alice, t0);
        assert!(matches!(
            cooldowns.check(alice, t0 + NEW_ACCOUNT_PRINCIPAL_COOLDOWN_NS - 1),
            Err(Error::PaymentFailed(_))
        ));
        cooldowns.check(bob, t0).unwrap();
        cooldowns.check(alice, t0 + NEW_ACCOUNT_PRINCIPAL_COOLDOWN_NS).unwrap();

        cooldowns.record(alice, t0);
        cooldowns.clear(alice);
        cooldowns.check(alice, t0).unwrap();

        for i in 0..(MAX_TRACKED_NEW_PRINCIPALS + 10) {
            let principal = Principal::self_authenticating((i as u32).to_be_bytes());
            cooldowns.record(principal, t0);
        }
        assert_eq!(cooldowns.entries.len(), MAX_TRACKED_NEW_PRINCIPALS);
    }
}
