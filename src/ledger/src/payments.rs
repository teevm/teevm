//! What credits cost in each asset, where payments arrive, and which deposits were credited.

use std::{borrow::Cow, cell::RefCell};

use candid::{CandidType, Deserialize, Principal};
use ic_cdk_management_canister::{EcdsaCurve, EcdsaKeyId, EcdsaPublicKeyArgs, ecdsa_public_key};
use ic_stable_structures::{Cell, StableBTreeMap, Storable, memory_manager::MemoryId, storable::Bound};
use teevm_ledger_api::{Asset, Error, PaymentConfig, Purchase, PurchaseResult, Rate};

use crate::{Memory, memory};

const SETTINGS_MEMORY: MemoryId = MemoryId::new(2);
const CREDITED_DEPOSITS_MEMORY: MemoryId = MemoryId::new(3);

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
struct Settings {
    config: PaymentConfig,
    rates: Vec<Rate>,
}

impl Storable for Settings {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(candid::encode_one(self).expect("payment settings encode"))
    }

    fn into_bytes(self) -> Vec<u8> {
        candid::encode_one(&self).expect("payment settings encode")
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        candid::decode_one(&bytes).expect("stable memory holds payment settings this canister encoded")
    }

    const BOUND: Bound = Bound::Unbounded;
}

/// A deposit that was credited: a chain tag, a 32-byte transaction ID, and an output or log index.
pub type DepositKey = [u8; 37];

pub const BITCOIN: u8 = 1;
pub const ETHEREUM: u8 = 2;

pub fn deposit_key(chain: u8, transaction: &[u8; 32], index: u32) -> DepositKey {
    let mut key = [0; 37];
    key[0] = chain;
    key[1..33].copy_from_slice(transaction);
    key[33..].copy_from_slice(&index.to_be_bytes());
    key
}

thread_local! {
    static SETTINGS: RefCell<Cell<Settings, Memory>> =
        RefCell::new(Cell::init(memory(SETTINGS_MEMORY), Settings::default()));

    /// Every deposit credited so far. A deposit is credited at most once.
    static CREDITED_DEPOSITS: RefCell<StableBTreeMap<DepositKey, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(CREDITED_DEPOSITS_MEMORY)));
}

pub fn config() -> PaymentConfig {
    SETTINGS.with_borrow(|settings| settings.get().config.clone())
}

pub fn set_config(config: PaymentConfig) -> Result<(), Error> {
    if let Some(bitcoin) = &config.bitcoin
        && !(1..=144).contains(&bitcoin.min_confirmations)
    {
        return Err(Error::InvalidArgument("min_confirmations must be 1 to 144".to_string()));
    }
    if let Some(ethereum) = &config.ethereum {
        crate::ethereum::parse_address(&ethereum.usdc_contract)?;
        crate::ethereum::parse_address(&ethereum.usdt_contract)?;
    }
    SETTINGS.with_borrow_mut(|settings| {
        let rates = settings.get().rates.clone();
        settings.set(Settings { config, rates });
    });
    Ok(())
}

pub fn rates() -> Vec<Rate> {
    SETTINGS.with_borrow(|settings| settings.get().rates.clone())
}

/// Replaces every rate. An asset left out cannot be bought.
pub fn set_rates(rates: Vec<Rate>) -> Result<(), Error> {
    for (i, rate) in rates.iter().enumerate() {
        if rates[..i].iter().any(|earlier| earlier.asset == rate.asset) {
            return Err(Error::InvalidArgument(format!("{:?} has two rates", rate.asset)));
        }
        if u128::try_from(&rate.microcents_per_token.0).is_err() {
            return Err(Error::InvalidArgument(format!(
                "the {:?} rate is too large",
                rate.asset
            )));
        }
    }
    SETTINGS.with_borrow_mut(|settings| {
        let config = settings.get().config.clone();
        settings.set(Settings { config, rates });
    });
    Ok(())
}

/// Microcents per whole token of `asset`.
pub fn rate(asset: Asset) -> Result<u128, Error> {
    rates()
        .into_iter()
        .find(|rate| rate.asset == asset)
        .and_then(|rate| u128::try_from(&rate.microcents_per_token.0).ok())
        .ok_or_else(|| Error::NotAccepted(format!("there is no rate for {asset:?}")))
}

/// What `amount` base units of an asset with `decimals` buy at `rate` microcents per whole token,
/// rounded down. `None` if it overflows.
pub fn microcents(amount: u128, rate: u128, decimals: u32) -> Option<u128> {
    let unit = 10_u128.pow(decimals);
    let whole = (amount / unit).checked_mul(rate)?;
    let fraction = (amount % unit).checked_mul(rate)? / unit;
    whole.checked_add(fraction)
}

/// What `amount` base units of `asset` buy at the current rate.
pub fn quote(asset: Asset, amount: u128) -> Result<u128, Error> {
    microcents(amount, rate(asset)?, asset.decimals())
        .ok_or_else(|| Error::InvalidArgument(format!("{amount} {asset:?} base units is too large")))
}

pub fn is_credited(key: &DepositKey) -> bool {
    CREDITED_DEPOSITS.with_borrow(|deposits| deposits.contains_key(key))
}

/// Credits `account` for `deposits`, which together buy `credited` microcents, and records each
/// one so it is never credited again. Records nothing if the credit fails.
pub fn credit_deposits(account: Principal, deposits: &[DepositKey], credited: u128) -> PurchaseResult {
    if credited == 0 {
        return Err(Error::NothingToClaim);
    }
    let purchase = credit(account, credited)?;
    CREDITED_DEPOSITS.with_borrow_mut(|stored| {
        for deposit in deposits {
            stored.insert(*deposit, ());
        }
    });
    Ok(purchase)
}

pub fn credit(account: Principal, credited: u128) -> PurchaseResult {
    let balance = crate::credit(account, ledger_amount(credited)?)?;
    Ok(Purchase {
        credited: credited.into(),
        balance,
    })
}

/// Refuses a credit that `account`'s balance could not hold, without storing anything.
pub fn check_credit(account: Principal, credited: u128) -> Result<(), Error> {
    crate::credited_balance(account, ledger_amount(credited)?).map(|_| ())
}

fn ledger_amount(credited: u128) -> Result<i64, Error> {
    i64::try_from(credited).map_err(|_| {
        Error::InvalidArgument(format!(
            "a credit of {credited} microcents does not fit in a 64-bit balance"
        ))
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

/// The SEC1-compressed public key of `account`'s deposit address on `chain`. The ledger canister
/// holds the matching threshold key share, so only it can spend what arrives there.
pub async fn deposit_public_key(key_name: &str, chain: &[u8], account: Principal) -> Result<Vec<u8>, Error> {
    let args = EcdsaPublicKeyArgs {
        canister_id: None,
        derivation_path: vec![chain.to_vec(), account.as_slice().to_vec()],
        key_id: EcdsaKeyId {
            curve: EcdsaCurve::Secp256k1,
            name: key_name.to_string(),
        },
    };
    let response = ecdsa_public_key(&args)
        .await
        .map_err(|error| Error::PaymentFailed(format!("deriving the deposit key failed: {error}")))?;
    Ok(response.public_key)
}

#[cfg(test)]
mod tests {
    use candid::Nat;
    use teevm_ledger_api::DOLLAR;

    use super::*;

    #[test]
    fn purchases_round_down_to_a_microcent() {
        let usd = u128::from(DOLLAR);
        // At $3,000 per ETH a wei is worth 0.0000003 microcents, so 3,333,334 wei is the least that
        // buys one, and a gwei buys 300.
        assert_eq!(microcents(1, 3_000 * usd, 18), Some(0));
        assert_eq!(microcents(3_333_333, 3_000 * usd, 18), Some(0));
        assert_eq!(microcents(3_333_334, 3_000 * usd, 18), Some(1));
        assert_eq!(microcents(10_u128.pow(9), 3_000 * usd, 18), Some(300));
        assert_eq!(microcents(10_u128.pow(16), 3_000 * usd, 18), Some(30 * usd));
        assert_eq!(microcents(1, usd, 6), Some(100), "one USDC base unit at $1");
        assert_eq!(microcents(1, 1, 18), Some(0));
        assert_eq!(
            microcents(123_456_789, 100_000 * usd, 8),
            Some(12_345_678_900_000),
            "1.23456789 BTC at $100,000"
        );
        assert_eq!(microcents(u128::MAX, 2, 0), None);
        assert_eq!(microcents(10_u128.pow(30), 10_u128.pow(15), 18), Some(10_u128.pow(27)));
    }

    #[test]
    fn rates_are_replaced_and_must_be_unique() {
        let rate = |asset, value: u128| Rate {
            asset,
            microcents_per_token: Nat::from(value),
        };
        assert_eq!(set_rates(vec![rate(Asset::Btc, 5), rate(Asset::Icp, 7)]), Ok(()));
        assert_eq!(super::rate(Asset::Icp), Ok(7));
        assert_eq!(set_rates(vec![rate(Asset::Eth, 9)]), Ok(()));
        assert!(matches!(super::rate(Asset::Icp), Err(Error::NotAccepted(_))));
        assert!(matches!(
            set_rates(vec![rate(Asset::Eth, 1), rate(Asset::Eth, 2)]),
            Err(Error::InvalidArgument(_))
        ));
        let too_large = Rate {
            asset: Asset::Usdc,
            microcents_per_token: Nat::from(u128::MAX) + Nat::from(1_u8),
        };
        assert!(matches!(set_rates(vec![too_large]), Err(Error::InvalidArgument(_))));
        assert_eq!(super::rate(Asset::Eth), Ok(9));
    }

    #[test]
    fn deposit_keys_separate_chains_and_indexes() {
        let transaction = [7; 32];
        let keys = [
            deposit_key(BITCOIN, &transaction, 0),
            deposit_key(BITCOIN, &transaction, 1),
            deposit_key(ETHEREUM, &transaction, 0),
        ];
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);

        let alice = Principal::self_authenticating([9]);
        assert_eq!(credit_deposits(alice, &keys[..2], 0), Err(Error::NothingToClaim));
        assert!(!is_credited(&keys[0]));
        credit_deposits(alice, &keys[..2], 5).unwrap();
        assert!(is_credited(&keys[0]) && is_credited(&keys[1]) && !is_credited(&keys[2]));
    }

    #[test]
    fn purchases_that_do_not_fit_in_an_i64_are_refused() {
        let bob = Principal::self_authenticating([10]);
        let key = deposit_key(BITCOIN, &[8; 32], 0);
        let too_large = i64::MAX as u128 + 1;

        assert!(matches!(check_credit(bob, too_large), Err(Error::InvalidArgument(_))));
        assert!(matches!(
            credit_deposits(bob, &[key], too_large),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!is_credited(&key), "a refused credit records no deposit");

        assert_eq!(check_credit(bob, i64::MAX as u128), Ok(()));
        credit(bob, 1).unwrap();
        assert!(
            matches!(check_credit(bob, i64::MAX as u128), Err(Error::InvalidArgument(_))),
            "the balance after the credit must fit too"
        );
        assert!(matches!(
            credit_deposits(bob, &[key], i64::MAX as u128),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!is_credited(&key));
    }
}
