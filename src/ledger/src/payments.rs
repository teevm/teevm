//! Where payments arrive, what a stablecoin deposit is worth, and which deposits were credited.

use std::{borrow::Cow, cell::RefCell, ops::Bound as RangeBound};

use candid::{CandidType, Deserialize, Principal};
use ic_cdk_management_canister::{
    EcdsaCurve, EcdsaKeyId, EcdsaPublicKeyArgs, SignWithEcdsaArgs, ecdsa_public_key, sign_with_ecdsa,
};
use ic_stable_structures::{Cell, StableBTreeMap, Storable, memory_manager::MemoryId, storable::Bound};
use teevm_ledger_api::{
    DepositAddressEntry, Error, MAX_DEPOSIT_ADDRESSES_PAGE, MAX_WATCHER_WEBHOOK_TOKEN_LEN, MAX_WATCHER_WEBHOOK_URL_LEN,
    MICRODOLLAR, MINIMUM_PURCHASE, PaymentConfig, Purchase, PurchaseResult, WatcherWebhookConfig,
};

use crate::{Memory, memory};

const CONFIG_MEMORY: MemoryId = MemoryId::new(1);
const CREDITED_DEPOSITS_MEMORY: MemoryId = MemoryId::new(2);
const NEW_ACCOUNT_RATE_LIMIT_MEMORY: MemoryId = MemoryId::new(7);
const CHAIN_CREDITED_DEPOSITS_MEMORY: MemoryId = MemoryId::new(8);
const ETHEREUM_CLAIMED_CHAINS_MEMORY: MemoryId = MemoryId::new(9);
const DEPOSIT_ADDRESS_OWNERS_MEMORY: MemoryId = MemoryId::new(10);
const DEPOSIT_ADDRESS_LOG_MEMORY: MemoryId = MemoryId::new(11);
const CLAIMER_MEMORY: MemoryId = MemoryId::new(12);
const WATCHER_WEBHOOK_MEMORY: MemoryId = MemoryId::new(13);
const DEPOSIT_ADDRESS_WEBHOOK_RATE_LIMIT_MEMORY: MemoryId = MemoryId::new(14);
const DEPOSIT_ADDRESS_INDEX_RATE_LIMIT_MEMORY: MemoryId = MemoryId::new(15);

/// Global GCRA spacing per HTTPS outcall for claims that cannot prepay `POINTLESS_CLAIM_FEE`.
pub const NEW_ACCOUNT_OUTCALL_INTERVAL_NS: u64 = 20_000_000_000;
/// Global burst capacity in HTTPS outcalls for claims that cannot prepay `POINTLESS_CLAIM_FEE`.
pub const NEW_ACCOUNT_OUTCALL_BURST: u64 = 30;
const NEW_ACCOUNT_BURST_WINDOW_NS: u64 = NEW_ACCOUNT_OUTCALL_BURST * NEW_ACCOUNT_OUTCALL_INTERVAL_NS;
/// Global GCRA spacing per first-time unfunded `deposit_address()` webhook outcall.
pub const DEPOSIT_ADDRESS_WEBHOOK_INTERVAL_NS: u64 = 20_000_000_000;
/// Global burst capacity for first-time unfunded `deposit_address()` webhook outcalls.
pub const DEPOSIT_ADDRESS_WEBHOOK_BURST: u64 = 30;
const DEPOSIT_ADDRESS_WEBHOOK_BURST_WINDOW_NS: u64 =
    DEPOSIT_ADDRESS_WEBHOOK_BURST * DEPOSIT_ADDRESS_WEBHOOK_INTERVAL_NS;
/// Global GCRA spacing per first-time unfunded `deposit_address()` index write.
pub const DEPOSIT_ADDRESS_INDEX_INTERVAL_NS: u64 = 1_000_000_000;
/// Global burst capacity for first-time unfunded `deposit_address()` index writes.
pub const DEPOSIT_ADDRESS_INDEX_BURST: u64 = 120;
const DEPOSIT_ADDRESS_INDEX_BURST_WINDOW_NS: u64 = DEPOSIT_ADDRESS_INDEX_BURST * DEPOSIT_ADDRESS_INDEX_INTERVAL_NS;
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
        self.try_acquire_with(
            now_ns,
            outcalls,
            NEW_ACCOUNT_OUTCALL_INTERVAL_NS,
            NEW_ACCOUNT_BURST_WINDOW_NS,
            "too many unpaid claims; try again later",
        )
    }

    fn try_acquire_with(
        &mut self,
        now_ns: u64,
        outcalls: u64,
        interval_ns: u64,
        burst_window_ns: u64,
        error_message: &str,
    ) -> Result<u64, Error> {
        let increment_ns = outcalls.saturating_mul(interval_ns);
        let base = self.tat_ns.max(now_ns);
        let next_tat = u128::from(base) + u128::from(increment_ns);
        let limit = u128::from(now_ns) + u128::from(burst_window_ns);
        if next_tat > limit {
            return Err(Error::PaymentFailed(error_message.to_string()));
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

/// A credited Ethereum deposit: a 32-byte transaction hash and the index of its transfer log.
pub type DepositKey = [u8; 36];

/// A credited non-Ethereum deposit: big-endian `chain_id`, 32-byte transaction hash, and log index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChainDepositKey([u8; 44]);

impl ChainDepositKey {
    fn chain_id(&self) -> u64 {
        u64::from_be_bytes(
            self.0[..8]
                .try_into()
                .expect("a chain deposit key starts with an 8-byte chain_id"),
        )
    }

    fn range_for_chain(chain_id: u64) -> (RangeBound<Self>, RangeBound<Self>) {
        let mut min = [0u8; 44];
        min[..8].copy_from_slice(&chain_id.to_be_bytes());
        let mut max = [0xffu8; 44];
        max[..8].copy_from_slice(&chain_id.to_be_bytes());
        (RangeBound::Included(Self(min)), RangeBound::Included(Self(max)))
    }
}

impl Storable for ChainDepositKey {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&self.0)
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0.to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Self(
            bytes
                .as_ref()
                .try_into()
                .expect("a stored chain deposit key is 44 bytes"),
        )
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 44,
        is_fixed_size: true,
    };
}

/// A credited deposit scoped to its chain's deduplication store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimedDeposit {
    Ethereum { chain_id: u64, key: DepositKey },
    Chain(ChainDepositKey),
}

pub fn deposit_key(transaction: &[u8; 32], log_index: u32) -> DepositKey {
    let mut key = [0; 36];
    key[..32].copy_from_slice(transaction);
    key[32..].copy_from_slice(&log_index.to_be_bytes());
    key
}

pub fn chain_deposit_key(chain_id: u64, transaction: &[u8; 32], log_index: u32) -> ChainDepositKey {
    let mut key = [0; 44];
    key[..8].copy_from_slice(&chain_id.to_be_bytes());
    key[8..40].copy_from_slice(transaction);
    key[40..].copy_from_slice(&log_index.to_be_bytes());
    ChainDepositKey(key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredDepositAddress {
    address: [u8; 20],
    account: Principal,
}

impl Storable for StoredDepositAddress {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        let account = self.account.as_slice();
        let mut bytes = Vec::with_capacity(20 + account.len());
        bytes.extend_from_slice(&self.address);
        bytes.extend_from_slice(account);
        Cow::Owned(bytes)
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let bytes = bytes.as_ref();
        assert!(
            bytes.len() >= 20 && bytes.len() <= 20 + Principal::MAX_LENGTH_IN_BYTES,
            "a stored deposit address entry has invalid length {}",
            bytes.len()
        );
        let address: [u8; 20] = bytes[..20]
            .try_into()
            .expect("a stored deposit address starts with 20 bytes");
        let account = Principal::from_slice(&bytes[20..]);
        Self { address, account }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 20 + Principal::MAX_LENGTH_IN_BYTES as u32,
        is_fixed_size: false,
    };
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct StoredClaimer(Option<Principal>);

impl Storable for StoredClaimer {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        match self.0 {
            None => Cow::Borrowed(&[0]),
            Some(principal) => {
                let slice = principal.as_slice();
                let mut bytes = Vec::with_capacity(1 + slice.len());
                bytes.push(1);
                bytes.extend_from_slice(slice);
                Cow::Owned(bytes)
            }
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        match bytes.as_ref() {
            [0] => Self(None),
            [1, rest @ ..] if rest.len() <= Principal::MAX_LENGTH_IN_BYTES => Self(Some(Principal::from_slice(rest))),
            other => panic!("a stored claimer has invalid encoding (len {})", other.len()),
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 1 + Principal::MAX_LENGTH_IN_BYTES as u32,
        is_fixed_size: false,
    };
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
struct StoredWatcherWebhookConfig(Option<WatcherWebhookConfig>);

impl Storable for StoredWatcherWebhookConfig {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(candid::encode_one(self).expect("the watcher webhook config encodes"))
    }

    fn into_bytes(self) -> Vec<u8> {
        candid::encode_one(&self).expect("the watcher webhook config encodes")
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        candid::decode_one(&bytes).expect("stable memory holds a watcher webhook config this canister encoded")
    }

    const BOUND: Bound = Bound::Unbounded;
}

thread_local! {
    static CONFIG: RefCell<Cell<StoredConfig, Memory>> =
        RefCell::new(Cell::init(memory(CONFIG_MEMORY), StoredConfig::default()));

    /// Every Ethereum deposit credited so far. A deposit is credited at most once.
    static CREDITED_DEPOSITS: RefCell<StableBTreeMap<DepositKey, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(CREDITED_DEPOSITS_MEMORY)));

    /// Global rate limiter for claims from principals without an existing account.
    static NEW_ACCOUNT_RATE_LIMIT: RefCell<Cell<NewAccountRateLimit, Memory>> =
        RefCell::new(Cell::init(memory(NEW_ACCOUNT_RATE_LIMIT_MEMORY), NewAccountRateLimit::default()));

    /// Dedicated global rate limiter for first-time `deposit_address()` webhook outcalls from
    /// unfunded, non-controller principals. Kept separate from `NEW_ACCOUNT_RATE_LIMIT` so
    /// `deposit_address()` bursts never consume manual claim slots.
    static DEPOSIT_ADDRESS_WEBHOOK_RATE_LIMIT: RefCell<Cell<NewAccountRateLimit, Memory>> = RefCell::new(Cell::init(
        memory(DEPOSIT_ADDRESS_WEBHOOK_RATE_LIMIT_MEMORY),
        NewAccountRateLimit::default(),
    ));

    /// Dedicated global rate limiter for first-time `deposit_address()` index writes from
    /// unfunded, non-controller principals, preventing unbounded stable-memory growth without
    /// silently dropping discovery on successful `deposit_address()` replies.
    static DEPOSIT_ADDRESS_INDEX_RATE_LIMIT: RefCell<Cell<NewAccountRateLimit, Memory>> = RefCell::new(Cell::init(
        memory(DEPOSIT_ADDRESS_INDEX_RATE_LIMIT_MEMORY),
        NewAccountRateLimit::default(),
    ));

    /// Bounded per-principal cooldown cache for principals without an existing account.
    static NEW_ACCOUNT_PRINCIPAL_COOLDOWNS: RefCell<NewAccountPrincipalCooldowns> =
        RefCell::new(NewAccountPrincipalCooldowns::default());

    /// Every non-Ethereum deposit credited so far, keyed by `(chain_id, tx_hash, log_index)`.
    static CHAIN_CREDITED_DEPOSITS: RefCell<StableBTreeMap<ChainDepositKey, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(CHAIN_CREDITED_DEPOSITS_MEMORY)));

    /// Chain IDs that have credited deposits stored in `CREDITED_DEPOSITS` (Memory 2).
    static ETHEREUM_CLAIMED_CHAINS: RefCell<StableBTreeMap<u64, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(ETHEREUM_CLAIMED_CHAINS_MEMORY)));

    /// Every deposit address handed out by `deposit_address()`, mapped to its owning principal.
    static DEPOSIT_ADDRESS_OWNERS: RefCell<StableBTreeMap<[u8; 20], Principal, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(DEPOSIT_ADDRESS_OWNERS_MEMORY)));

    /// Append-only sequence log of indexed deposit addresses for incremental watcher sync.
    static DEPOSIT_ADDRESS_LOG: RefCell<StableBTreeMap<u64, StoredDepositAddress, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(DEPOSIT_ADDRESS_LOG_MEMORY)));

    /// Optional delegated claimer principal authorized to sync deposit addresses and claim deposits.
    static CLAIMER: RefCell<Cell<StoredClaimer, Memory>> =
        RefCell::new(Cell::init(memory(CLAIMER_MEMORY), StoredClaimer::default()));

    /// Optional watcher webhook configuration notified on first-time `deposit_address()` creation.
    static WATCHER_WEBHOOK: RefCell<Cell<StoredWatcherWebhookConfig, Memory>> =
        RefCell::new(Cell::init(memory(WATCHER_WEBHOOK_MEMORY), StoredWatcherWebhookConfig::default()));
}

pub fn config() -> PaymentConfig {
    CONFIG.with_borrow(|config| config.get().0.clone())
}

pub fn claimer() -> Option<Principal> {
    CLAIMER.with_borrow(|claimer| claimer.get().0)
}

pub fn set_claimer(claimer: Option<Principal>) -> Result<(), Error> {
    if claimer == Some(Principal::anonymous()) {
        return Err(Error::InvalidArgument(
            "the anonymous principal cannot be the claimer".to_string(),
        ));
    }
    CLAIMER.with_borrow_mut(|stored| stored.set(StoredClaimer(claimer)));
    Ok(())
}

fn validate_port(port: &str) -> Result<(), Error> {
    if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidArgument(
            "watcher webhook url has an invalid port".to_string(),
        ));
    }
    port.parse::<u16>()
        .map_err(|_| Error::InvalidArgument("watcher webhook url port is out of range".to_string()))?;
    Ok(())
}

fn validate_hostname(host: &str) -> Result<(), Error> {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(Error::InvalidArgument(
            "watcher webhook url has an invalid host".to_string(),
        ));
    }
    let mut all_numeric = true;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidArgument(
                "watcher webhook url has an invalid host".to_string(),
            ));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(Error::InvalidArgument(
                "watcher webhook url has an invalid host".to_string(),
            ));
        }
        if !bytes.iter().all(|b| b.is_ascii_digit()) {
            all_numeric = false;
        }
    }
    if all_numeric && host.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(Error::InvalidArgument(
            "watcher webhook url has an invalid IPv4 host".to_string(),
        ));
    }
    Ok(())
}

fn validate_watcher_webhook(config: &WatcherWebhookConfig) -> Result<(), Error> {
    if config.url.len() > MAX_WATCHER_WEBHOOK_URL_LEN {
        return Err(Error::InvalidArgument(format!(
            "watcher webhook url exceeds {MAX_WATCHER_WEBHOOK_URL_LEN} bytes"
        )));
    }
    let Some(rest) = config.url.strip_prefix("https://") else {
        return Err(Error::InvalidArgument(
            "watcher webhook url must start with https://".to_string(),
        ));
    };
    if rest.is_empty() || !config.url.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::InvalidArgument(
            "watcher webhook url must be a valid https:// URL".to_string(),
        ));
    }
    let split_at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split_at];
    let suffix = &rest[split_at..];
    if suffix.contains('#') {
        return Err(Error::InvalidArgument(
            "watcher webhook url must not contain a fragment".to_string(),
        ));
    }
    if suffix
        .bytes()
        .any(|b| matches!(b, b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'))
    {
        return Err(Error::InvalidArgument(
            "watcher webhook url contains invalid path or query characters".to_string(),
        ));
    }
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::InvalidArgument(
            "watcher webhook url must have a host without userinfo".to_string(),
        ));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, after_close)) = after_open.split_once(']') else {
            return Err(Error::InvalidArgument(
                "watcher webhook url has an unclosed IPv6 host".to_string(),
            ));
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(Error::InvalidArgument(
                "watcher webhook url has an invalid IPv6 host".to_string(),
            ));
        }
        if !after_close.is_empty() {
            let Some(port) = after_close.strip_prefix(':') else {
                return Err(Error::InvalidArgument(
                    "watcher webhook url has invalid characters after IPv6 host".to_string(),
                ));
            };
            validate_port(port)?;
        }
    } else {
        if authority.contains(['[', ']']) {
            return Err(Error::InvalidArgument(
                "watcher webhook url has an invalid host".to_string(),
            ));
        }
        if let Some((host, port)) = authority.split_once(':') {
            validate_hostname(host)?;
            validate_port(port)?;
        } else {
            validate_hostname(authority)?;
        }
    }
    if config.bearer_token.is_empty() {
        return Err(Error::InvalidArgument(
            "watcher webhook bearer_token must not be empty".to_string(),
        ));
    }
    if config.bearer_token.len() > MAX_WATCHER_WEBHOOK_TOKEN_LEN {
        return Err(Error::InvalidArgument(format!(
            "watcher webhook bearer_token exceeds {MAX_WATCHER_WEBHOOK_TOKEN_LEN} bytes"
        )));
    }
    if !config.bearer_token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::InvalidArgument(
            "watcher webhook bearer_token must contain printable non-whitespace ASCII only".to_string(),
        ));
    }
    Ok(())
}

pub fn set_watcher_webhook(config: Option<WatcherWebhookConfig>) -> Result<(), Error> {
    if let Some(webhook) = &config {
        validate_watcher_webhook(webhook)?;
    }
    WATCHER_WEBHOOK.with_borrow_mut(|stored| stored.set(StoredWatcherWebhookConfig(config)));
    Ok(())
}

pub fn watcher_webhook_url() -> Option<String> {
    WATCHER_WEBHOOK.with_borrow(|stored| stored.get().0.as_ref().map(|w| w.url.clone()))
}

pub fn watcher_webhook_config() -> Option<WatcherWebhookConfig> {
    WATCHER_WEBHOOK.with_borrow(|stored| stored.get().0.clone())
}

fn is_deposit_address_recorded(address: &[u8; 20], account: Principal) -> Result<bool, Error> {
    match DEPOSIT_ADDRESS_OWNERS.with_borrow(|owners| owners.get(address)) {
        None => Ok(false),
        Some(existing) if existing == account => Ok(true),
        Some(_) => Err(Error::PaymentFailed(
            "deposit address is already indexed for another account".to_string(),
        )),
    }
}

/// Records `(address, account)` in the deposit address index and append-only sequence log if not
/// already recorded for `account`. Returns `Ok(true)` if newly inserted, `Ok(false)` if already
/// indexed for `account`.
pub fn record_deposit_address(address: [u8; 20], account: Principal) -> Result<bool, Error> {
    if is_deposit_address_recorded(&address, account)? {
        return Ok(false);
    }
    let next_seq = DEPOSIT_ADDRESS_LOG.with_borrow(|log| match log.last_key_value() {
        None => Ok(0),
        Some((last_seq, _)) => last_seq
            .checked_add(1)
            .ok_or_else(|| Error::PaymentFailed("deposit address sequence overflow".to_string())),
    })?;
    DEPOSIT_ADDRESS_OWNERS.with_borrow_mut(|owners| {
        owners.insert(address, account);
    });
    DEPOSIT_ADDRESS_LOG.with_borrow_mut(|log| {
        log.insert(next_seq, StoredDepositAddress { address, account });
    });
    Ok(true)
}

/// Outcome of registering `(address, account)` on `deposit_address()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositAddressRegistration {
    /// Already indexed for `account`; no index write or webhook outcall needed.
    AlreadyIndexed,
    /// Newly written to the index (discoverable via `deposit_addresses_since`). `notify_webhook`
    /// is `true` only when a webhook is configured and either the caller is exempt or a slot was
    /// acquired from `DEPOSIT_ADDRESS_WEBHOOK_RATE_LIMIT`.
    Indexed { notify_webhook: bool },
}

/// Atomically checks idempotency, enforces the dedicated `DEPOSIT_ADDRESS_INDEX_RATE_LIMIT` and
/// `DEPOSIT_ADDRESS_WEBHOOK_RATE_LIMIT` for callers that are neither controllers nor funded
/// accounts (`balance >= CLAIM_FEE`), and records `(address, account)`.
///
/// Every `Ok` return guarantees `(address, account)` is present in `DEPOSIT_ADDRESS_OWNERS` and
/// `DEPOSIT_ADDRESS_LOG` so `deposit_addresses_since` backfill can discover it even when the
/// webhook outcall budget is exhausted. If the higher index-write budget is exhausted, returns a
/// retryable `Error::PaymentFailed` without writing to the index or consuming a webhook slot.
pub fn register_deposit_address(
    address: [u8; 20],
    account: Principal,
    exempt_from_rate_limit: bool,
    webhook_configured: bool,
    now_ns: u64,
) -> Result<DepositAddressRegistration, Error> {
    if is_deposit_address_recorded(&address, account)? {
        return Ok(DepositAddressRegistration::AlreadyIndexed);
    }
    if DEPOSIT_ADDRESS_LOG
        .with_borrow(|log| log.last_key_value().map(|(seq, _)| seq))
        .is_some_and(|last_seq| last_seq.checked_add(1).is_none())
    {
        return Err(Error::PaymentFailed("deposit address sequence overflow".to_string()));
    }
    if !exempt_from_rate_limit {
        acquire_deposit_address_index_slot(now_ns)?;
    }
    record_deposit_address(address, account)?;
    let notify_webhook =
        webhook_configured && (exempt_from_rate_limit || try_acquire_deposit_address_webhook_slot(now_ns));
    Ok(DepositAddressRegistration::Indexed { notify_webhook })
}

/// Returns indexed deposit addresses with `seq >= since_seq`, clamped to
/// [`MAX_DEPOSIT_ADDRESSES_PAGE`].
pub fn deposit_addresses_since(since_seq: u64, limit: u32) -> Vec<DepositAddressEntry> {
    let max_items = usize::try_from(limit.min(MAX_DEPOSIT_ADDRESSES_PAGE)).unwrap_or(0);
    if max_items == 0 {
        return Vec::new();
    }
    DEPOSIT_ADDRESS_LOG.with_borrow(|log| {
        log.range(since_seq..)
            .take(max_items)
            .map(|entry| {
                let seq = *entry.key();
                let stored = entry.value();
                DepositAddressEntry {
                    seq,
                    eth_address: format!("0x{}", hex::encode(stored.address)),
                    account: stored.account,
                }
            })
            .collect()
    })
}

#[cfg(test)]
pub fn deposit_address_owner(address: &[u8; 20]) -> Option<Principal> {
    DEPOSIT_ADDRESS_OWNERS.with_borrow(|owners| owners.get(address))
}

/// Attributes pre-upgrade Memory 2 records to the stored `ethereum.chain_id` when Memory 9 is still
/// empty.
pub fn sync_legacy_ethereum_chain() {
    let has_legacy = CREDITED_DEPOSITS.with_borrow(|deposits| !deposits.is_empty());
    let has_recorded = ETHEREUM_CLAIMED_CHAINS.with_borrow(|chains| !chains.is_empty());
    if has_legacy
        && !has_recorded
        && let Some(ethereum) = config().ethereum
    {
        ETHEREUM_CLAIMED_CHAINS.with_borrow_mut(|chains| {
            chains.insert(ethereum.chain_id, ());
        });
    }
}

fn has_chain_claims(chain_id: u64) -> bool {
    CHAIN_CREDITED_DEPOSITS.with_borrow(|deposits| {
        deposits
            .range(ChainDepositKey::range_for_chain(chain_id))
            .next()
            .is_some()
    })
}

fn has_other_chain_claims(chain_id: u64) -> bool {
    CHAIN_CREDITED_DEPOSITS.with_borrow(|deposits| {
        let Some((first, _)) = deposits.first_key_value() else {
            return false;
        };
        if first.chain_id() != chain_id {
            return true;
        }
        deposits
            .last_key_value()
            .is_some_and(|(last, _)| last.chain_id() != chain_id)
    })
}

fn validate_contract(address: &str) -> Result<(), Error> {
    if crate::ethereum::parse_address(address)? == [0; 20] {
        return Err(Error::InvalidArgument(
            "contract address cannot be the zero address".to_string(),
        ));
    }
    Ok(())
}

/// Attributes pre-upgrade Memory 2 records to `chain_id` when Memory 2 is non-empty and Memory 9 is
/// still empty (e.g., payments were disabled before upgrading). Idempotent if already attributed to
/// `chain_id`; refuses changing an existing attribution or colliding with Memory 8 claims.
pub fn set_legacy_ethereum_chain(chain_id: u64) -> Result<(), Error> {
    sync_legacy_ethereum_chain();
    let has_eth_claims = CREDITED_DEPOSITS.with_borrow(|deposits| !deposits.is_empty());
    if !has_eth_claims {
        return Err(Error::InvalidArgument(
            "there are no legacy Ethereum claimed deposits to attribute".to_string(),
        ));
    }
    if ETHEREUM_CLAIMED_CHAINS.with_borrow(|chains| chains.contains_key(&chain_id)) {
        return Ok(());
    }
    if ETHEREUM_CLAIMED_CHAINS.with_borrow(|chains| !chains.is_empty()) {
        return Err(Error::InvalidArgument(
            "legacy Ethereum claimed deposits are already attributed to another chain_id".to_string(),
        ));
    }
    if has_chain_claims(chain_id) {
        return Err(Error::InvalidArgument(format!(
            "chain_id {chain_id} already has credited deposits under base"
        )));
    }
    ETHEREUM_CLAIMED_CHAINS.with_borrow_mut(|chains| {
        chains.insert(chain_id, ());
    });
    Ok(())
}

pub fn set_config(config: PaymentConfig) -> Result<(), Error> {
    sync_legacy_ethereum_chain();
    if let Some(ethereum) = &config.ethereum {
        validate_contract(&ethereum.usdc_contract)?;
        validate_contract(&ethereum.usdt_contract)?;
    }
    if let Some(base) = &config.base {
        validate_contract(&base.usdc_contract)?;
    }
    if let (Some(ethereum), Some(base)) = (&config.ethereum, &config.base) {
        if ethereum.ecdsa_key_name != base.ecdsa_key_name {
            return Err(Error::InvalidArgument(
                "ethereum and base must use the same ecdsa_key_name".to_string(),
            ));
        }
        if ethereum.chain_id == base.chain_id {
            return Err(Error::InvalidArgument(
                "ethereum and base must use distinct chain_id values".to_string(),
            ));
        }
    }
    let has_eth_claims = CREDITED_DEPOSITS.with_borrow(|deposits| !deposits.is_empty());
    if has_eth_claims {
        let recorded_empty = ETHEREUM_CLAIMED_CHAINS.with_borrow(|chains| chains.is_empty());
        if recorded_empty {
            if config.ethereum.is_some() || config.base.is_some() {
                return Err(Error::InvalidArgument(
                    "cannot configure payment chains while legacy Ethereum claimed deposits have no recorded chain_id; call set_legacy_ethereum_chain first"
                        .to_string(),
                ));
            }
        } else {
            if let Some(base) = &config.base
                && ETHEREUM_CLAIMED_CHAINS.with_borrow(|chains| chains.contains_key(&base.chain_id))
            {
                return Err(Error::InvalidArgument(format!(
                    "chain_id {} already has credited deposits under ethereum and cannot be moved to base",
                    base.chain_id
                )));
            }
            if let Some(ethereum) = &config.ethereum
                && !ETHEREUM_CLAIMED_CHAINS.with_borrow(|chains| chains.contains_key(&ethereum.chain_id))
            {
                return Err(Error::InvalidArgument(format!(
                    "cannot change ethereum chain_id to {} while credited deposits exist for another chain",
                    ethereum.chain_id
                )));
            }
        }
    }
    if let Some(ethereum) = &config.ethereum
        && has_chain_claims(ethereum.chain_id)
    {
        return Err(Error::InvalidArgument(format!(
            "chain_id {} already has credited deposits under base and cannot be moved to ethereum",
            ethereum.chain_id
        )));
    }
    if let Some(base) = &config.base
        && has_other_chain_claims(base.chain_id)
    {
        return Err(Error::InvalidArgument(format!(
            "cannot change base chain_id to {} while credited deposits exist for another chain",
            base.chain_id
        )));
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

pub fn is_credited(deposit: &ClaimedDeposit) -> bool {
    match deposit {
        ClaimedDeposit::Ethereum { key, .. } => CREDITED_DEPOSITS.with_borrow(|deposits| deposits.contains_key(key)),
        ClaimedDeposit::Chain(key) => CHAIN_CREDITED_DEPOSITS.with_borrow(|deposits| deposits.contains_key(key)),
    }
}

fn acquire_deposit_address_index_slot(now_ns: u64) -> Result<(), Error> {
    DEPOSIT_ADDRESS_INDEX_RATE_LIMIT.with_borrow_mut(|stored| {
        let mut state = *stored.get();
        state.try_acquire_with(
            now_ns,
            1,
            DEPOSIT_ADDRESS_INDEX_INTERVAL_NS,
            DEPOSIT_ADDRESS_INDEX_BURST_WINDOW_NS,
            "too many new deposit addresses; try again later",
        )?;
        stored.set(state);
        Ok(())
    })
}

fn try_acquire_deposit_address_webhook_slot(now_ns: u64) -> bool {
    DEPOSIT_ADDRESS_WEBHOOK_RATE_LIMIT.with_borrow_mut(|stored| {
        let mut state = *stored.get();
        if state
            .try_acquire_with(
                now_ns,
                1,
                DEPOSIT_ADDRESS_WEBHOOK_INTERVAL_NS,
                DEPOSIT_ADDRESS_WEBHOOK_BURST_WINDOW_NS,
                "too many deposit address webhook notifications; try again later",
            )
            .is_err()
        {
            return false;
        }
        stored.set(state);
        true
    })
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
    deposits: &[ClaimedDeposit],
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
    for deposit in deposits {
        match deposit {
            ClaimedDeposit::Ethereum { chain_id, key } => {
                CREDITED_DEPOSITS.with_borrow_mut(|stored| {
                    stored.insert(*key, ());
                });
                ETHEREUM_CLAIMED_CHAINS.with_borrow_mut(|chains| {
                    chains.insert(*chain_id, ());
                });
            }
            ClaimedDeposit::Chain(key) => {
                CHAIN_CREDITED_DEPOSITS.with_borrow_mut(|stored| {
                    stored.insert(*key, ());
                });
            }
        }
    }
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
    use teevm_ledger_api::{
        BASE_CHAIN_ID, BASE_USDC_CONTRACT, BasePayments, DOLLAR, EthereumPayments, POINTLESS_CLAIM_FEE,
    };

    use super::*;

    fn eth_key(transaction: &[u8; 32], log_index: u32) -> ClaimedDeposit {
        ClaimedDeposit::Ethereum {
            chain_id: 1,
            key: deposit_key(transaction, log_index),
        }
    }

    fn chain_key(chain_id: u64, transaction: &[u8; 32], log_index: u32) -> ClaimedDeposit {
        ClaimedDeposit::Chain(chain_deposit_key(chain_id, transaction, log_index))
    }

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
        let keys = [eth_key(&[7; 32], 0), eth_key(&[7; 32], 1), eth_key(&[6; 32], 0)];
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
    fn deposit_keys_are_isolated_across_chains() {
        let tx = [0x42; 32];
        let eth = eth_key(&tx, 0);
        let base = chain_key(BASE_CHAIN_ID, &tx, 0);
        let other_chain = chain_key(10, &tx, 0);

        let alice = Principal::self_authenticating([19]);
        let fee = i64::try_from(POINTLESS_CLAIM_FEE).unwrap();
        let minimum = u128::from(MINIMUM_PURCHASE);
        crate::credit(alice, fee).unwrap();
        crate::charge_pointless_claim(alice).unwrap();

        credit_claimed_deposits(alice, &[eth], minimum, true).unwrap();
        assert!(is_credited(&eth));
        assert!(!is_credited(&base));
        assert!(!is_credited(&other_chain));

        crate::charge_pointless_claim(alice).unwrap();
        credit_claimed_deposits(alice, &[base], minimum, true).unwrap();
        assert!(is_credited(&eth));
        assert!(is_credited(&base));
        assert!(!is_credited(&other_chain));

        let restored = ChainDepositKey::from_bytes(chain_deposit_key(BASE_CHAIN_ID, &tx, 0).to_bytes());
        assert_eq!(restored, chain_deposit_key(BASE_CHAIN_ID, &tx, 0));
    }

    #[test]
    fn a_claim_credits_at_least_the_minimum_purchase_or_nothing() {
        let carol = Principal::self_authenticating([11]);
        let keys = [eth_key(&[5; 32], 0), eth_key(&[5; 32], 1)];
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
        let decoded = StoredConfig::from_bytes(std::borrow::Cow::Owned(bytes));
        assert_eq!(decoded.0, PaymentConfig::default());
        assert_eq!(decoded.0.ethereum, None);
        assert_eq!(decoded.0.base, None);
    }

    #[test]
    fn a_main_ethereum_only_payment_config_decodes_with_base_none() {
        #[derive(CandidType)]
        struct LegacyPaymentConfig {
            ethereum: Option<EthereumPayments>,
        }
        #[derive(CandidType)]
        struct LegacyStored(LegacyPaymentConfig);

        let ethereum = EthereumPayments {
            rpc_url: "https://example.com".to_string(),
            chain_id: 1,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: format!("0x{}", "11".repeat(20)),
            usdt_contract: format!("0x{}", "22".repeat(20)),
        };
        let legacy_bytes = candid::encode_one(LegacyStored(LegacyPaymentConfig {
            ethereum: Some(ethereum.clone()),
        }))
        .unwrap();
        let decoded = StoredConfig::from_bytes(Cow::Owned(legacy_bytes));
        assert_eq!(decoded.0.ethereum, Some(ethereum));
        assert_eq!(decoded.0.base, None);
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
        assert_eq!(decoded.0.base, None);
    }

    #[test]
    fn set_config_validates_base_and_cross_chain_invariants() {
        let ethereum = EthereumPayments {
            rpc_url: "https://eth.example".to_string(),
            chain_id: 1,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: format!("0x{}", "11".repeat(20)),
            usdt_contract: format!("0x{}", "22".repeat(20)),
        };
        let base = BasePayments {
            rpc_url: "https://base.example".to_string(),
            chain_id: BASE_CHAIN_ID,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: BASE_USDC_CONTRACT.to_string(),
        };

        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: None,
                base: Some(BasePayments {
                    usdc_contract: "not-hex".to_string(),
                    ..base.clone()
                }),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: None,
                base: Some(BasePayments {
                    usdc_contract: format!("0x{}", "00".repeat(20)),
                    ..base.clone()
                }),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: Some(ethereum.clone()),
                base: Some(BasePayments {
                    ecdsa_key_name: "other_key".to_string(),
                    ..base.clone()
                }),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: Some(ethereum.clone()),
                base: Some(BasePayments {
                    chain_id: ethereum.chain_id,
                    ..base.clone()
                }),
            }),
            Err(Error::InvalidArgument(_))
        ));

        let both = PaymentConfig {
            ethereum: Some(ethereum),
            base: Some(base),
        };
        assert_eq!(set_config(both.clone()), Ok(()));
        assert_eq!(config(), both);
    }

    #[test]
    fn set_config_rejects_moving_claimed_chains_between_fields_and_changing_ethereum_chain() {
        CREDITED_DEPOSITS.with_borrow_mut(|deposits| deposits.clear_new());
        CHAIN_CREDITED_DEPOSITS.with_borrow_mut(|deposits| deposits.clear_new());
        ETHEREUM_CLAIMED_CHAINS.with_borrow_mut(|chains| chains.clear_new());
        CONFIG.with_borrow_mut(|stored| stored.set(StoredConfig::default()));

        let eth_for = |chain_id| EthereumPayments {
            rpc_url: "https://eth.example".to_string(),
            chain_id,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: format!("0x{}", "11".repeat(20)),
            usdt_contract: format!("0x{}", "22".repeat(20)),
        };
        let base_for = |chain_id| BasePayments {
            rpc_url: "https://base.example".to_string(),
            chain_id,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: BASE_USDC_CONTRACT.to_string(),
        };

        let alice = Principal::self_authenticating([29]);
        let fee = i64::try_from(POINTLESS_CLAIM_FEE).unwrap();
        let minimum = u128::from(MINIMUM_PURCHASE);
        crate::credit(alice, fee).unwrap();

        set_config(PaymentConfig {
            ethereum: Some(eth_for(BASE_CHAIN_ID)),
            base: None,
        })
        .unwrap();
        assert_eq!(
            set_config(PaymentConfig {
                ethereum: None,
                base: Some(base_for(BASE_CHAIN_ID)),
            }),
            Ok(()),
            "moving an unclaimed chain is allowed"
        );

        set_config(PaymentConfig {
            ethereum: Some(eth_for(BASE_CHAIN_ID)),
            base: None,
        })
        .unwrap();
        crate::charge_pointless_claim(alice).unwrap();
        credit_claimed_deposits(
            alice,
            &[ClaimedDeposit::Ethereum {
                chain_id: BASE_CHAIN_ID,
                key: deposit_key(&[0x55; 32], 0),
            }],
            minimum,
            true,
        )
        .unwrap();

        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: None,
                base: Some(base_for(BASE_CHAIN_ID)),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(1)),
                base: None,
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(set_config(PaymentConfig::default()), Ok(()));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: None,
                base: Some(base_for(BASE_CHAIN_ID)),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(BASE_CHAIN_ID)),
                base: Some(base_for(10)),
            }),
            Ok(())
        );

        crate::charge_pointless_claim(alice).unwrap();
        credit_claimed_deposits(alice, &[chain_key(10, &[0x66; 32], 0)], minimum, true).unwrap();
        assert!(has_chain_claims(10));
        assert!(!has_chain_claims(9));
        assert!(!has_chain_claims(11));
        assert!(!has_other_chain_claims(10));
        assert!(has_other_chain_claims(BASE_CHAIN_ID));

        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(BASE_CHAIN_ID)),
                base: Some(base_for(999)),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(BASE_CHAIN_ID)),
                base: Some(BasePayments {
                    rpc_url: "https://base-alt.example".to_string(),
                    ..base_for(10)
                }),
            }),
            Ok(())
        );

        CREDITED_DEPOSITS.with_borrow_mut(|deposits| deposits.clear_new());
        ETHEREUM_CLAIMED_CHAINS.with_borrow_mut(|chains| chains.clear_new());
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(10)),
                base: None,
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(set_config(PaymentConfig::default()), Ok(()));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: None,
                base: Some(base_for(BASE_CHAIN_ID)),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(10)),
                base: None,
            }),
            Err(Error::InvalidArgument(_))
        ));

        CREDITED_DEPOSITS.with_borrow_mut(|deposits| {
            deposits.insert(deposit_key(&[0x77; 32], 0), ());
        });
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: None,
                base: Some(base_for(10)),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(1)),
                base: None,
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(set_legacy_ethereum_chain(10), Err(Error::InvalidArgument(_))));
        assert_eq!(set_legacy_ethereum_chain(1), Ok(()));
        assert_eq!(set_legacy_ethereum_chain(1), Ok(()));
        assert!(matches!(set_legacy_ethereum_chain(2), Err(Error::InvalidArgument(_))));
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(1)),
                base: Some(base_for(BASE_CHAIN_ID)),
            }),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            set_config(PaymentConfig {
                ethereum: Some(eth_for(1)),
                base: Some(base_for(10)),
            }),
            Ok(())
        );
        assert!(matches!(
            set_config(PaymentConfig {
                ethereum: None,
                base: Some(base_for(1)),
            }),
            Err(Error::InvalidArgument(_))
        ));

        CREDITED_DEPOSITS.with_borrow_mut(|deposits| deposits.clear_new());
        CHAIN_CREDITED_DEPOSITS.with_borrow_mut(|deposits| deposits.clear_new());
        ETHEREUM_CLAIMED_CHAINS.with_borrow_mut(|chains| chains.clear_new());
        CONFIG.with_borrow_mut(|stored| stored.set(StoredConfig::default()));
        assert!(matches!(set_legacy_ethereum_chain(1), Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn purchases_that_do_not_fit_in_an_i64_are_refused() {
        let bob = Principal::self_authenticating([10]);
        let key = eth_key(&[8; 32], 0);
        let fee = i64::try_from(POINTLESS_CLAIM_FEE).unwrap();
        crate::credit(bob, fee).unwrap();
        crate::charge_pointless_claim(bob).unwrap();

        assert!(matches!(
            credit_claimed_deposits(bob, &[key], i64::MAX as u128 + 1, true),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!is_credited(&key), "a refused credit records no deposit");

        credit_claimed_deposits(bob, &[eth_key(&[8; 32], 1)], u128::from(MINIMUM_PURCHASE), true).unwrap();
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
        let key = eth_key(&[4; 32], 0);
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
                &[eth_key(&[3; 32], 0)],
                minimum,
                true,
            ),
            Err(Error::NoAccount)
        );
    }

    #[test]
    fn a_self_serve_claim_opens_a_new_account_only_at_or_above_minimum() {
        let newcomer = Principal::self_authenticating([14]);
        let key = eth_key(&[2; 32], 0);
        let key_second = eth_key(&[2; 32], 1);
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

    #[test]
    fn stored_deposit_address_and_claimer_roundtrip() {
        let mut max_principal = [0xAAu8; 29];
        max_principal[28] = 0x02;
        for account in [
            Principal::management_canister(),
            Principal::self_authenticating([1]),
            Principal::from_slice(&max_principal),
        ] {
            let stored = StoredDepositAddress {
                address: [0xAB; 20],
                account,
            };
            let bytes = stored.to_bytes().into_owned();
            assert_eq!(StoredDepositAddress::from_bytes(Cow::Owned(bytes)), stored);

            let claimer = StoredClaimer(Some(account));
            let claimer_bytes = claimer.to_bytes().into_owned();
            assert_eq!(StoredClaimer::from_bytes(Cow::Owned(claimer_bytes)), claimer);
        }
        let none_bytes = StoredClaimer(None).to_bytes().into_owned();
        assert_eq!(StoredClaimer::from_bytes(Cow::Owned(none_bytes)), StoredClaimer(None));
    }

    #[test]
    fn set_claimer_persists_clears_and_rejects_anonymous() {
        CLAIMER.with_borrow_mut(|stored| stored.set(StoredClaimer::default()));
        let watcher = Principal::self_authenticating([0x55]);

        assert_eq!(claimer(), None);
        assert!(matches!(
            set_claimer(Some(Principal::anonymous())),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(claimer(), None);

        assert_eq!(set_claimer(Some(watcher)), Ok(()));
        assert_eq!(claimer(), Some(watcher));
        assert!(matches!(
            set_claimer(Some(Principal::anonymous())),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(claimer(), Some(watcher));

        assert_eq!(set_claimer(None), Ok(()));
        assert_eq!(claimer(), None);
    }

    #[test]
    fn deposit_address_index_is_idempotent_rotates_and_paginates_with_clamping() {
        DEPOSIT_ADDRESS_OWNERS.with_borrow_mut(|owners| owners.clear_new());
        DEPOSIT_ADDRESS_LOG.with_borrow_mut(|log| log.clear_new());

        assert_eq!(deposit_addresses_since(0, 10), Vec::new());

        let alice = Principal::self_authenticating([0x31]);
        let bob = Principal::self_authenticating([0x32]);
        let addr_a1 = [0xAA; 20];
        let addr_a2 = [0xAB; 20];
        let addr_b1 = [0xBB; 20];

        assert_eq!(record_deposit_address(addr_a1, alice), Ok(true));
        assert_eq!(record_deposit_address(addr_a1, alice), Ok(false));
        assert_eq!(deposit_address_owner(&addr_a1), Some(alice));
        assert!(matches!(
            record_deposit_address(addr_a1, bob),
            Err(Error::PaymentFailed(_))
        ));
        assert_eq!(deposit_address_owner(&addr_a1), Some(alice));

        assert_eq!(record_deposit_address(addr_b1, bob), Ok(true));
        assert_eq!(record_deposit_address(addr_a2, alice), Ok(true));
        assert_eq!(deposit_address_owner(&addr_a2), Some(alice));

        let all = deposit_addresses_since(0, 10);
        assert_eq!(
            all,
            vec![
                DepositAddressEntry {
                    seq: 0,
                    eth_address: format!("0x{}", "aa".repeat(20)),
                    account: alice,
                },
                DepositAddressEntry {
                    seq: 1,
                    eth_address: format!("0x{}", "bb".repeat(20)),
                    account: bob,
                },
                DepositAddressEntry {
                    seq: 2,
                    eth_address: format!("0x{}", "ab".repeat(20)),
                    account: alice,
                },
            ]
        );
        assert_eq!(deposit_addresses_since(0, 0), Vec::new());
        assert_eq!(deposit_addresses_since(1, 1), vec![all[1].clone()]);
        assert_eq!(deposit_addresses_since(2, 10), vec![all[2].clone()]);
        assert_eq!(deposit_addresses_since(3, 10), Vec::new());

        DEPOSIT_ADDRESS_OWNERS.with_borrow_mut(|owners| owners.clear_new());
        DEPOSIT_ADDRESS_LOG.with_borrow_mut(|log| log.clear_new());
        let total = MAX_DEPOSIT_ADDRESSES_PAGE + 25;
        for i in 0..total {
            let mut addr = [0u8; 20];
            addr[16..].copy_from_slice(&i.to_be_bytes());
            let owner = Principal::self_authenticating(i.to_be_bytes());
            record_deposit_address(addr, owner).unwrap();
        }
        let first_page = deposit_addresses_since(0, u32::MAX);
        assert_eq!(first_page.len(), MAX_DEPOSIT_ADDRESSES_PAGE as usize);
        assert_eq!(first_page.first().unwrap().seq, 0);
        assert_eq!(
            first_page.last().unwrap().seq,
            u64::from(MAX_DEPOSIT_ADDRESSES_PAGE - 1)
        );

        let next_cursor = first_page.last().unwrap().seq + 1;
        let second_page = deposit_addresses_since(next_cursor, u32::MAX);
        assert_eq!(second_page.len(), 25);
        assert_eq!(second_page.first().unwrap().seq, next_cursor);
        assert_eq!(second_page.last().unwrap().seq, u64::from(total - 1));
        assert_eq!(
            deposit_addresses_since(second_page.last().unwrap().seq + 1, 10),
            Vec::new()
        );
    }

    #[test]
    fn watcher_webhook_validation_storage_and_redaction() {
        WATCHER_WEBHOOK.with_borrow_mut(|stored| stored.set(StoredWatcherWebhookConfig::default()));
        assert_eq!(watcher_webhook_url(), None);
        assert_eq!(watcher_webhook_config(), None);

        let token = "tok_secret_9xK2mP7vQ4wR8zL1";
        let valid = WatcherWebhookConfig {
            url: "https://watcher.example.com/register".to_string(),
            bearer_token: token.to_string(),
        };
        let debug_text = format!("{valid:?}");
        assert!(!debug_text.contains(token), "{debug_text}");
        assert!(debug_text.contains("watcher.example.com"), "{debug_text}");

        for bad in [
            WatcherWebhookConfig {
                url: "".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "http://watcher.example.com/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https:///register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://:443/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com:bad/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com:/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com:0/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com:0443/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com:65536/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com:443:443/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://[2001:db8::1]garbage/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://[not-ipv6]/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://999.999.999.999/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://user:pass@watcher.example.com/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com/register#frag".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com/register\\bad".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher..example.com/register".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: "https://watcher.example.com/register\r\nX-Injected: 1".to_string(),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: format!(
                    "https://watcher.example.com/{}",
                    "a".repeat(MAX_WATCHER_WEBHOOK_URL_LEN)
                ),
                bearer_token: token.to_string(),
            },
            WatcherWebhookConfig {
                url: valid.url.clone(),
                bearer_token: "".to_string(),
            },
            WatcherWebhookConfig {
                url: valid.url.clone(),
                bearer_token: "a".repeat(MAX_WATCHER_WEBHOOK_TOKEN_LEN + 1),
            },
            WatcherWebhookConfig {
                url: valid.url.clone(),
                bearer_token: format!("{token}\r\nEvil: 1"),
            },
            WatcherWebhookConfig {
                url: valid.url.clone(),
                bearer_token: format!("{token} extra"),
            },
        ] {
            let err = set_watcher_webhook(Some(bad)).unwrap_err();
            let msg = format!("{err:?}");
            assert!(matches!(err, Error::InvalidArgument(_)), "{msg}");
            assert!(!msg.contains(token), "error leaked bearer_token: {msg}");
        }
        assert_eq!(watcher_webhook_url(), None);

        assert_eq!(set_watcher_webhook(Some(valid.clone())), Ok(()));
        assert_eq!(watcher_webhook_url(), Some(valid.url.clone()));
        assert_eq!(watcher_webhook_config(), Some(valid));

        for valid_url in [
            "https://watcher.example.com:8443/register?v=1",
            "https://127.0.0.1:8443/register",
            "https://[2001:db8::1]:8443/register",
            "https://[2001:db8::1]/register",
        ] {
            assert_eq!(
                set_watcher_webhook(Some(WatcherWebhookConfig {
                    url: valid_url.to_string(),
                    bearer_token: token.to_string(),
                })),
                Ok(()),
                "{valid_url}"
            );
        }

        let stored_bytes = StoredWatcherWebhookConfig(watcher_webhook_config())
            .to_bytes()
            .into_owned();
        assert_eq!(
            StoredWatcherWebhookConfig::from_bytes(Cow::Owned(stored_bytes)),
            StoredWatcherWebhookConfig(watcher_webhook_config())
        );

        assert_eq!(set_watcher_webhook(None), Ok(()));
        assert_eq!(watcher_webhook_url(), None);
        assert_eq!(watcher_webhook_config(), None);
    }

    #[test]
    fn register_deposit_address_rate_limits_unfunded_spam_and_allows_repeats_and_exempt() {
        DEPOSIT_ADDRESS_OWNERS.with_borrow_mut(|owners| owners.clear_new());
        DEPOSIT_ADDRESS_LOG.with_borrow_mut(|log| log.clear_new());
        NEW_ACCOUNT_RATE_LIMIT.with_borrow_mut(|stored| stored.set(NewAccountRateLimit::default()));
        DEPOSIT_ADDRESS_WEBHOOK_RATE_LIMIT.with_borrow_mut(|stored| stored.set(NewAccountRateLimit::default()));
        DEPOSIT_ADDRESS_INDEX_RATE_LIMIT.with_borrow_mut(|stored| stored.set(NewAccountRateLimit::default()));
        NEW_ACCOUNT_PRINCIPAL_COOLDOWNS.with_borrow_mut(|cooldowns| cooldowns.entries.clear());

        let t0 = 2_000_000_000_000u64;
        for i in 0..DEPOSIT_ADDRESS_WEBHOOK_BURST {
            let mut addr = [0u8; 20];
            addr[12..].copy_from_slice(&i.to_be_bytes());
            let owner = Principal::self_authenticating(i.to_be_bytes());
            assert_eq!(
                register_deposit_address(addr, owner, false, true, t0),
                Ok(DepositAddressRegistration::Indexed { notify_webhook: true })
            );
        }

        for i in DEPOSIT_ADDRESS_WEBHOOK_BURST..DEPOSIT_ADDRESS_INDEX_BURST {
            let mut addr = [0u8; 20];
            addr[12..].copy_from_slice(&i.to_be_bytes());
            let owner = Principal::self_authenticating(i.to_be_bytes());
            assert_eq!(
                register_deposit_address(addr, owner, false, true, t0),
                Ok(DepositAddressRegistration::Indexed { notify_webhook: false }),
                "webhook-throttled addresses must still be indexed for backfill"
            );
            assert_eq!(deposit_address_owner(&addr), Some(owner));
        }
        assert_eq!(
            deposit_addresses_since(0, 500).len(),
            DEPOSIT_ADDRESS_INDEX_BURST as usize
        );

        let blocked_addr = [0xEE; 20];
        let blocked_owner = Principal::self_authenticating([0xEE]);
        assert!(
            matches!(
                register_deposit_address(blocked_addr, blocked_owner, false, true, t0),
                Err(Error::PaymentFailed(_))
            ),
            "exceeding index burst returns a retryable error rather than silently dropping discovery"
        );
        assert_eq!(deposit_address_owner(&blocked_addr), None);
        assert_eq!(
            deposit_addresses_since(0, 500).len(),
            DEPOSIT_ADDRESS_INDEX_BURST as usize
        );

        let claimant = Principal::self_authenticating([0xCC]);
        assert_eq!(
            acquire_new_account_claim_slot(claimant, t0, NEW_ACCOUNT_OUTCALL_BURST),
            Ok(NEW_ACCOUNT_OUTCALL_BURST * NEW_ACCOUNT_OUTCALL_INTERVAL_NS),
            "exhausting deposit_address budgets must not consume unpaid claim_deposits slots"
        );

        let repeat_addr = [0u8; 20];
        let repeat_owner = Principal::self_authenticating(0u64.to_be_bytes());
        assert_eq!(
            register_deposit_address(repeat_addr, repeat_owner, false, true, t0),
            Ok(DepositAddressRegistration::AlreadyIndexed)
        );

        let exempt_addr = [0xDD; 20];
        let exempt_owner = Principal::self_authenticating([0xDD]);
        assert_eq!(
            register_deposit_address(exempt_addr, exempt_owner, true, true, t0),
            Ok(DepositAddressRegistration::Indexed { notify_webhook: true })
        );
        assert_eq!(deposit_address_owner(&exempt_addr), Some(exempt_owner));

        assert!(matches!(
            register_deposit_address(
                blocked_addr,
                blocked_owner,
                false,
                true,
                t0 + DEPOSIT_ADDRESS_INDEX_INTERVAL_NS - 1
            ),
            Err(Error::PaymentFailed(_))
        ));
        assert_eq!(
            register_deposit_address(
                blocked_addr,
                blocked_owner,
                false,
                true,
                t0 + DEPOSIT_ADDRESS_INDEX_INTERVAL_NS
            ),
            Ok(DepositAddressRegistration::Indexed { notify_webhook: false }),
            "retrying after index interval indexes the address for backfill while keeping webhook bounded"
        );
        assert_eq!(deposit_address_owner(&blocked_addr), Some(blocked_owner));

        let webhook_recovered_addr = [0xEF; 20];
        let webhook_recovered_owner = Principal::self_authenticating([0xEF]);
        assert_eq!(
            register_deposit_address(
                webhook_recovered_addr,
                webhook_recovered_owner,
                false,
                true,
                t0 + DEPOSIT_ADDRESS_WEBHOOK_INTERVAL_NS
            ),
            Ok(DepositAddressRegistration::Indexed { notify_webhook: true }),
            "exhausted unpaid claim_deposits limiter must not block deposit_address webhook refill"
        );
    }
}
