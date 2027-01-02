//! Where payments arrive, what a stablecoin deposit is worth, and which deposits were credited.

use std::{borrow::Cow, cell::RefCell, cmp::Ordering, ops::Bound as RangeBound};

use candid::{CandidType, Deserialize, Nat, Principal};
use ic_cdk_management_canister::{
    EcdsaCurve, EcdsaKeyId, EcdsaPublicKeyArgs, SignWithEcdsaArgs, ecdsa_public_key, sign_with_ecdsa,
};
use ic_stable_structures::{Cell, StableBTreeMap, Storable, memory_manager::MemoryId, storable::Bound};
use teevm_ledger_api::{
    DepositAddressEntry, DepositAddressesPage, DepositAddressesRequest, DepositAddressesResult, DepositRecord,
    DepositStatus, DepositsPage, DepositsRequest, DepositsResult, Error, MAX_PAGE_LIMIT, MICRODOLLAR, MINIMUM_PURCHASE,
    PaymentChain, PaymentConfig, Purchase, PurchaseResult, Stablecoin,
};

use crate::{Memory, memory};

const CONFIG_MEMORY: MemoryId = MemoryId::new(1);
const CREDITED_DEPOSITS_MEMORY: MemoryId = MemoryId::new(2);
const NEW_ACCOUNT_RATE_LIMIT_MEMORY: MemoryId = MemoryId::new(7);
const CHAIN_CREDITED_DEPOSITS_MEMORY: MemoryId = MemoryId::new(8);
const ETHEREUM_CLAIMED_CHAINS_MEMORY: MemoryId = MemoryId::new(9);
const CLAIMER_MEMORY: MemoryId = MemoryId::new(10);
const CREDITED_TX_ACCOUNTS_MEMORY: MemoryId = MemoryId::new(11);
const DELEGATED_CLAIM_RATE_LIMIT_MEMORY: MemoryId = MemoryId::new(12);
const DELEGATED_CLAIM_ACCOUNT_RATE_LIMITS_MEMORY: MemoryId = MemoryId::new(13);
const DEPOSIT_LOG_MEMORY: MemoryId = MemoryId::new(14);
const DEPOSIT_LOG_BY_ACCOUNT_MEMORY: MemoryId = MemoryId::new(15);
const DEPOSIT_ADDRESSES_MEMORY: MemoryId = MemoryId::new(16);
const DEPOSIT_ADDRESS_ORDER_MEMORY: MemoryId = MemoryId::new(17);
const DEPOSIT_ADDRESS_RATE_LIMIT_MEMORY: MemoryId = MemoryId::new(18);

/// Maximum number of deposit addresses recorded from unfunded `deposit_address` calls.
/// Funded accounts and credited claims bypass this cap so real depositors are always recorded.
pub const MAX_UNFUNDED_DEPOSIT_ADDRESSES: u64 = 10_000;
/// Global GCRA spacing per new unfunded principal recorded by `deposit_address`.
pub const DEPOSIT_ADDRESS_REG_INTERVAL_NS: u64 = 10_000_000_000;
/// Global burst capacity for new unfunded principals recorded by `deposit_address`.
pub const DEPOSIT_ADDRESS_REG_BURST: u64 = 60;
const DEPOSIT_ADDRESS_REG_BURST_WINDOW_NS: u64 = DEPOSIT_ADDRESS_REG_BURST * DEPOSIT_ADDRESS_REG_INTERVAL_NS;

/// Global GCRA spacing per HTTPS outcall for claims that cannot prepay `POINTLESS_CLAIM_FEE`.
pub const NEW_ACCOUNT_OUTCALL_INTERVAL_NS: u64 = 20_000_000_000;
/// Global burst capacity in HTTPS outcalls for claims that cannot prepay `POINTLESS_CLAIM_FEE`.
pub const NEW_ACCOUNT_OUTCALL_BURST: u64 = 30;
const NEW_ACCOUNT_BURST_WINDOW_NS: u64 = NEW_ACCOUNT_OUTCALL_BURST * NEW_ACCOUNT_OUTCALL_INTERVAL_NS;
/// Per-principal cooldown for claims that cannot prepay `POINTLESS_CLAIM_FEE`.
pub const NEW_ACCOUNT_PRINCIPAL_COOLDOWN_NS: u64 = 60_000_000_000;
const MAX_TRACKED_NEW_PRINCIPALS: usize = 128;

/// Global GCRA spacing per HTTPS outcall for delegated claimer calls.
pub const DELEGATED_CLAIM_OUTCALL_INTERVAL_NS: u64 = 2_000_000_000;
/// Global burst capacity in HTTPS outcalls for delegated claimer calls.
pub const DELEGATED_CLAIM_OUTCALL_BURST: u64 = 120;
const DELEGATED_CLAIM_BURST_WINDOW_NS: u64 = DELEGATED_CLAIM_OUTCALL_BURST * DELEGATED_CLAIM_OUTCALL_INTERVAL_NS;

/// Per-account GCRA spacing per HTTPS outcall for delegated claimer calls so one noisy account
/// cannot starve the global delegated-claim bucket.
pub const DELEGATED_CLAIM_ACCOUNT_OUTCALL_INTERVAL_NS: u64 = 10_000_000_000;
/// Per-account burst capacity in HTTPS outcalls for delegated claimer calls.
pub const DELEGATED_CLAIM_ACCOUNT_OUTCALL_BURST: u64 = 24;
const DELEGATED_CLAIM_ACCOUNT_BURST_WINDOW_NS: u64 =
    DELEGATED_CLAIM_ACCOUNT_OUTCALL_BURST * DELEGATED_CLAIM_ACCOUNT_OUTCALL_INTERVAL_NS;

const _: () = assert!(NEW_ACCOUNT_OUTCALL_BURST >= 2 + crate::ethereum::MAX_CLAIM_TRANSACTIONS as u64);
const _: () = assert!(DELEGATED_CLAIM_OUTCALL_BURST >= 2 + crate::ethereum::MAX_CLAIM_TRANSACTIONS as u64);
const _: () = assert!(DELEGATED_CLAIM_ACCOUNT_OUTCALL_BURST >= 2 + crate::ethereum::MAX_CLAIM_TRANSACTIONS as u64);
const _: () = assert!(DELEGATED_CLAIM_ACCOUNT_OUTCALL_BURST < DELEGATED_CLAIM_OUTCALL_BURST);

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
struct GcraRateLimit {
    tat_ns: u64,
}

impl Storable for GcraRateLimit {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.tat_ns.to_be_bytes().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.tat_ns.to_be_bytes().to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        GcraRateLimit {
            tat_ns: u64::from_be_bytes(bytes.as_ref().try_into().expect("a stored GCRA rate limit is 8 bytes")),
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 8,
        is_fixed_size: true,
    };
}

impl GcraRateLimit {
    fn try_acquire(
        &mut self,
        now_ns: u64,
        outcalls: u64,
        interval_ns: u64,
        burst_window_ns: u64,
        rejected_message: &str,
    ) -> Result<u64, Error> {
        let increment_ns = outcalls.saturating_mul(interval_ns);
        let base = self.tat_ns.max(now_ns);
        let next_tat = u128::from(base) + u128::from(increment_ns);
        let limit = u128::from(now_ns) + u128::from(burst_window_ns);
        if next_tat > limit {
            return Err(Error::PaymentFailed(rejected_message.to_string()));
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

    fn tx_hash(&self) -> [u8; 32] {
        self.0[8..40]
            .try_into()
            .expect("a chain deposit key holds a 32-byte tx hash at bytes 8..40")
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

impl ClaimedDeposit {
    pub fn tx_hash(&self) -> [u8; 32] {
        match self {
            Self::Ethereum { key, .. } => key[..32]
                .try_into()
                .expect("an Ethereum deposit key starts with a 32-byte tx hash"),
            Self::Chain(key) => key.tx_hash(),
        }
    }
}

/// A verified transfer ready to be credited and appended to the deposit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimedTransfer {
    pub deposit: ClaimedDeposit,
    pub chain: PaymentChain,
    pub asset: Stablecoin,
    pub token_amount: u128,
    pub credited: u128,
    pub log_index: u32,
}

impl ClaimedTransfer {
    pub fn tx_hash(&self) -> [u8; 32] {
        self.deposit.tx_hash()
    }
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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CreditedTxAccountKey {
    config_fingerprint: [u8; 32],
    tx_hash: [u8; 32],
    account: Principal,
}

impl Storable for CreditedTxAccountKey {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        let account = self.account.as_slice();
        let mut bytes = Vec::with_capacity(32 + 32 + account.len());
        bytes.extend_from_slice(&self.config_fingerprint);
        bytes.extend_from_slice(&self.tx_hash);
        bytes.extend_from_slice(account);
        Cow::Owned(bytes)
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let slice = bytes.as_ref();
        assert!(
            slice.len() >= 64 && slice.len() <= 64 + Principal::MAX_LENGTH_IN_BYTES,
            "a stored credited-tx account key has invalid length {}",
            slice.len()
        );
        let config_fingerprint: [u8; 32] = slice[..32].try_into().expect("32-byte config_fingerprint");
        let tx_hash: [u8; 32] = slice[32..64].try_into().expect("32-byte tx_hash");
        let account = Principal::from_slice(&slice[64..]);
        Self {
            config_fingerprint,
            tx_hash,
            account,
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 32 + 32 + Principal::MAX_LENGTH_IN_BYTES as u32,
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

const STORED_DEPOSIT_VERSION_V1: u8 = 1;
const STORED_DEPOSIT_FIXED_BYTES: usize = 1 + 1 + 1 + 1 + 16 + 16 + 32 + 4 + 8;

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredDepositRecord {
    account: Principal,
    chain: PaymentChain,
    asset: Stablecoin,
    token_amount: u128,
    credited: u128,
    tx_hash: [u8; 32],
    log_index: u32,
    credited_at: u64,
}

impl StoredDepositRecord {
    fn into_record(self, id: u64) -> DepositRecord {
        DepositRecord {
            id,
            account: self.account,
            chain: self.chain,
            asset: self.asset,
            token_amount: Nat::from(self.token_amount),
            credited: Nat::from(self.credited),
            tx_hash: format!("0x{}", hex::encode(self.tx_hash)),
            log_index: self.log_index,
            credited_at: self.credited_at,
            status: DepositStatus::Credited,
        }
    }
}

impl Storable for StoredDepositRecord {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        let account = self.account.as_slice();
        let mut bytes = Vec::with_capacity(STORED_DEPOSIT_FIXED_BYTES + account.len());
        bytes.push(STORED_DEPOSIT_VERSION_V1);
        bytes.push(u8::try_from(account.len()).expect("a principal length fits in one byte"));
        bytes.extend_from_slice(account);
        bytes.push(match self.chain {
            PaymentChain::Ethereum => 0,
            PaymentChain::Base => 1,
        });
        bytes.push(match self.asset {
            Stablecoin::Usdc => 0,
            Stablecoin::Usdt => 1,
        });
        bytes.extend_from_slice(&self.token_amount.to_be_bytes());
        bytes.extend_from_slice(&self.credited.to_be_bytes());
        bytes.extend_from_slice(&self.tx_hash);
        bytes.extend_from_slice(&self.log_index.to_be_bytes());
        bytes.extend_from_slice(&self.credited_at.to_be_bytes());
        Cow::Owned(bytes)
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let slice = bytes.as_ref();
        assert!(
            slice.len() >= STORED_DEPOSIT_FIXED_BYTES,
            "a stored deposit record is too short ({} bytes)",
            slice.len()
        );
        assert_eq!(
            slice[0], STORED_DEPOSIT_VERSION_V1,
            "unsupported stored deposit record version {}",
            slice[0]
        );
        let account_len = usize::from(slice[1]);
        assert!(
            account_len <= Principal::MAX_LENGTH_IN_BYTES,
            "stored deposit record principal length {account_len} exceeds limit"
        );
        let expected_len = STORED_DEPOSIT_FIXED_BYTES + account_len;
        assert_eq!(
            slice.len(),
            expected_len,
            "stored deposit record length {} does not match expected {expected_len}",
            slice.len()
        );
        let account = Principal::from_slice(&slice[2..2 + account_len]);
        let rest = &slice[2 + account_len..];
        let chain = match rest[0] {
            0 => PaymentChain::Ethereum,
            1 => PaymentChain::Base,
            tag => panic!("unknown stored deposit chain tag {tag}"),
        };
        let asset = match rest[1] {
            0 => Stablecoin::Usdc,
            1 => Stablecoin::Usdt,
            tag => panic!("unknown stored deposit asset tag {tag}"),
        };
        let token_amount = u128::from_be_bytes(rest[2..18].try_into().expect("16-byte token_amount"));
        let credited = u128::from_be_bytes(rest[18..34].try_into().expect("16-byte credited"));
        let tx_hash: [u8; 32] = rest[34..66].try_into().expect("32-byte tx_hash");
        let log_index = u32::from_be_bytes(rest[66..70].try_into().expect("4-byte log_index"));
        let credited_at = u64::from_be_bytes(rest[70..78].try_into().expect("8-byte credited_at"));
        Self {
            account,
            chain,
            asset,
            token_amount,
            credited,
            tx_hash,
            log_index,
            credited_at,
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: (STORED_DEPOSIT_FIXED_BYTES + Principal::MAX_LENGTH_IN_BYTES) as u32,
        is_fixed_size: false,
    };
}

const ACCOUNT_DEPOSIT_KEY_SIZE: usize = 1 + Principal::MAX_LENGTH_IN_BYTES + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AccountDepositKey {
    account: Principal,
    deposit_id: u64,
}

impl AccountDepositKey {
    fn to_fixed_bytes(self) -> [u8; ACCOUNT_DEPOSIT_KEY_SIZE] {
        let slice = self.account.as_slice();
        let mut bytes = [0u8; ACCOUNT_DEPOSIT_KEY_SIZE];
        bytes[0] = u8::try_from(slice.len()).expect("a principal length fits in one byte");
        bytes[1..1 + slice.len()].copy_from_slice(slice);
        bytes[1 + Principal::MAX_LENGTH_IN_BYTES..].copy_from_slice(&self.deposit_id.to_be_bytes());
        bytes
    }
}

impl Ord for AccountDepositKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.to_fixed_bytes().cmp(&other.to_fixed_bytes())
    }
}

impl PartialOrd for AccountDepositKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Storable for AccountDepositKey {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.to_fixed_bytes().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_fixed_bytes().to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let slice = bytes.as_ref();
        assert_eq!(
            slice.len(),
            ACCOUNT_DEPOSIT_KEY_SIZE,
            "a stored account deposit key must be {ACCOUNT_DEPOSIT_KEY_SIZE} bytes"
        );
        let account_len = usize::from(slice[0]);
        assert!(
            account_len <= Principal::MAX_LENGTH_IN_BYTES,
            "stored account deposit key principal length {account_len} exceeds limit"
        );
        assert!(
            slice[1 + account_len..1 + Principal::MAX_LENGTH_IN_BYTES]
                .iter()
                .all(|&byte| byte == 0),
            "stored account deposit key has non-zero padding"
        );
        let account = Principal::from_slice(&slice[1..1 + account_len]);
        let deposit_id = u64::from_be_bytes(
            slice[1 + Principal::MAX_LENGTH_IN_BYTES..]
                .try_into()
                .expect("8-byte deposit_id"),
        );
        Self { account, deposit_id }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: ACCOUNT_DEPOSIT_KEY_SIZE as u32,
        is_fixed_size: true,
    };
}

const STORED_DEPOSIT_ADDRESS_VERSION_V1: u8 = 1;
const STORED_DEPOSIT_ADDRESS_SIZE: usize = 1 + 20 + 8 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoredDepositAddress {
    address: [u8; 20],
    issued_at: u64,
    seq: u64,
}

impl Storable for StoredDepositAddress {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        let mut bytes = [0u8; STORED_DEPOSIT_ADDRESS_SIZE];
        bytes[0] = STORED_DEPOSIT_ADDRESS_VERSION_V1;
        bytes[1..21].copy_from_slice(&self.address);
        bytes[21..29].copy_from_slice(&self.issued_at.to_be_bytes());
        bytes[29..37].copy_from_slice(&self.seq.to_be_bytes());
        Cow::Owned(bytes.to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let slice = bytes.as_ref();
        assert_eq!(
            slice.len(),
            STORED_DEPOSIT_ADDRESS_SIZE,
            "a stored deposit address must be {STORED_DEPOSIT_ADDRESS_SIZE} bytes"
        );
        assert_eq!(
            slice[0], STORED_DEPOSIT_ADDRESS_VERSION_V1,
            "unsupported stored deposit address version {}",
            slice[0]
        );
        let address: [u8; 20] = slice[1..21].try_into().expect("20-byte EVM address");
        let issued_at = u64::from_be_bytes(slice[21..29].try_into().expect("8-byte issued_at"));
        let seq = u64::from_be_bytes(slice[29..37].try_into().expect("8-byte seq"));
        Self {
            address,
            issued_at,
            seq,
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: STORED_DEPOSIT_ADDRESS_SIZE as u32,
        is_fixed_size: true,
    };
}

thread_local! {
    static CONFIG: RefCell<Cell<StoredConfig, Memory>> =
        RefCell::new(Cell::init(memory(CONFIG_MEMORY), StoredConfig::default()));

    /// Every Ethereum deposit credited so far. A deposit is credited at most once.
    static CREDITED_DEPOSITS: RefCell<StableBTreeMap<DepositKey, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(CREDITED_DEPOSITS_MEMORY)));

    /// Global rate limiter for claims from principals without an existing account.
    static NEW_ACCOUNT_RATE_LIMIT: RefCell<Cell<GcraRateLimit, Memory>> =
        RefCell::new(Cell::init(memory(NEW_ACCOUNT_RATE_LIMIT_MEMORY), GcraRateLimit::default()));

    /// Bounded per-principal cooldown cache for principals without an existing account.
    static NEW_ACCOUNT_PRINCIPAL_COOLDOWNS: RefCell<NewAccountPrincipalCooldowns> =
        RefCell::new(NewAccountPrincipalCooldowns::default());

    /// Every non-Ethereum deposit credited so far, keyed by `(chain_id, tx_hash, log_index)`.
    static CHAIN_CREDITED_DEPOSITS: RefCell<StableBTreeMap<ChainDepositKey, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(CHAIN_CREDITED_DEPOSITS_MEMORY)));

    /// Chain IDs that have credited deposits stored in `CREDITED_DEPOSITS` (Memory 2).
    static ETHEREUM_CLAIMED_CHAINS: RefCell<StableBTreeMap<u64, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(ETHEREUM_CLAIMED_CHAINS_MEMORY)));

    /// Optional delegated claimer principal authorized to claim deposits on behalf of accounts.
    static CLAIMER: RefCell<Cell<StoredClaimer, Memory>> =
        RefCell::new(Cell::init(memory(CLAIMER_MEMORY), StoredClaimer::default()));

    /// Transactions whose matching transfers were already credited to a given account on a chain,
    /// allowing repeat self-serve or delegated claims of the same tx to waive fees with zero
    /// HTTPS outcalls.
    static CREDITED_TX_ACCOUNTS: RefCell<StableBTreeMap<CreditedTxAccountKey, (), Memory>> =
        RefCell::new(StableBTreeMap::init(memory(CREDITED_TX_ACCOUNTS_MEMORY)));

    /// Global rate limiter capping HTTPS outcall cycles burned by delegated claimer calls.
    static DELEGATED_CLAIM_RATE_LIMIT: RefCell<Cell<GcraRateLimit, Memory>> =
        RefCell::new(Cell::init(memory(DELEGATED_CLAIM_RATE_LIMIT_MEMORY), GcraRateLimit::default()));

    /// Per-account rate limiters isolating delegated claimer bursts so one account cannot starve others.
    static DELEGATED_CLAIM_ACCOUNT_RATE_LIMITS: RefCell<StableBTreeMap<Principal, GcraRateLimit, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(DELEGATED_CLAIM_ACCOUNT_RATE_LIMITS_MEMORY)));

    /// Append-only log of credited transfers recorded at credit time, keyed by monotonic id.
    static DEPOSIT_LOG: RefCell<StableBTreeMap<u64, StoredDepositRecord, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(DEPOSIT_LOG_MEMORY)));

    /// Per-account append-only index over `DEPOSIT_LOG`, mapping `(account, deposit_id)` to a
    /// 0-based per-account sequence counter for O(log N) filtered paging and totals.
    static DEPOSIT_LOG_BY_ACCOUNT: RefCell<StableBTreeMap<AccountDepositKey, u64, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(DEPOSIT_LOG_BY_ACCOUNT_MEMORY)));

    /// Append-only registry of deposit addresses derived per principal (first-issued timestamp).
    static DEPOSIT_ADDRESSES: RefCell<StableBTreeMap<Principal, StoredDepositAddress, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(DEPOSIT_ADDRESSES_MEMORY)));

    /// Append-only sequence index over `DEPOSIT_ADDRESSES` for O(log N) newest-first paging.
    static DEPOSIT_ADDRESS_ORDER: RefCell<StableBTreeMap<u64, Principal, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(DEPOSIT_ADDRESS_ORDER_MEMORY)));

    /// Global GCRA rate limiter bounding first-time registry writes from unfunded `deposit_address` calls.
    static DEPOSIT_ADDRESS_RATE_LIMIT: RefCell<Cell<GcraRateLimit, Memory>> =
        RefCell::new(Cell::init(memory(DEPOSIT_ADDRESS_RATE_LIMIT_MEMORY), GcraRateLimit::default()));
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

pub fn is_tx_credited_to(config_fingerprint: [u8; 32], tx_hash: &[u8; 32], account: Principal) -> bool {
    let key = CreditedTxAccountKey {
        config_fingerprint,
        tx_hash: *tx_hash,
        account,
    };
    CREDITED_TX_ACCOUNTS.with_borrow(|credited| credited.contains_key(&key))
}

pub fn record_credited_tx_account(config_fingerprint: [u8; 32], tx_hash: [u8; 32], account: Principal) {
    let key = CreditedTxAccountKey {
        config_fingerprint,
        tx_hash,
        account,
    };
    CREDITED_TX_ACCOUNTS.with_borrow_mut(|credited| {
        credited.insert(key, ());
    });
}

pub fn acquire_new_account_claim_slot(account: Principal, now_ns: u64, outcalls: u64) -> Result<u64, Error> {
    NEW_ACCOUNT_PRINCIPAL_COOLDOWNS.with_borrow(|cooldowns| cooldowns.check(account, now_ns))?;
    let reserved = NEW_ACCOUNT_RATE_LIMIT.with_borrow_mut(|stored| {
        let mut state = *stored.get();
        let reserved = state.try_acquire(
            now_ns,
            outcalls,
            NEW_ACCOUNT_OUTCALL_INTERVAL_NS,
            NEW_ACCOUNT_BURST_WINDOW_NS,
            "too many unpaid claims; try again later",
        )?;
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

pub fn acquire_delegated_claim_slot(account: Principal, now_ns: u64, outcalls: u64) -> Result<(), Error> {
    let mut next_account = DELEGATED_CLAIM_ACCOUNT_RATE_LIMITS
        .with_borrow(|limits| limits.get(&account))
        .unwrap_or_default();
    next_account.try_acquire(
        now_ns,
        outcalls,
        DELEGATED_CLAIM_ACCOUNT_OUTCALL_INTERVAL_NS,
        DELEGATED_CLAIM_ACCOUNT_BURST_WINDOW_NS,
        "too many delegated claims for account; try again later",
    )?;
    let mut next_global = DELEGATED_CLAIM_RATE_LIMIT.with_borrow(|stored| *stored.get());
    next_global.try_acquire(
        now_ns,
        outcalls,
        DELEGATED_CLAIM_OUTCALL_INTERVAL_NS,
        DELEGATED_CLAIM_BURST_WINDOW_NS,
        "too many delegated claims; try again later",
    )?;
    DELEGATED_CLAIM_ACCOUNT_RATE_LIMITS.with_borrow_mut(|limits| {
        limits.insert(account, next_account);
    });
    DELEGATED_CLAIM_RATE_LIMIT.with_borrow_mut(|stored| stored.set(next_global));
    Ok(())
}

pub fn page_limit(limit: Option<u32>) -> Result<usize, Error> {
    match limit {
        Some(0) => Err(Error::InvalidArgument("limit must be positive".to_string())),
        Some(limit) => Ok(limit.min(MAX_PAGE_LIMIT) as usize),
        None => Ok(MAX_PAGE_LIMIT as usize),
    }
}

fn append_deposit_log(account: Principal, transfer: &ClaimedTransfer, credited_at: u64) {
    let id = DEPOSIT_LOG.with_borrow_mut(|log| {
        let id = log.len();
        log.insert(
            id,
            StoredDepositRecord {
                account,
                chain: transfer.chain,
                asset: transfer.asset,
                token_amount: transfer.token_amount,
                credited: transfer.credited,
                tx_hash: transfer.tx_hash(),
                log_index: transfer.log_index,
                credited_at,
            },
        );
        id
    });
    let min_key = AccountDepositKey { account, deposit_id: 0 };
    let max_key = AccountDepositKey {
        account,
        deposit_id: u64::MAX,
    };
    DEPOSIT_LOG_BY_ACCOUNT.with_borrow_mut(|index| {
        let seq = index
            .range(min_key..=max_key)
            .next_back()
            .map_or(0, |entry| entry.value() + 1);
        index.insert(
            AccountDepositKey {
                account,
                deposit_id: id,
            },
            seq,
        );
    });
}

/// Credits `account` for `transfers`, optionally refunds the pointless-claim fee for an existing
/// account, records each deposit so it is never credited again, and appends each non-zero credited
/// transfer to the deposit log in the same non-awaiting step. Records nothing and opens no account
/// if the credit fails or is below the minimum.
pub fn credit_claimed_deposits(
    account: Principal,
    deposit_address: [u8; 20],
    transfers: &[ClaimedTransfer],
    credited_at: u64,
    refund_claim_fee: bool,
) -> PurchaseResult {
    let mut credited: u128 = 0;
    for transfer in transfers {
        credited = credited
            .checked_add(transfer.credited)
            .ok_or_else(|| Error::InvalidArgument("the deposits are worth too much to credit".to_string()))?;
    }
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
    record_deposit_address_on_claim(account, deposit_address, credited_at);
    for transfer in transfers {
        match transfer.deposit {
            ClaimedDeposit::Ethereum { chain_id, key } => {
                CREDITED_DEPOSITS.with_borrow_mut(|stored| {
                    stored.insert(key, ());
                });
                ETHEREUM_CLAIMED_CHAINS.with_borrow_mut(|chains| {
                    chains.insert(chain_id, ());
                });
            }
            ClaimedDeposit::Chain(key) => {
                CHAIN_CREDITED_DEPOSITS.with_borrow_mut(|stored| {
                    stored.insert(key, ());
                });
            }
        }
        if transfer.credited > 0 {
            append_deposit_log(account, transfer, credited_at);
        }
    }
    Ok(Purchase {
        credited: credited.into(),
        balance,
    })
}

pub fn list_deposits(request: DepositsRequest) -> DepositsResult {
    let limit = page_limit(request.limit)?;
    if let Some(account) = request.account {
        let min_key = AccountDepositKey { account, deposit_id: 0 };
        let max_all = AccountDepositKey {
            account,
            deposit_id: u64::MAX,
        };
        let total = DEPOSIT_LOG_BY_ACCOUNT.with_borrow(|index| {
            index
                .range(min_key..=max_all)
                .next_back()
                .map_or(0, |entry| entry.value() + 1)
        });
        if total == 0 {
            return Ok(DepositsPage {
                entries: Vec::new(),
                next: None,
                total: 0,
            });
        }
        let max_cursor = AccountDepositKey {
            account,
            deposit_id: request.start.unwrap_or(u64::MAX),
        };
        let mut ids: Vec<u64> = DEPOSIT_LOG_BY_ACCOUNT.with_borrow(|index| {
            index
                .range(min_key..=max_cursor)
                .rev()
                .take(limit + 1)
                .map(|entry| entry.key().deposit_id)
                .collect()
        });
        let next = if ids.len() > limit { ids.pop() } else { None };
        let entries = DEPOSIT_LOG.with_borrow(|log| {
            ids.into_iter()
                .map(|id| {
                    log.get(&id)
                        .expect("deposit log index entry points to a stored deposit")
                        .into_record(id)
                })
                .collect()
        });
        return Ok(DepositsPage { entries, next, total });
    }

    let total = DEPOSIT_LOG.with_borrow(|log| log.len());
    if total == 0 {
        return Ok(DepositsPage {
            entries: Vec::new(),
            next: None,
            total: 0,
        });
    }
    let end = request.start.unwrap_or(u64::MAX);
    let mut pairs: Vec<(u64, StoredDepositRecord)> = DEPOSIT_LOG.with_borrow(|log| {
        log.range(..=end)
            .rev()
            .take(limit + 1)
            .map(|entry| (*entry.key(), entry.value()))
            .collect()
    });
    let next = if pairs.len() > limit {
        pairs.pop().map(|(id, _)| id)
    } else {
        None
    };
    let entries = pairs.into_iter().map(|(id, record)| record.into_record(id)).collect();
    Ok(DepositsPage { entries, next, total })
}

fn upsert_deposit_address(account: Principal, address: [u8; 20], issued_at: u64, unfunded_cap: Option<u64>) -> bool {
    if account == Principal::anonymous() {
        return false;
    }
    DEPOSIT_ADDRESSES.with_borrow_mut(|addresses| {
        if let Some(existing) = addresses.get(&account) {
            if existing.address == address {
                return false;
            }
            let seq = DEPOSIT_ADDRESS_ORDER.with_borrow_mut(|order| {
                let seq = order.last_key_value().map_or(0, |(last, _)| last + 1);
                order.remove(&existing.seq);
                order.insert(seq, account);
                seq
            });
            addresses.insert(
                account,
                StoredDepositAddress {
                    address,
                    issued_at,
                    seq,
                },
            );
            return true;
        }
        if let Some(cap) = unfunded_cap {
            if addresses.len() >= cap {
                return false;
            }
            let acquired = DEPOSIT_ADDRESS_RATE_LIMIT.with_borrow_mut(|stored| {
                let mut state = *stored.get();
                if state
                    .try_acquire(
                        issued_at,
                        1,
                        DEPOSIT_ADDRESS_REG_INTERVAL_NS,
                        DEPOSIT_ADDRESS_REG_BURST_WINDOW_NS,
                        "too many unfunded deposit address registrations",
                    )
                    .is_err()
                {
                    return false;
                }
                stored.set(state);
                true
            });
            if !acquired {
                return false;
            }
        }
        let seq = DEPOSIT_ADDRESS_ORDER.with_borrow_mut(|order| {
            let seq = order.last_key_value().map_or(0, |(last, _)| last + 1);
            order.insert(seq, account);
            seq
        });
        addresses.insert(
            account,
            StoredDepositAddress {
                address,
                issued_at,
                seq,
            },
        );
        true
    })
}

/// Records `account`'s derived deposit `address` on a `deposit_address` call. Repeated calls with
/// the same address are idempotent; key rotation updates the stored address in place. First-time
/// registrations for unfunded principals (absent from `BALANCES`) are bounded by
/// `MAX_UNFUNDED_DEPOSIT_ADDRESSES` and `DEPOSIT_ADDRESS_RATE_LIMIT`, while funded accounts bypass
/// those unfunded limits.
pub fn record_deposit_address_on_issue(account: Principal, address: [u8; 20], issued_at: u64) {
    let unfunded_cap = crate::balance_i64(account)
        .is_none()
        .then_some(MAX_UNFUNDED_DEPOSIT_ADDRESSES);
    upsert_deposit_address(account, address, issued_at, unfunded_cap);
}

/// Records `account`'s deposit `address` when a deposit is credited (`>= MINIMUM_PURCHASE`).
/// Always records regardless of the unfunded cap or rate limiter, and updates in place on key
/// rotation.
pub fn record_deposit_address_on_claim(account: Principal, address: [u8; 20], issued_at: u64) {
    upsert_deposit_address(account, address, issued_at, None);
}

pub fn list_deposit_addresses(request: DepositAddressesRequest) -> DepositAddressesResult {
    let limit = page_limit(request.limit)?;
    let total = DEPOSIT_ADDRESS_ORDER.with_borrow(|order| order.len());
    if total == 0 {
        return Ok(DepositAddressesPage {
            entries: Vec::new(),
            next: None,
            total: 0,
        });
    }
    let end = request.start.unwrap_or(u64::MAX);
    let mut pairs: Vec<(u64, Principal)> = DEPOSIT_ADDRESS_ORDER.with_borrow(|order| {
        order
            .range(..=end)
            .rev()
            .take(limit + 1)
            .map(|entry| (*entry.key(), entry.value()))
            .collect()
    });
    let next = if pairs.len() > limit {
        pairs.pop().map(|(seq, _)| seq)
    } else {
        None
    };
    let entries = DEPOSIT_ADDRESSES.with_borrow(|addresses| {
        pairs
            .into_iter()
            .map(|(_, account)| {
                let stored = addresses
                    .get(&account)
                    .expect("deposit address order entry points to a stored address");
                DepositAddressEntry {
                    account,
                    address: crate::ethereum::checksummed(&stored.address),
                    issued_at: stored.issued_at,
                }
            })
            .collect()
    });
    Ok(DepositAddressesPage { entries, next, total })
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

/// The ledger's root SEC1-compressed secp256k1 public key and 32-byte chain code for the
/// configured threshold ECDSA key (`derivation_path = []`).
pub async fn deposit_root_public_key(key_name: &str) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let args = EcdsaPublicKeyArgs {
        canister_id: None,
        derivation_path: vec![],
        key_id: deposit_key_id(key_name),
    };
    let response = ecdsa_public_key(&args)
        .await
        .map_err(|error| Error::PaymentFailed(format!("deriving the deposit root key failed: {error}")))?;
    Ok((response.public_key, response.chain_code))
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

    fn credit_keys(
        account: Principal,
        keys: &[ClaimedDeposit],
        credited: u128,
        refund_claim_fee: bool,
    ) -> PurchaseResult {
        let transfers: Vec<ClaimedTransfer> = keys
            .iter()
            .enumerate()
            .map(|(index, &deposit)| {
                let share = if index == 0 { credited } else { 0 };
                let (chain, log_index) = match deposit {
                    ClaimedDeposit::Ethereum { key, .. } => (
                        PaymentChain::Ethereum,
                        u32::from_be_bytes(key[32..36].try_into().unwrap()),
                    ),
                    ClaimedDeposit::Chain(key) => (
                        PaymentChain::Base,
                        u32::from_be_bytes(key.0[40..44].try_into().unwrap()),
                    ),
                };
                ClaimedTransfer {
                    deposit,
                    chain,
                    asset: Stablecoin::Usdc,
                    token_amount: share / u128::from(MICRODOLLAR),
                    credited: share,
                    log_index,
                }
            })
            .collect();
        credit_claimed_deposits(account, [0xAA; 20], &transfers, 1_000_000_000, refund_claim_fee)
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
        credit_keys(alice, &keys[..2], minimum, true).unwrap();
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

        credit_keys(alice, &[eth], minimum, true).unwrap();
        assert!(is_credited(&eth));
        assert!(!is_credited(&base));
        assert!(!is_credited(&other_chain));

        crate::charge_pointless_claim(alice).unwrap();
        credit_keys(alice, &[base], minimum, true).unwrap();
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
            credit_keys(carol, &keys, minimum - 1, true),
            Err(Error::PurchaseTooSmall((minimum - 1).into()))
        );
        assert!(!is_credited(&keys[0]), "a refused claim records nothing");
        assert_eq!(credit_keys(carol, &keys[..0], 0, true), Err(Error::NothingToClaim));
        assert_eq!(crate::stored_balance(carol), Some(Int::from(0)));

        let purchase = credit_keys(carol, &keys, minimum, true).unwrap();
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
        credit_keys(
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
        credit_keys(alice, &[chain_key(10, &[0x66; 32], 0)], minimum, true).unwrap();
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
            credit_keys(bob, &[key], i64::MAX as u128 + 1, true),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!is_credited(&key), "a refused credit records no deposit");

        credit_keys(bob, &[eth_key(&[8; 32], 1)], u128::from(MINIMUM_PURCHASE), true).unwrap();
        assert!(
            matches!(
                credit_keys(bob, &[key], i64::MAX as u128, true),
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
            credit_keys(account, &[key], minimum - 1, true),
            Err(Error::PurchaseTooSmall((minimum - 1).into()))
        );
        assert!(!is_credited(&key));
        assert_eq!(crate::stored_balance(account), Some(Int::from(-fee)));
        assert_eq!(credit_keys(account, &[key], 0, true), Err(Error::NothingToClaim));

        let purchase = credit_keys(account, &[key], minimum, true).unwrap();
        assert_eq!(purchase.credited, Nat::from(MINIMUM_PURCHASE));
        assert_eq!(purchase.balance, Int::from(i64::try_from(MINIMUM_PURCHASE).unwrap()));
        assert!(is_credited(&key));
        assert_eq!(
            credit_keys(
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
        assert_eq!(credit_keys(newcomer, &[key], 0, false), Err(Error::NothingToClaim));
        assert_eq!(
            credit_keys(newcomer, &[key], minimum - 1, false),
            Err(Error::PurchaseTooSmall((minimum - 1).into()))
        );
        assert_eq!(crate::stored_balance(newcomer), None);
        assert!(!is_credited(&key));

        let purchase = credit_keys(newcomer, &[key], minimum, false).unwrap();
        assert_eq!(purchase.credited, Nat::from(MINIMUM_PURCHASE));
        assert_eq!(purchase.balance, Int::from(i64::try_from(MINIMUM_PURCHASE).unwrap()));
        assert_eq!(
            crate::stored_balance(newcomer),
            Some(Int::from(i64::try_from(MINIMUM_PURCHASE).unwrap()))
        );
        assert!(is_credited(&key));

        let concurrent = credit_keys(newcomer, &[key_second], minimum, false).unwrap();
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
            let state = GcraRateLimit { tat_ns: value };
            let bytes = state.to_bytes().into_owned();
            assert_eq!(bytes, value.to_be_bytes());
            assert_eq!(GcraRateLimit::from_bytes(Cow::Owned(bytes)), state);
        }

        let acquire = |limiter: &mut GcraRateLimit, now_ns: u64, outcalls: u64| {
            limiter.try_acquire(
                now_ns,
                outcalls,
                NEW_ACCOUNT_OUTCALL_INTERVAL_NS,
                NEW_ACCOUNT_BURST_WINDOW_NS,
                "too many unpaid claims; try again later",
            )
        };

        let mut limiter = GcraRateLimit::default();
        let t0 = 1_000_000_000_000u64;
        for _ in 0..10 {
            let reserved = acquire(&mut limiter, t0, 3).unwrap();
            assert_eq!(reserved, 3 * NEW_ACCOUNT_OUTCALL_INTERVAL_NS);
        }
        assert!(matches!(acquire(&mut limiter, t0, 3), Err(Error::PaymentFailed(_))));

        let almost_ready = t0 + 3 * NEW_ACCOUNT_OUTCALL_INTERVAL_NS - 1;
        assert!(matches!(
            acquire(&mut limiter, almost_ready, 3),
            Err(Error::PaymentFailed(_))
        ));

        let ready = t0 + 3 * NEW_ACCOUNT_OUTCALL_INTERVAL_NS;
        let reserved = acquire(&mut limiter, ready, 3).unwrap();
        assert!(matches!(acquire(&mut limiter, ready, 3), Err(Error::PaymentFailed(_))));

        limiter.refund(reserved);
        acquire(&mut limiter, ready, 3).unwrap();

        let later = ready + NEW_ACCOUNT_BURST_WINDOW_NS * 2;
        acquire(&mut limiter, later, 22).unwrap();
        assert!(matches!(acquire(&mut limiter, later, 9), Err(Error::PaymentFailed(_))));
        acquire(&mut limiter, later, 8).unwrap();

        let mut near_max = GcraRateLimit { tat_ns: u64::MAX - 1 };
        assert!(matches!(
            acquire(&mut near_max, u64::MAX - 1, 3),
            Ok(reserved) if reserved == 3 * NEW_ACCOUNT_OUTCALL_INTERVAL_NS
        ));
        assert_eq!(near_max.tat_ns, u64::MAX);
    }

    #[test]
    fn delegated_claim_rate_limit_enforces_per_account_fairness_and_global_burst() {
        DELEGATED_CLAIM_RATE_LIMIT.with_borrow_mut(|stored| stored.set(GcraRateLimit::default()));
        DELEGATED_CLAIM_ACCOUNT_RATE_LIMITS.with_borrow_mut(|limits| limits.clear_new());
        let t0 = 2_000_000_000_000u64;
        let noisy = Principal::self_authenticating([1]);
        let other = Principal::self_authenticating([2]);

        for _ in 0..8 {
            acquire_delegated_claim_slot(noisy, t0, 3).unwrap();
        }
        assert!(matches!(
            acquire_delegated_claim_slot(noisy, t0, 3),
            Err(Error::PaymentFailed(ref msg)) if msg.contains("too many delegated claims for account")
        ));

        acquire_delegated_claim_slot(other, t0, 3).unwrap();

        let almost_account_ready = t0 + 3 * DELEGATED_CLAIM_ACCOUNT_OUTCALL_INTERVAL_NS - 1;
        assert!(matches!(
            acquire_delegated_claim_slot(noisy, almost_account_ready, 3),
            Err(Error::PaymentFailed(_))
        ));
        let account_ready = t0 + 3 * DELEGATED_CLAIM_ACCOUNT_OUTCALL_INTERVAL_NS;
        acquire_delegated_claim_slot(noisy, account_ready, 3).unwrap();

        DELEGATED_CLAIM_RATE_LIMIT.with_borrow_mut(|stored| stored.set(GcraRateLimit::default()));
        DELEGATED_CLAIM_ACCOUNT_RATE_LIMITS.with_borrow_mut(|limits| limits.clear_new());
        for i in 0u8..5 {
            let account = Principal::self_authenticating([10 + i]);
            acquire_delegated_claim_slot(account, t0, 22).unwrap();
        }
        let tail = Principal::self_authenticating([20]);
        acquire_delegated_claim_slot(tail, t0, 10).unwrap();
        let fresh = Principal::self_authenticating([21]);
        assert!(matches!(
            acquire_delegated_claim_slot(fresh, t0, 1),
            Err(Error::PaymentFailed(ref msg)) if msg.contains("too many delegated claims")
        ));

        let almost_global_ready = t0 + 3 * DELEGATED_CLAIM_OUTCALL_INTERVAL_NS - 1;
        assert!(matches!(
            acquire_delegated_claim_slot(fresh, almost_global_ready, 3),
            Err(Error::PaymentFailed(_))
        ));
        let global_ready = t0 + 3 * DELEGATED_CLAIM_OUTCALL_INTERVAL_NS;
        acquire_delegated_claim_slot(fresh, global_ready, 3).unwrap();
        assert!(matches!(
            acquire_delegated_claim_slot(fresh, global_ready, 1),
            Err(Error::PaymentFailed(_))
        ));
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
    fn stored_claimer_roundtrip() {
        let mut max_principal = [0xAAu8; 29];
        max_principal[28] = 0x02;
        for account in [
            Principal::management_canister(),
            Principal::self_authenticating([1]),
            Principal::from_slice(&max_principal),
        ] {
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
    fn credited_tx_account_key_roundtrips_and_isolates_by_config_fingerprint_and_account() {
        CREDITED_TX_ACCOUNTS.with_borrow_mut(|credited| credited.clear_new());

        let alice = Principal::self_authenticating([0xA1]);
        let bob = Principal::self_authenticating([0xB2]);
        let fp_a = [0xAA; 32];
        let fp_b = [0xBB; 32];
        let tx = [0x11; 32];

        let key = CreditedTxAccountKey {
            config_fingerprint: fp_a,
            tx_hash: tx,
            account: alice,
        };
        let encoded = key.to_bytes().into_owned();
        assert_eq!(CreditedTxAccountKey::from_bytes(Cow::Owned(encoded)), key);

        assert!(!is_tx_credited_to(fp_a, &tx, alice));
        record_credited_tx_account(fp_a, tx, alice);
        assert!(is_tx_credited_to(fp_a, &tx, alice));
        assert!(!is_tx_credited_to(fp_a, &tx, bob));
        assert!(!is_tx_credited_to(fp_b, &tx, alice));

        let eth_deposit = ClaimedDeposit::Ethereum {
            chain_id: 1,
            key: deposit_key(&tx, 0),
        };
        assert_eq!(eth_deposit.tx_hash(), tx);
        let base_deposit = ClaimedDeposit::Chain(chain_deposit_key(8453, &tx, 1));
        assert_eq!(base_deposit.tx_hash(), tx);
    }

    #[test]
    fn stored_deposit_record_and_keys_roundtrip() {
        let mut max_principal = [0xABu8; 29];
        max_principal[28] = 0x02;
        for (account, chain, asset) in [
            (
                Principal::management_canister(),
                PaymentChain::Ethereum,
                Stablecoin::Usdc,
            ),
            (
                Principal::self_authenticating([0x12]),
                PaymentChain::Ethereum,
                Stablecoin::Usdt,
            ),
            (
                Principal::from_slice(&max_principal),
                PaymentChain::Base,
                Stablecoin::Usdc,
            ),
        ] {
            let record = StoredDepositRecord {
                account,
                chain,
                asset,
                token_amount: 12_345_678,
                credited: 1_234_567_800,
                tx_hash: [0x99; 32],
                log_index: 7,
                credited_at: 1_700_000_000_000_000_000,
            };
            let encoded = record.to_bytes().into_owned();
            assert_eq!(StoredDepositRecord::from_bytes(Cow::Owned(encoded)), record);

            let key = AccountDepositKey {
                account,
                deposit_id: 42,
            };
            let key_bytes = key.to_bytes().into_owned();
            assert_eq!(key_bytes.len(), ACCOUNT_DEPOSIT_KEY_SIZE);
            assert_eq!(AccountDepositKey::from_bytes(Cow::Owned(key_bytes)), key);
        }

        let stored_addr = StoredDepositAddress {
            address: [0x5Au8; 20],
            issued_at: 1_700_000_000_123_456_789,
            seq: 9,
        };
        let encoded_addr = stored_addr.to_bytes().into_owned();
        assert_eq!(encoded_addr.len(), STORED_DEPOSIT_ADDRESS_SIZE);
        assert_eq!(StoredDepositAddress::from_bytes(Cow::Owned(encoded_addr)), stored_addr);
    }

    #[test]
    fn deposit_log_records_transfers_pages_newest_first_and_filters_by_account() {
        DEPOSIT_LOG.with_borrow_mut(|log| log.clear_new());
        DEPOSIT_LOG_BY_ACCOUNT.with_borrow_mut(|index| index.clear_new());

        let alice = Principal::self_authenticating([0xC1]);
        let bob = Principal::self_authenticating([0xC2]);
        let carol = Principal::self_authenticating([0xC3]);

        assert_eq!(
            list_deposits(DepositsRequest::default()),
            Ok(DepositsPage {
                entries: Vec::new(),
                next: None,
                total: 0,
            })
        );
        assert!(matches!(
            list_deposits(DepositsRequest {
                start: None,
                limit: Some(0),
                account: None,
            }),
            Err(Error::InvalidArgument(_))
        ));

        let tx0 = [0x10; 32];
        let tx1 = [0x20; 32];
        let tx2 = [0x30; 32];
        credit_claimed_deposits(
            alice,
            [0xA1; 20],
            &[ClaimedTransfer {
                deposit: eth_key(&tx0, 2),
                chain: PaymentChain::Ethereum,
                asset: Stablecoin::Usdc,
                token_amount: 10_000_000,
                credited: 1_000_000_000,
                log_index: 2,
            }],
            100,
            false,
        )
        .unwrap();
        credit_claimed_deposits(
            bob,
            [0xB2; 20],
            &[ClaimedTransfer {
                deposit: chain_key(BASE_CHAIN_ID, &tx1, 0),
                chain: PaymentChain::Base,
                asset: Stablecoin::Usdc,
                token_amount: 12_000_000,
                credited: 1_200_000_000,
                log_index: 0,
            }],
            200,
            false,
        )
        .unwrap();
        credit_claimed_deposits(
            alice,
            [0xA1; 20],
            &[ClaimedTransfer {
                deposit: eth_key(&tx2, 5),
                chain: PaymentChain::Ethereum,
                asset: Stablecoin::Usdt,
                token_amount: 15_000_000,
                credited: 1_500_000_000,
                log_index: 5,
            }],
            300,
            false,
        )
        .unwrap();

        let page1 = list_deposits(DepositsRequest {
            start: None,
            limit: Some(2),
            account: None,
        })
        .unwrap();
        assert_eq!(page1.total, 3);
        assert_eq!(page1.next, Some(0));
        assert_eq!(page1.entries.len(), 2);
        assert_eq!(page1.entries[0].id, 2);
        assert_eq!(page1.entries[0].account, alice);
        assert_eq!(page1.entries[0].asset, Stablecoin::Usdt);
        assert_eq!(page1.entries[0].status, DepositStatus::Credited);
        assert_eq!(page1.entries[1].id, 1);
        assert_eq!(page1.entries[1].account, bob);
        assert_eq!(page1.entries[1].chain, PaymentChain::Base);

        let page2 = list_deposits(DepositsRequest {
            start: page1.next,
            limit: Some(2),
            account: None,
        })
        .unwrap();
        assert_eq!(page2.total, 3);
        assert_eq!(page2.next, None);
        assert_eq!(page2.entries.len(), 1);
        assert_eq!(page2.entries[0].id, 0);
        assert_eq!(page2.entries[0].account, alice);
        assert_eq!(page2.entries[0].log_index, 2);

        let alice_page1 = list_deposits(DepositsRequest {
            start: None,
            limit: Some(1),
            account: Some(alice),
        })
        .unwrap();
        assert_eq!(alice_page1.total, 2);
        assert_eq!(alice_page1.entries.len(), 1);
        assert_eq!(alice_page1.entries[0].id, 2);
        assert_eq!(alice_page1.next, Some(0));

        let alice_page2 = list_deposits(DepositsRequest {
            start: alice_page1.next,
            limit: Some(1),
            account: Some(alice),
        })
        .unwrap();
        assert_eq!(alice_page2.total, 2);
        assert_eq!(alice_page2.entries.len(), 1);
        assert_eq!(alice_page2.entries[0].id, 0);
        assert_eq!(alice_page2.next, None);

        let carol_page = list_deposits(DepositsRequest {
            start: None,
            limit: Some(10),
            account: Some(carol),
        })
        .unwrap();
        assert_eq!(carol_page.total, 0);
        assert!(carol_page.entries.is_empty());
        assert_eq!(carol_page.next, None);
    }

    #[test]
    fn deposit_address_registry_records_once_and_pages_newest_first() {
        DEPOSIT_ADDRESSES.with_borrow_mut(|addresses| addresses.clear_new());
        DEPOSIT_ADDRESS_ORDER.with_borrow_mut(|order| order.clear_new());
        DEPOSIT_ADDRESS_RATE_LIMIT.with_borrow_mut(|stored| stored.set(GcraRateLimit::default()));

        let alice = Principal::self_authenticating([0xD1]);
        let bob = Principal::self_authenticating([0xD2]);
        let carol = Principal::self_authenticating([0xD3]);

        record_deposit_address_on_issue(Principal::anonymous(), [0x01; 20], 50);
        assert_eq!(
            list_deposit_addresses(DepositAddressesRequest::default())
                .unwrap()
                .total,
            0
        );

        record_deposit_address_on_issue(alice, [0x11; 20], 100);
        record_deposit_address_on_issue(alice, [0x11; 20], 999);
        record_deposit_address_on_issue(bob, [0x33; 20], 200);
        record_deposit_address_on_issue(carol, [0x44; 20], 300);

        let page1 = list_deposit_addresses(DepositAddressesRequest {
            start: None,
            limit: Some(2),
        })
        .unwrap();
        assert_eq!(page1.total, 3);
        assert_eq!(page1.next, Some(0));
        assert_eq!(page1.entries.len(), 2);
        assert_eq!(page1.entries[0].account, carol);
        assert_eq!(page1.entries[0].issued_at, 300);
        assert_eq!(page1.entries[1].account, bob);
        assert_eq!(page1.entries[1].issued_at, 200);

        let page2 = list_deposit_addresses(DepositAddressesRequest {
            start: page1.next,
            limit: Some(2),
        })
        .unwrap();
        assert_eq!(page2.total, 3);
        assert_eq!(page2.next, None);
        assert_eq!(page2.entries.len(), 1);
        assert_eq!(page2.entries[0].account, alice);
        assert_eq!(page2.entries[0].address, crate::ethereum::checksummed(&[0x11; 20]));
        assert_eq!(page2.entries[0].issued_at, 100);

        assert_eq!(page_limit(None), Ok(MAX_PAGE_LIMIT as usize));
        assert_eq!(page_limit(Some(MAX_PAGE_LIMIT + 50)), Ok(MAX_PAGE_LIMIT as usize));
        assert!(matches!(page_limit(Some(0)), Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn deposit_address_registry_bounds_unfunded_writes_and_bypasses_for_funded_and_claims() {
        DEPOSIT_ADDRESSES.with_borrow_mut(|addresses| addresses.clear_new());
        DEPOSIT_ADDRESS_ORDER.with_borrow_mut(|order| order.clear_new());
        DEPOSIT_ADDRESS_RATE_LIMIT.with_borrow_mut(|stored| stored.set(GcraRateLimit::default()));

        let t0 = 5_000_000_000_000u64;
        for i in 0..DEPOSIT_ADDRESS_REG_BURST {
            let p = Principal::self_authenticating((0x1000u32 + i as u32).to_be_bytes());
            assert!(upsert_deposit_address(
                p,
                [i as u8; 20],
                t0,
                Some(MAX_UNFUNDED_DEPOSIT_ADDRESSES)
            ));
        }
        let throttled = Principal::self_authenticating(0x2000u32.to_be_bytes());
        assert!(!upsert_deposit_address(
            throttled,
            [0xEE; 20],
            t0,
            Some(MAX_UNFUNDED_DEPOSIT_ADDRESSES)
        ));
        assert_eq!(
            list_deposit_addresses(DepositAddressesRequest::default())
                .unwrap()
                .total,
            DEPOSIT_ADDRESS_REG_BURST
        );

        assert!(upsert_deposit_address(
            throttled,
            [0xEE; 20],
            t0 + DEPOSIT_ADDRESS_REG_INTERVAL_NS,
            Some(MAX_UNFUNDED_DEPOSIT_ADDRESSES)
        ));

        let capped = Principal::self_authenticating(0x2001u32.to_be_bytes());
        assert!(!upsert_deposit_address(
            capped,
            [0xEF; 20],
            t0 + DEPOSIT_ADDRESS_REG_BURST_WINDOW_NS,
            Some(DEPOSIT_ADDRESS_REG_BURST + 1)
        ));

        crate::credit(capped, 100).unwrap();
        record_deposit_address_on_issue(capped, [0xEF; 20], t0);
        let after_funded = list_deposit_addresses(DepositAddressesRequest::default()).unwrap();
        assert_eq!(after_funded.total, DEPOSIT_ADDRESS_REG_BURST + 2);
        assert_eq!(after_funded.entries[0].account, capped);

        let claimant = Principal::self_authenticating(0x2002u32.to_be_bytes());
        record_deposit_address_on_claim(claimant, [0xFA; 20], t0);
        let after_claim = list_deposit_addresses(DepositAddressesRequest::default()).unwrap();
        assert_eq!(after_claim.total, DEPOSIT_ADDRESS_REG_BURST + 3);
        assert_eq!(after_claim.entries[0].account, claimant);
    }

    #[test]
    fn deposit_address_registry_updates_on_key_rotation() {
        DEPOSIT_ADDRESSES.with_borrow_mut(|addresses| addresses.clear_new());
        DEPOSIT_ADDRESS_ORDER.with_borrow_mut(|order| order.clear_new());
        DEPOSIT_ADDRESS_RATE_LIMIT.with_borrow_mut(|stored| stored.set(GcraRateLimit::default()));

        let alice = Principal::self_authenticating([0xE1]);
        let bob = Principal::self_authenticating([0xE2]);
        let t0 = 1_000_000_000u64;

        record_deposit_address_on_issue(alice, [0x11; 20], t0);
        record_deposit_address_on_issue(bob, [0x22; 20], t0 + 10);
        record_deposit_address_on_claim(alice, [0x99; 20], t0 + 20);

        let page = list_deposit_addresses(DepositAddressesRequest::default()).unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[0].account, alice);
        assert_eq!(page.entries[0].address, crate::ethereum::checksummed(&[0x99; 20]));
        assert_eq!(page.entries[0].issued_at, t0 + 20);
        assert_eq!(page.entries[1].account, bob);
        assert_eq!(page.entries[1].address, crate::ethereum::checksummed(&[0x22; 20]));
        assert_eq!(page.entries[1].issued_at, t0 + 10);
    }
}
