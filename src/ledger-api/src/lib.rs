//! Candid types of the teeVM credit ledger, shared by the ledger canister and the teeVM canister.
//!
//! Credits are USD, counted in microcents ($10⁻⁸): [`DOLLAR`] microcents are $1.00. A balance is an
//! `i64`, about $92 billion at most, so a grant, purchase, or charge that does not fit is refused.

use candid::{CandidType, Deserialize, Int, Nat, Principal};

pub const DOLLAR: u64 = 100_000_000;
pub const CENT: u64 = DOLLAR / 100;
/// One base unit of USDC or USDT. Both are taken at $1.00, with no rate table.
pub const MICRODOLLAR: u64 = DOLLAR / 1_000_000;
/// The least one claim may credit.
pub const MINIMUM_PURCHASE: u64 = 10 * DOLLAR;
/// Flat fee for one `claim_deposits` that credits nothing.
pub const POINTLESS_CLAIM_FEE: u64 = 25 * CENT;

const _: () = assert!(POINTLESS_CLAIM_FEE == 25_000_000 && POINTLESS_CLAIM_FEE == DOLLAR / 4);

/// Canister environment variable holding the ledger's ID. `icp deploy` sets
/// `PUBLIC_CANISTER_ID:<name>` in every canister for every canister in `icp.yaml`.
pub const LEDGER_ID_VAR: &str = "PUBLIC_CANISTER_ID:ledger";
/// Canister environment variable holding the teeVM canister's ID. That canister may charge.
pub const TEEVM_ID_VAR: &str = "PUBLIC_CANISTER_ID:teevm";

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GrantRequest {
    pub account: Principal,
    /// Microcents; must be positive, and the balance after it must fit in an `i64`.
    pub amount: Nat,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChargeRequest {
    pub account: Principal,
    /// Microcents, at most `i64::MAX`. `charge` takes it only when the balance after it is zero or
    /// above. A negative result is refused and the balance is unchanged.
    pub amount: Nat,
}

/// One call's reservation against `account`. `reserved` is what `charge` added for that call.
/// `used` is how much of it the call spent. `settle` credits `reserved - used` and releases the
/// whole `reserved` amount.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SettleRequest {
    pub account: Principal,
    /// Microcents. Must be positive, must fit in an `i64`, and must be at most `Reserved(caller, account)`.
    pub reserved: Nat,
    /// Microcents. Must fit in an `i64` and must be at most `reserved`. Equal to `reserved` when the
    /// call spent the whole reservation.
    pub used: Nat,
}

/// Base mainnet chain ID.
pub const BASE_CHAIN_ID: u64 = 8453;
/// Official Circle USDC contract on Base mainnet.
pub const BASE_USDC_CONTRACT: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

/// Ledger method errors. Kept at seven variants so external chargers decoding their own copy stay
/// compatible.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The caller may not call this method.
    Unauthorized(String),
    InvalidArgument(String),
    /// The ledger has no balance for this account.
    NoAccount,
    /// The ledger does not accept payments on the requested chain.
    NotAccepted(String),
    /// A payment could not be collected or verified, so nothing was credited, or a withdrawal
    /// could not be signed or sent.
    PaymentFailed(String),
    /// None of the named transactions adds credit: none is a finalized, successful transfer of an
    /// accepted stablecoin to the caller's deposit address that was not credited before. No deposit
    /// was recorded.
    NothingToClaim,
    /// The deposits left to credit are worth this many microcents, less than the minimum purchase.
    /// No deposit was credited or recorded, so they count toward a later claim.
    PurchaseTooSmall(Nat),
}

/// The account's balance in microcents after the operation.
pub type BalanceResult = Result<Int, Error>;

/// EVM chains on which the ledger accepts stablecoin payments.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentChain {
    Ethereum,
    Base,
}

/// Where the ledger looks for payments. Left out, it takes none.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentConfig {
    pub ethereum: Option<EthereumPayments>,
    #[serde(default)]
    pub base: Option<BasePayments>,
}

/// USDC and USDT on an Ethereum chain.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthereumPayments {
    /// JSON-RPC endpoint. The ledger trusts what it reports about the chain. The URL may contain
    /// an API key. Only a controller can read it back from `payment_config`.
    pub rpc_url: String,
    pub chain_id: u64,
    /// Threshold ECDSA key that controls the deposit addresses.
    pub ecdsa_key_name: String,
    /// ERC-20 contract addresses, as 0x-prefixed hex.
    pub usdc_contract: String,
    pub usdt_contract: String,
}

/// USDC on Base.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BasePayments {
    /// JSON-RPC endpoint. The ledger trusts what it reports about the chain. The URL may contain
    /// an API key. Only a controller can read it back from `payment_config`.
    pub rpc_url: String,
    pub chain_id: u64,
    /// Threshold ECDSA key that controls the deposit addresses. Must match `ethereum.ecdsa_key_name`
    /// when both chains are configured.
    pub ecdsa_key_name: String,
    /// ERC-20 USDC contract address, as 0x-prefixed hex.
    pub usdc_contract: String,
}

/// Claims finalized stablecoin deposits on a specific chain.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ClaimDepositsRequest {
    pub chain: PaymentChain,
    pub tx_hashes: Vec<String>,
}

/// Claims finalized stablecoin deposits on a specific chain for `account`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ClaimDepositsForRequest {
    pub account: Principal,
    pub chain: PaymentChain,
    pub tx_hashes: Vec<String>,
}

pub type SetClaimerResult = Result<(), Error>;

pub type ClaimerResult = Result<Option<Principal>, Error>;

pub type SetPaymentConfigResult = Result<(), Error>;

pub type ChargerSetResult = Result<(), Error>;

/// `payment_config` returns this. Only a controller receives `Ok`. The URL inside may contain an
/// API key, so every other caller gets `Err(Unauthorized)` and the error text does not include it.
pub type PaymentConfigResult = Result<PaymentConfig, Error>;

/// The caller's EVM deposit address (shared across Ethereum and Base).
pub type DepositAddressResult = Result<String, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Purchase {
    /// Microcents added to the caller's balance.
    pub credited: Nat,
    /// The caller's balance in microcents afterwards.
    pub balance: Int,
}

pub type PurchaseResult = Result<Purchase, Error>;

/// Result of a delegated claim (`claim_deposits_for` / `claim_deposits_for_on`). Omits the target
/// account's balance so a liveness-only claimer does not learn private balance state.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DelegatedPurchase {
    /// Microcents added to the target account's balance.
    pub credited: Nat,
}

pub type DelegatedPurchaseResult = Result<DelegatedPurchase, Error>;

pub type CreditedDepositsResult = Result<Vec<String>, Error>;

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stablecoin {
    Usdc,
    Usdt,
}

/// Moves tokens out of a deposit address. The address pays the gas in ETH, so it must first hold at
/// least the gas limit times `max_fee_per_gas`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WithdrawRequest {
    /// Whose deposit address to withdraw from.
    pub account: Principal,
    pub token: Stablecoin,
    /// Base units of the token; must be positive.
    pub amount: Nat,
    /// The EVM address that receives the tokens, as 0x-prefixed hex.
    pub to: String,
    /// EIP-1559 fees, in wei.
    pub max_fee_per_gas: Nat,
    pub max_priority_fee_per_gas: Nat,
    /// The deposit address's transaction count, which the transaction must use. Only one
    /// transaction per nonce is ever mined, so retrying an uncertain withdrawal with the same nonce
    /// cannot send twice; a new withdrawal uses the next nonce.
    pub nonce: u64,
    /// Which chain to withdraw on. Absent selects Ethereum.
    #[serde(default)]
    pub chain: Option<PaymentChain>,
}

/// Sweeps native ETH out of a deposit address: sends the full balance at `"latest"` minus the
/// EIP-1559 21,000-gas maximum fee (`21_000 * max_fee_per_gas`) to an externally owned account
/// `to`. Refuses before signing if `to` has contract code or the balance does not exceed that
/// maximum gas cost.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WithdrawEthRequest {
    /// Whose deposit address to sweep ETH from.
    pub account: Principal,
    /// The destination externally owned account (EOA), as 0x-prefixed hex. Contract recipients
    /// are refused.
    pub to: String,
    /// EIP-1559 fees, in wei. `max_fee_per_gas` must be positive.
    pub max_fee_per_gas: Nat,
    pub max_priority_fee_per_gas: Nat,
    /// The deposit address's transaction count, which the transaction must use. Only one
    /// transaction per nonce is ever mined, so retrying an uncertain sweep with the same nonce
    /// cannot send twice; a new sweep uses the next nonce.
    pub nonce: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    /// The deposit address the funds leave.
    pub from: String,
    /// The signed transaction the ledger broadcast. It is mined later; its receipt says whether
    /// the transfer succeeded.
    pub tx_hash: String,
}

/// The ledger's root threshold ECDSA public key and chain code for offline deposit-address
/// derivation (path `["eth-deposit", principal bytes]`).
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DepositRootKey {
    /// 33-byte SEC1-compressed secp256k1 public key.
    pub public_key: Vec<u8>,
    /// 32-byte BIP-32 chain code.
    pub chain_code: Vec<u8>,
}

pub type DepositRootKeyResult = Result<DepositRootKey, Error>;

pub type WithdrawResult = Result<Withdrawal, Error>;

/// Default and maximum page size for controller-only history and listing queries.
pub const MAX_PAGE_LIMIT: u32 = 100;

/// Status of an entry in the ledger's append-only deposit log.
/// Only credited deposits are stored; pending deposits live in the off-chain watcher.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositStatus {
    Credited,
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DepositsRequest {
    /// Inclusive upper-bound deposit id cursor (newest first). Absent starts from the newest entry.
    #[serde(default)]
    pub start: Option<u64>,
    /// Maximum entries to return (default and cap: [`MAX_PAGE_LIMIT`]). Must be positive when set.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Optional filter returning only deposits credited to this principal.
    #[serde(default)]
    pub account: Option<Principal>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DepositRecord {
    /// Monotonic 0-based sequence id in the append-only deposit log.
    pub id: u64,
    /// Account principal that received the credit.
    pub account: Principal,
    /// EVM chain where the transfer occurred.
    pub chain: PaymentChain,
    /// Accepted stablecoin asset (`Usdc` or `Usdt`).
    pub asset: Stablecoin,
    /// Transfer amount in token base units.
    pub token_amount: Nat,
    /// Credit added to `account`'s balance in microcents ($10⁻⁸).
    pub credited: Nat,
    /// Lowercase 0x-prefixed transaction hash.
    pub tx_hash: String,
    /// ERC-20 `Transfer` log index within the transaction receipt.
    pub log_index: u32,
    /// IC timestamp in nanoseconds when the deposit was credited.
    pub credited_at: u64,
    /// Always `Credited`; pending deposits live in the off-chain watcher.
    pub status: DepositStatus,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DepositsPage {
    /// Credited deposit entries, newest first.
    pub entries: Vec<DepositRecord>,
    /// Cursor (`start`) for the next older page, or absent when no older entries remain.
    pub next: Option<u64>,
    /// Total credited deposits recorded since upgrade (or for the filtered `account`).
    pub total: u64,
}

pub type DepositsResult = Result<DepositsPage, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DepositAddressesRequest {
    /// Inclusive upper-bound sequence cursor (newest first). Absent starts from the newest entry.
    #[serde(default)]
    pub start: Option<u64>,
    /// Maximum entries to return (default and cap: [`MAX_PAGE_LIMIT`]). Must be positive when set.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DepositAddressEntry {
    /// Account principal owning the deposit address.
    pub account: Principal,
    /// EIP-55 checksummed EVM deposit address (shared across Ethereum and Base).
    pub address: String,
    /// IC timestamp in nanoseconds when the address was first recorded.
    pub issued_at: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DepositAddressesPage {
    /// Issued deposit address entries, newest first.
    pub entries: Vec<DepositAddressEntry>,
    /// Cursor (`start`) for the next older page, or absent when no older entries remain.
    pub next: Option<u64>,
    /// Total deposit addresses recorded since upgrade.
    pub total: u64,
}

pub type DepositAddressesResult = Result<DepositAddressesPage, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountsRequest {
    /// Inclusive lower-bound principal cursor (ascending principal order). Absent starts from the first account.
    #[serde(default)]
    pub start: Option<Principal>,
    /// Maximum entries to return (default and cap: [`MAX_PAGE_LIMIT`]). Must be positive when set.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AccountEntry {
    pub account: Principal,
    /// Balance in microcents ($10⁻⁸). May be negative after unpaid pointless-claim fees.
    pub balance: Int,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AccountsPage {
    /// Account balances in ascending principal order.
    pub entries: Vec<AccountEntry>,
    /// Cursor (`start`) for the next page, or absent when no more accounts remain.
    pub next: Option<Principal>,
    /// Total accounts stored in the ledger.
    pub total: u64,
}

pub type AccountsResult = Result<AccountsPage, Error>;
