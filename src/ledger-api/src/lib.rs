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
/// Flat fee for one `claim_deposits` that credits nothing. $0.25 is 25,000,000 microcents.
///
/// A worst-case claim makes about 23 HTTPS outcalls, about 129 billion cycles, about $0.18.
/// This is a compile-time constant, like teeVM's `prices`. It is not a field of that query:
/// teeVM does not charge it, and a flat fee does not need a setter.
pub const POINTLESS_CLAIM_FEE: u64 = 25 * CENT;

const _: () = assert!(POINTLESS_CLAIM_FEE == 25_000_000 && POINTLESS_CLAIM_FEE == DOLLAR / 4);

/// Canister environment variable holding the ledger's ID. `icp deploy` sets
/// `PUBLIC_CANISTER_ID:<name>` in every canister for every canister in `icp.yaml`.
pub const LEDGER_ID_VAR: &str = "PUBLIC_CANISTER_ID:ledger";
/// Canister environment variable holding the teeVM canister's ID, the only caller allowed to charge.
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
    /// Microcents, at most `i64::MAX`. The whole amount is taken, even if that leaves the balance
    /// below zero.
    pub amount: Nat,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The caller may not call this method.
    Unauthorized(String),
    InvalidArgument(String),
    /// The ledger has no balance for this account.
    NoAccount,
    /// The balance, in microcents, is below zero, so `charge` refuses it until new credits cover
    /// the debt. A pointless `claim_deposits` is not this check.
    BalanceBelowZero(Int),
    /// The ledger takes no payments yet: Ethereum payments are not configured. The pointless-claim
    /// fee still stands.
    NotAccepted(String),
    /// A payment could not be collected or verified, so nothing was credited, or a withdrawal
    /// could not be signed or sent. A claim keeps the pointless-claim fee.
    PaymentFailed(String),
    /// None of the named transactions adds credit: none is a finalized, successful transfer of USDC
    /// or USDT to the caller's deposit address that was not credited before. No deposit was
    /// recorded. The pointless-claim fee stands.
    NothingToClaim,
    /// The deposits left to credit are worth this many microcents, less than the minimum purchase.
    /// No deposit was credited or recorded, so they count toward a later claim. The pointless-claim
    /// fee stands.
    PurchaseTooSmall(Nat),
}

/// The account's balance in microcents after the operation.
pub type BalanceResult = Result<Int, Error>;

/// Where the ledger looks for payments. Left out, it takes none.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentConfig {
    pub ethereum: Option<EthereumPayments>,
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

pub type SetPaymentConfigResult = Result<(), Error>;

/// `payment_config` returns this. Only a controller receives `Ok`. The URL inside may contain an
/// API key, so every other caller gets `Err(Unauthorized)` and the error text does not include it.
pub type PaymentConfigResult = Result<PaymentConfig, Error>;

/// The caller's Ethereum deposit address.
pub type DepositAddressResult = Result<String, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Purchase {
    /// Microcents added to the caller's balance.
    pub credited: Nat,
    /// The caller's balance in microcents afterwards.
    pub balance: Int,
}

pub type PurchaseResult = Result<Purchase, Error>;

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
    /// The Ethereum address that receives the tokens, as 0x-prefixed hex.
    pub to: String,
    /// EIP-1559 fees, in wei.
    pub max_fee_per_gas: Nat,
    pub max_priority_fee_per_gas: Nat,
    /// The deposit address's transaction count, which the transaction must use. Only one
    /// transaction per nonce is ever mined, so retrying an uncertain withdrawal with the same nonce
    /// cannot send twice; a new withdrawal uses the next nonce.
    pub nonce: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    /// The deposit address the tokens leave.
    pub from: String,
    /// The signed transaction the ledger broadcast. It is mined later; its receipt says whether
    /// the transfer succeeded.
    pub tx_hash: String,
}

pub type WithdrawResult = Result<Withdrawal, Error>;
