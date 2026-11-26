//! Candid types of the teeVM credit ledger, shared by the ledger canister and the teeVM canister.
//!
//! Credits are USD, counted in microcents ($10⁻⁸): [`DOLLAR`] microcents are $1.00. A balance is an
//! `i64`, about $92 billion at most, so a grant, purchase, or charge that does not fit is refused.

use candid::{CandidType, Deserialize, Int, Nat, Principal};

pub const DOLLAR: u64 = 100_000_000;
pub const CENT: u64 = DOLLAR / 100;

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
    /// The account has never received credits.
    NoAccount,
    /// The balance, in microcents, is below zero. The account cannot be charged until a grant
    /// covers the debt.
    BalanceBelowZero(Int),
    /// The account has bought credits but never received a grant, so a charge may not take it
    /// below zero, and its balance in microcents is less than the price.
    InsufficientBalance(Int),
    /// The ledger does not take this asset yet: it has no rate, or its chain is not configured.
    NotAccepted(String),
    /// The payment could not be collected or verified, so nothing was credited.
    PaymentFailed(String),
    /// No confirmed deposit is left to credit.
    NothingToClaim,
}

/// The account's balance in microcents after the operation.
pub type BalanceResult = Result<Int, Error>;

pub type SetGrantersResult = Result<(), Error>;

/// What credits can be bought with.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Asset {
    /// Ether on Ethereum, in wei.
    Eth,
    /// The USDC ERC-20 token on Ethereum, in its base unit.
    Usdc,
    /// The USDT ERC-20 token on Ethereum, in its base unit.
    Usdt,
    /// Bitcoin, in satoshis.
    Btc,
    /// ICP on the ICP ledger, in e8s.
    Icp,
}

impl Asset {
    pub const ALL: [Asset; 5] = [Asset::Eth, Asset::Usdc, Asset::Usdt, Asset::Btc, Asset::Icp];

    /// Base units in one whole token are 10 to this power.
    pub fn decimals(self) -> u32 {
        match self {
            Asset::Eth => 18,
            Asset::Usdc | Asset::Usdt => 6,
            Asset::Btc | Asset::Icp => 8,
        }
    }
}

/// What one whole token buys. A purchase credits the paid amount times this rate, rounded down to a
/// whole microcent.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Rate {
    pub asset: Asset,
    pub microcents_per_token: Nat,
}

pub type SetRatesResult = Result<(), Error>;

/// Where the ledger looks for payments. A chain left out takes no payments.
#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentConfig {
    pub icp: Option<IcpPayments>,
    pub bitcoin: Option<BitcoinPayments>,
    pub ethereum: Option<EthereumPayments>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IcpPayments {
    /// The ICP ledger, which must support ICRC-2.
    pub ledger: Principal,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitcoinNetwork {
    Mainnet,
    Testnet,
    Regtest,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BitcoinPayments {
    pub network: BitcoinNetwork,
    /// Threshold ECDSA key that controls the deposit addresses.
    pub ecdsa_key_name: String,
    /// Confirmations a deposit needs before it is credited, from 1 to 144.
    pub min_confirmations: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EthereumPayments {
    /// JSON-RPC endpoint. The ledger trusts what it reports about the chain.
    pub rpc_url: String,
    pub chain_id: u64,
    /// Threshold ECDSA key that controls the deposit addresses.
    pub ecdsa_key_name: String,
    /// ERC-20 contract addresses, as 0x-prefixed hex.
    pub usdc_contract: String,
    pub usdt_contract: String,
}

pub type SetPaymentConfigResult = Result<(), Error>;

/// The caller's deposit address on a chain.
pub type DepositAddressResult = Result<String, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BuyWithIcpRequest {
    /// e8s taken from the caller with ICRC-2 `transfer_from`. The caller must first approve the
    /// ledger canister for this amount plus the ICP ledger fee.
    pub amount: Nat,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ClaimEthRequest {
    /// A finalized transaction that sends ETH, USDC, or USDT to the caller's deposit address.
    pub tx_hash: String,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Purchase {
    /// Microcents added to the caller's balance.
    pub credited: Nat,
    /// The caller's balance in microcents afterwards.
    pub balance: Int,
}

pub type PurchaseResult = Result<Purchase, Error>;
