//! Candid types of the teeVM credit ledger, shared by the ledger canister and the teeVM canister.
//!
//! Credits are USD, counted in picodollars: [`DOLLAR`] picodollars are $1.00.

use candid::{CandidType, Deserialize, Int, Nat, Principal};

pub const DOLLAR: u64 = 1_000_000_000_000;
pub const CENT: u64 = DOLLAR / 100;

/// Canister environment variable holding the ledger's ID. `icp deploy` sets
/// `PUBLIC_CANISTER_ID:<name>` in every canister for every canister in `icp.yaml`.
pub const LEDGER_ID_VAR: &str = "PUBLIC_CANISTER_ID:ledger";
/// Canister environment variable holding the teeVM canister's ID, the only caller allowed to charge.
pub const TEEVM_ID_VAR: &str = "PUBLIC_CANISTER_ID:teevm";

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GrantRequest {
    pub account: Principal,
    /// Picodollars; must be positive.
    pub amount: Nat,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChargeRequest {
    pub account: Principal,
    /// Picodollars. The whole amount is taken, even if that leaves the balance below zero.
    pub amount: Nat,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The caller may not call this method.
    Unauthorized(String),
    InvalidArgument(String),
    /// No credits were ever granted to the account.
    NoAccount,
    /// The balance, in picodollars, is below zero. The account cannot be charged until a grant
    /// covers the debt.
    BalanceBelowZero(Int),
}

/// The account's balance in picodollars after the operation.
pub type BalanceResult = Result<Int, Error>;

pub type SetGrantersResult = Result<(), Error>;
