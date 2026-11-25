//! x402 payment gateway for the teeVM canister.
//!
//! The canister cannot answer HTTP 402. This gateway does: it quotes each request in USDC on Base
//! Sepolia, has a facilitator verify the payer's signed authorization, calls the canister under
//! its own principal (the only kind the canister accepts paid calls from), and settles the
//! payment once the canister has consumed it.

pub mod canister;
pub mod client;
pub mod evm;
pub mod facilitator;
pub mod http;
pub mod service;
pub mod x402;
