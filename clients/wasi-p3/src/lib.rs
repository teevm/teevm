#![deny(missing_docs)]

//! WASI 0.3 teeVM client.
//!
//! The session owns the IC HTTP transport. `teevm-core` owns sealing and offline verification.
//! A network result is returned only after the matching offline check passes.
//!
//! # Features
//!
//! - `prove` (default): `Identity`, the IC HTTP `Session`, and the async network calls.
//! - `component` (default): exports `teevm:client/api@0.1.0` (world `client`) on `wasm32-wasip3`.
//!   Without `prove` it exports `teevm:verify/verify@0.1.0` (world `verifier`) on any Wasm target:
//!   the four synchronous offline checks and no host imports.
//!   Build that world for `wasm32-unknown-unknown`. On `wasm32-wasip3` the standard library adds
//!   `wasi:cli` and `wasi:clocks` imports, and jco bindings for those need JSPI.

mod error;
mod offline;

#[cfg(feature = "prove")]
mod cbor;
#[cfg(feature = "prove")]
mod identity;

#[cfg(all(feature = "prove", target_os = "wasi", target_env = "p3"))]
mod clock;
#[cfg(all(feature = "prove", target_os = "wasi", target_env = "p3"))]
mod http;
#[cfg(all(feature = "prove", target_os = "wasi", target_env = "p3"))]
mod ic;
#[cfg(all(feature = "prove", target_os = "wasi", target_env = "p3"))]
mod rng;
#[cfg(all(feature = "prove", target_os = "wasi", target_env = "p3"))]
mod session;
#[cfg(all(feature = "prove", target_os = "wasi", target_env = "p3"))]
mod transport;

#[cfg(all(feature = "component", feature = "prove", target_os = "wasi", target_env = "p3"))]
mod component;
#[cfg(all(feature = "component", not(feature = "prove"), target_family = "wasm"))]
mod verifier;

pub use error::Error;
#[cfg(feature = "prove")]
pub use identity::{Identity, IdentityError};
#[cfg(feature = "prove")]
pub use offline::now_ns;
pub use offline::{ProofRequest, parse_scheme, verify_attestation, verify_keys, verify_output, verify_proof};

#[cfg(all(feature = "prove", target_os = "wasi", target_env = "p3"))]
pub use session::{AttestationKey, PublicKeys, RunOutput, Session};

#[cfg(all(feature = "test-overrides", target_os = "wasi", target_env = "p3"))]
pub use session::Config;

#[cfg(all(target_os = "wasi", target_env = "p3"))]
impl From<Error> for String {
    fn from(error: Error) -> Self {
        error.to_string()
    }
}

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
