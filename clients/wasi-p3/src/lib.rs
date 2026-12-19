#![deny(missing_docs)]

//! WASI 0.3 teeVM client.
//!
//! The session owns the IC HTTP transport. `teevm-core` owns sealing and offline verification.
//! A network result is returned only after the matching offline check passes.

mod cbor;
mod error;
mod identity;
mod offline;

#[cfg(all(target_os = "wasi", target_env = "p3"))]
mod clock;
#[cfg(all(target_os = "wasi", target_env = "p3"))]
mod http;
#[cfg(all(target_os = "wasi", target_env = "p3"))]
mod ic;
#[cfg(all(target_os = "wasi", target_env = "p3"))]
mod rng;
#[cfg(all(target_os = "wasi", target_env = "p3"))]
mod session;
#[cfg(all(target_os = "wasi", target_env = "p3"))]
mod transport;

#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
mod component;

pub use error::Error;
pub use identity::{Identity, IdentityError};
pub use offline::{now_ns, parse_scheme, verify_attestation, verify_keys, verify_output};

#[cfg(all(target_os = "wasi", target_env = "p3"))]
pub use session::{AttestationKey, Config, DEPLOY_CHUNK, PublicKeys, RunOutput, Session};

#[cfg(all(target_os = "wasi", target_env = "p3"))]
impl From<Error> for String {
    fn from(error: Error) -> Self {
        error.to_string()
    }
}
#[cfg(all(target_os = "wasi", target_env = "p3"))]
pub use transport::{WasiClock, WasiTransport};

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
