#![deny(missing_docs)]

//! WASI 0.3 teeVM command component.
//!
//! The CLI owns argv and stdio. Sealing and verification stay in `teevm-core`.
//! Run the compiled component with Wasmtime.

mod args;

#[cfg(any(test, all(target_os = "wasi", target_env = "p3")))]
mod identity;

#[cfg(any(test, all(target_os = "wasi", target_env = "p3")))]
mod offline;

pub use args::{
    Command, Flags, Invocation, PreviousModule, SignDeployKey, SignDeploySource, SignerCommand, SignerIdentifier,
    VerifyCommand, VkSource, help, parse,
};

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(all(target_os = "wasi", target_env = "p3"))]
mod run;

#[cfg(all(target_os = "wasi", target_env = "p3"))]
mod command {
    struct Guest;

    impl wasip3::exports::cli::run::Guest for Guest {
        async fn run() -> Result<(), ()> {
            match crate::run::main().await {
                Ok(()) => Ok(()),
                Err(error) => {
                    eprintln!("{error}");
                    Err(())
                }
            }
        }
    }

    wasip3::cli::command::export!(Guest);
}
