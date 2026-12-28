use std::future::Future;

use candid::Principal;

/// Bytes in and bytes out of one canister method.
///
/// `query` and `update` return the candid reply. Both must already be authenticated for that
/// canister and method. `run` seals to the `prepare` key before it checks stdout, so an
/// unverified update reply can substitute its own key. The caller principal is the immediate
/// caller of `run`, which HPKE `info` binds.
pub trait Transport: Send + Sync {
    /// Immediate caller principal. [`crate::seal`] binds this principal.
    fn caller(&self) -> Principal;

    /// Query `canister.method` with Candid `args`.
    ///
    /// Returns the Candid reply bytes. The implementation must authenticate
    /// the replica for this canister and method.
    fn query<'a>(
        &'a self,
        canister: Principal,
        method: &'a str,
        args: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a;

    /// Update `canister.method` with Candid `args`.
    ///
    /// Returns the Candid reply bytes. The implementation must authenticate
    /// the replica for this canister and method.
    fn update<'a>(
        &'a self,
        canister: Principal,
        method: &'a str,
        args: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a;

    /// Registers `principal` with the deposit watcher after [`crate::Client::deposit_address`].
    ///
    /// Best-effort: [`crate::Client::deposit_address`] ignores errors returned here.
    fn watch_deposit_address<'a>(
        &'a self,
        _principal: Principal,
    ) -> impl Future<Output = Result<(), TransportError>> + Send + 'a {
        async { Ok(()) }
    }
}

/// Transport failure. [`crate::ClientError::Transport`] stores [`Self::message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    /// Human-readable failure text from the transport.
    pub message: String,
}

impl TransportError {
    /// Builds a transport error from `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}
