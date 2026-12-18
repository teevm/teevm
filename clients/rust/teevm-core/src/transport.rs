use std::future::Future;

use candid::Principal;

pub trait Clock: Send + Sync {
    fn unix_time_ns(&self) -> u128;
}

/// Bytes in and bytes out of one canister method.
///
/// `query` and `update` return the candid reply. Both must already be authenticated for that
/// canister and method. `run` seals to the `prepare` key before it checks stdout, so an
/// unverified update reply can substitute its own key. The caller principal is the immediate
/// caller of `run`, which HPKE `info` binds.
pub trait Transport: Send + Sync {
    fn caller(&self) -> Principal;

    fn query<'a>(
        &'a self,
        canister: Principal,
        method: &'a str,
        args: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a;

    fn update<'a>(
        &'a self,
        canister: Principal,
        method: &'a str,
        args: &'a [u8],
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    pub message: String,
}

impl TransportError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}
