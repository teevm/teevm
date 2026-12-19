use candid::Principal;
use teevm_core::{Clock, Transport, TransportError};

use crate::clock::unix_time_ns;
use crate::ic::IcHttp;

/// WASI clock used by certificate checks.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WasiClock;

impl Clock for WasiClock {
    fn unix_time_ns(&self) -> u128 {
        unix_time_ns()
    }
}

/// [`Transport`] over IC HTTP v2 and v3.
pub(crate) struct WasiTransport {
    http: IcHttp,
}

impl WasiTransport {
    /// Wraps an IC HTTP client.
    pub(crate) fn new(http: IcHttp) -> Self {
        Self { http }
    }
}

impl Transport for WasiTransport {
    fn caller(&self) -> Principal {
        self.http.caller()
    }

    async fn query(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.http
            .query(canister, method, args)
            .await
            .map_err(|error| TransportError::new(error.to_string()))
    }

    async fn update(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.http
            .update(canister, method, args)
            .await
            .map_err(|error| TransportError::new(error.to_string()))
    }
}
