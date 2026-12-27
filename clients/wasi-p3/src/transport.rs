use candid::Principal;
use teevm_core::{Transport, TransportError};

use crate::http::post_json_status_with_timeout;
use crate::ic::IcHttp;

const WATCH_CONNECT_TIMEOUT_MS: u64 = 3_000;
const WATCH_TOTAL_TIMEOUT_MS: u64 = 5_000;

/// [`Transport`] over IC HTTP v2 and v3.
pub(crate) struct WasiTransport {
    http: IcHttp,
    watcher_url: Option<String>,
}

impl WasiTransport {
    /// Wraps an IC HTTP client and optional deposit-watcher base URL.
    pub(crate) fn new(http: IcHttp, watcher_url: Option<String>) -> Self {
        Self { http, watcher_url }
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

    async fn watch_deposit_address(&self, principal: Principal) -> Result<(), TransportError> {
        let Some(base_url) = self.watcher_url.as_deref() else {
            return Ok(());
        };
        let endpoint = teevm_core::watch_endpoint(base_url);
        let body = teevm_core::watch_request_body(principal).into_bytes();
        let status = post_json_status_with_timeout(&endpoint, body, WATCH_CONNECT_TIMEOUT_MS, WATCH_TOTAL_TIMEOUT_MS)
            .await
            .map_err(|error| TransportError::new(error.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(TransportError::new(format!("deposit watcher returned HTTP {status}")));
        }
        Ok(())
    }
}
