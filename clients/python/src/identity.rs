use std::sync::Arc;

use ic_agent::Identity as _;
use pyo3::prelude::*;
use teevm_client::{
    identity_ed25519 as native_ed25519, identity_from_pem as native_from_pem, identity_secp256k1 as native_secp256k1,
};
use zeroize::Zeroizing;

use crate::error::{from_argument, identity_error};

/// Caller identity used to sign IC HTTP requests.
#[pyclass(name = "Identity", module = "teevm", frozen)]
#[derive(Clone)]
pub struct Identity {
    inner: Arc<dyn ic_agent::Identity>,
}

#[pymethods]
impl Identity {
    /// Principal of this identity, in text form.
    fn principal(&self) -> PyResult<String> {
        self.inner
            .sender()
            .map(|principal| principal.to_text())
            .map_err(|error| identity_error(error.to_string()))
    }
}

impl Identity {
    pub fn inner(&self) -> Arc<dyn ic_agent::Identity> {
        Arc::clone(&self.inner)
    }
}

/// Ed25519 PKCS#8 PEM, the same encoding `dfx` writes.
#[pyfunction]
#[pyo3(name = "identity_from_pem")]
pub fn identity_from_pem(pem: &[u8]) -> PyResult<Identity> {
    let inner = native_from_pem(pem).map_err(|error| identity_error(error.to_string()))?;
    Ok(Identity { inner })
}

/// Ed25519 seed, RFC 8032. The seed must be 32 bytes.
#[pyfunction]
#[pyo3(name = "identity_ed25519")]
pub fn identity_ed25519(secret: &[u8]) -> PyResult<Identity> {
    let bytes = Zeroizing::new(<[u8; 32]>::try_from(secret).map_err(|_| {
        from_argument(teevm_core::ArgumentError::Length {
            field: "ed25519 secret",
            expected: 32,
            got: secret.len(),
        })
    })?);
    Ok(Identity {
        inner: native_ed25519(*bytes),
    })
}

/// secp256k1 identity from a 32-byte secret.
#[pyfunction]
#[pyo3(name = "identity_secp256k1")]
pub fn identity_secp256k1(secret: &[u8]) -> PyResult<Identity> {
    let bytes = Zeroizing::new(<[u8; 32]>::try_from(secret).map_err(|_| {
        from_argument(teevm_core::ArgumentError::Length {
            field: "secp256k1 secret",
            expected: 32,
            got: secret.len(),
        })
    })?);
    let inner = native_secp256k1(*bytes).map_err(|error| identity_error(error.to_string()))?;
    Ok(Identity { inner })
}
