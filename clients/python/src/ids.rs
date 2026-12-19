use pyo3::prelude::*;
use pyo3::types::PyBytes;
use teevm_core::{Nonce as CoreNonce, SigningNonce as CoreSigningNonce, Vk as CoreVk};

use crate::error::from_argument;

/// 32-byte module identifier.
#[pyclass(name = "Vk", module = "teevm", frozen, eq, hash)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Vk {
    inner: CoreVk,
}

#[pymethods]
impl Vk {
    /// Parses a VK from 32 bytes.
    #[staticmethod]
    fn parse(bytes: &[u8]) -> PyResult<Self> {
        Ok(Self {
            inner: CoreVk::parse(bytes).map_err(from_argument)?,
        })
    }

    /// VK bytes.
    fn as_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }

    /// VK bytes.
    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.as_bytes(py)
    }

    /// Hex representation of this VK.
    fn __repr__(&self) -> String {
        format!("Vk({})", hex(self.inner.as_bytes()))
    }
}

impl Vk {
    pub fn inner(&self) -> CoreVk {
        self.inner
    }

    pub fn from_core(inner: CoreVk) -> Self {
        Self { inner }
    }
}

/// 32-byte prepare nonce. Selects the HPKE input key.
#[pyclass(name = "Nonce", module = "teevm", frozen, eq, hash)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Nonce {
    inner: CoreNonce,
}

#[pymethods]
impl Nonce {
    /// Parses a prepare nonce from 32 bytes.
    #[staticmethod]
    fn parse(bytes: &[u8]) -> PyResult<Self> {
        Ok(Self {
            inner: CoreNonce::parse(bytes).map_err(from_argument)?,
        })
    }

    /// Nonce bytes.
    fn as_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }

    /// Nonce bytes.
    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.as_bytes(py)
    }

    /// Hex representation of this nonce.
    fn __repr__(&self) -> String {
        format!("Nonce({})", hex(self.inner.as_bytes()))
    }
}

impl Nonce {
    pub fn inner(&self) -> CoreNonce {
        self.inner
    }
}

/// 32-byte public label mixed into signing-key derivation.
#[pyclass(name = "SigningNonce", module = "teevm", frozen, eq, hash)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SigningNonce {
    inner: CoreSigningNonce,
}

#[pymethods]
impl SigningNonce {
    /// Parses a signing nonce from 32 bytes.
    #[staticmethod]
    fn parse(bytes: &[u8]) -> PyResult<Self> {
        Ok(Self {
            inner: CoreSigningNonce::parse(bytes).map_err(from_argument)?,
        })
    }

    /// Signing-nonce bytes.
    fn as_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }

    /// Signing-nonce bytes.
    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.as_bytes(py)
    }

    /// Hex representation of this signing nonce.
    fn __repr__(&self) -> String {
        format!("SigningNonce({})", hex(self.inner.as_bytes()))
    }
}

impl SigningNonce {
    pub fn inner(&self) -> CoreSigningNonce {
        self.inner
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
