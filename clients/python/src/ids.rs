use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes};
use teevm_core::{Nonce as CoreNonce, SigningNonce as CoreSigningNonce, Vk as CoreVk};

use crate::error::from_argument;

/// 32-byte module identifier.
#[pyclass(name = "Vk", module = "teevm", frozen, eq, hash, from_py_object)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Vk {
    inner: CoreVk,
}

#[pymethods]
impl Vk {
    /// Parses a VK from 32 bytes or 64 hex characters.
    #[staticmethod]
    fn parse(value: &Bound<'_, PyAny>) -> PyResult<Self> {
        Ok(Self {
            inner: coerce_vk(value)?,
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

    fn __repr__(&self) -> String {
        format!("Vk({})", hex(self.inner.as_bytes()))
    }
}

impl Vk {
    pub fn inner(&self) -> CoreVk {
        self.inner
    }

    #[cfg(feature = "prove")]
    pub fn from_core(inner: CoreVk) -> Self {
        Self { inner }
    }
}

/// 32-byte prepare nonce. Selects the HPKE input key.
#[pyclass(name = "Nonce", module = "teevm", frozen, eq, hash, from_py_object)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Nonce {
    inner: CoreNonce,
}

#[pymethods]
impl Nonce {
    /// Parses a prepare nonce from 32 bytes or 64 hex characters.
    #[staticmethod]
    fn parse(value: &Bound<'_, PyAny>) -> PyResult<Self> {
        Ok(Self {
            inner: coerce_nonce(value)?,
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
#[pyclass(name = "SigningNonce", module = "teevm", frozen, eq, hash, from_py_object)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SigningNonce {
    inner: CoreSigningNonce,
}

#[pymethods]
impl SigningNonce {
    /// Parses a signing nonce from 32 bytes or 64 hex characters.
    #[staticmethod]
    fn parse(value: &Bound<'_, PyAny>) -> PyResult<Self> {
        Ok(Self {
            inner: coerce_signing_nonce(value)?,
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

    fn __repr__(&self) -> String {
        format!("SigningNonce({})", hex(self.inner.as_bytes()))
    }
}

impl SigningNonce {
    pub fn inner(&self) -> CoreSigningNonce {
        self.inner
    }
}

pub fn coerce_vk(value: &Bound<'_, PyAny>) -> PyResult<CoreVk> {
    if let Ok(vk) = value.extract::<Vk>() {
        return Ok(vk.inner());
    }
    CoreVk::parse_id(id_input(value, "vk")?).map_err(from_argument)
}

pub fn coerce_nonce(value: &Bound<'_, PyAny>) -> PyResult<CoreNonce> {
    if let Ok(nonce) = value.extract::<Nonce>() {
        return Ok(nonce.inner());
    }
    CoreNonce::parse_id(id_input(value, "nonce")?).map_err(from_argument)
}

pub fn coerce_signing_nonce(value: &Bound<'_, PyAny>) -> PyResult<CoreSigningNonce> {
    if let Ok(nonce) = value.extract::<SigningNonce>() {
        return Ok(nonce.inner());
    }
    CoreSigningNonce::parse_id(id_input(value, "signing_nonce")?).map_err(from_argument)
}

fn id_input(value: &Bound<'_, PyAny>, field: &'static str) -> PyResult<Vec<u8>> {
    if let Ok(bytes) = value.extract::<Vec<u8>>() {
        return Ok(bytes);
    }
    if let Ok(text) = value.extract::<String>() {
        return teevm_core::Vk::parse_id(text.as_str())
            .map(|vk| vk.as_bytes().to_vec())
            .map_err(|_| crate::error::from_argument(teevm_core::ArgumentError::Hex { field }));
    }
    Err(crate::error::ArgumentError::new_err(format!(
        "{field} must be 32 bytes, 64 hex characters, or the matching typed id"
    )))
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
