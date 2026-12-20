use std::collections::BTreeMap;

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
#[cfg(feature = "prove")]
use teevm_core::{BuiltDeploy as CoreBuiltDeploy, ModuleMetadata as CoreModuleMetadata, Prices as CorePrices};
use teevm_core::{
    RootKey as CoreRootKey, SignatureScheme as CoreScheme, VerifiedAttestationKey as CoreVerifiedAttestationKey,
    VerifiedPublicKeys as CoreVerifiedPublicKeys, VerifiedRun as CoreVerifiedRun,
};

use crate::error::from_argument;
#[cfg(feature = "prove")]
use crate::ids::Vk;

/// Signature scheme requested from `public_keys` and `run`.
#[pyclass(name = "SignatureScheme", module = "teevm", frozen, eq, hash, from_py_object)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignatureScheme {
    inner: CoreScheme,
}

#[pymethods]
impl SignatureScheme {
    #[classattr]
    const ECDSA_SECP256K1: Self = Self {
        inner: CoreScheme::Ecdsa_Secp256k1,
    };

    #[classattr]
    const SCHNORR_SECP256K1: Self = Self {
        inner: CoreScheme::Schnorr_Secp256k1,
    };

    #[classattr]
    const ED25519: Self = Self {
        inner: CoreScheme::Ed25519,
    };

    #[classattr]
    const FN_DSA_1024_V0_4_0: Self = Self {
        inner: CoreScheme::Fn_Dsa_1024_V0_4_0,
    };

    /// Official scheme string, for example `ed25519`.
    #[getter]
    fn id(&self) -> &'static str {
        self.inner.id()
    }

    /// Every supported signature scheme.
    #[staticmethod]
    fn all() -> Vec<Self> {
        CoreScheme::ALL.into_iter().map(|inner| Self { inner }).collect()
    }

    fn __repr__(&self) -> String {
        format!("SignatureScheme.{}", rust_name(self.inner))
    }
}

impl SignatureScheme {
    pub fn inner(&self) -> CoreScheme {
        self.inner
    }

    pub fn from_core(inner: CoreScheme) -> Self {
        Self { inner }
    }
}

fn rust_name(scheme: CoreScheme) -> &'static str {
    match scheme {
        CoreScheme::Ecdsa_Secp256k1 => "ECDSA_SECP256K1",
        CoreScheme::Schnorr_Secp256k1 => "SCHNORR_SECP256K1",
        CoreScheme::Ed25519 => "ED25519",
        CoreScheme::Fn_Dsa_1024_V0_4_0 => "FN_DSA_1024_V0_4_0",
    }
}

fn scheme_map<'py>(py: Python<'py>, map: &BTreeMap<CoreScheme, Vec<u8>>) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (scheme, bytes) in map {
        dict.set_item(SignatureScheme::from_core(*scheme), PyBytes::new(py, bytes))?;
    }
    Ok(dict)
}

/// DER-encoded BLS12-381 root public key of an Internet Computer network.
#[pyclass(name = "RootKey", module = "teevm", frozen)]
#[derive(Clone)]
pub struct RootKey {
    inner: CoreRootKey,
}

#[pymethods]
impl RootKey {
    /// Root key of Internet Computer mainnet.
    #[staticmethod]
    fn mainnet() -> Self {
        Self {
            inner: CoreRootKey::mainnet(),
        }
    }

    /// Builds a root key from 133 DER bytes.
    #[staticmethod]
    fn from_der(bytes: &[u8]) -> PyResult<Self> {
        Ok(Self {
            inner: CoreRootKey::from_der(bytes.to_vec()).map_err(from_argument)?,
        })
    }

    /// DER bytes of this root key.
    fn as_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }
}

impl RootKey {
    pub fn inner(&self) -> CoreRootKey {
        self.inner.clone()
    }

    #[cfg(feature = "prove")]
    pub fn from_core(inner: CoreRootKey) -> Self {
        Self { inner }
    }
}

/// Paid-method prices in microcents.
#[cfg(feature = "prove")]
#[pyclass(name = "Prices", module = "teevm", frozen)]
#[derive(Clone)]
pub struct Prices {
    inner: CorePrices,
}

#[cfg(feature = "prove")]
#[pymethods]
impl Prices {
    /// Fixed `deploy` charge.
    #[getter]
    fn deploy_base(&self) -> u64 {
        self.inner.deploy_base
    }

    /// Extra `deploy` charge per Wasm byte.
    #[getter]
    fn deploy_per_byte(&self) -> u64 {
        self.inner.deploy_per_byte
    }

    /// Fixed `prepare` charge.
    #[getter]
    fn prepare(&self) -> u64 {
        self.inner.prepare
    }

    /// Charge for one `public_keys` scheme.
    #[getter]
    fn public_key(&self) -> u64 {
        self.inner.public_key
    }

    /// Fixed `run` charge.
    #[getter]
    fn run_base(&self) -> u64 {
        self.inner.run_base
    }

    /// Numerator of the `run` instruction price.
    #[getter]
    fn run_instruction_numerator(&self) -> u64 {
        self.inner.run_instruction_numerator
    }

    /// Denominator of the `run` instruction price.
    #[getter]
    fn run_instruction_denominator(&self) -> u64 {
        self.inner.run_instruction_denominator
    }
}

#[cfg(feature = "prove")]
impl Prices {
    pub fn from_core(inner: CorePrices) -> Self {
        Self { inner }
    }
}

/// Uncertified `module_metadata` result.
#[cfg(feature = "prove")]
#[pyclass(name = "ModuleMetadata", module = "teevm", frozen)]
#[derive(Clone)]
pub struct ModuleMetadata {
    inner: CoreModuleMetadata,
}

#[cfg(feature = "prove")]
#[pymethods]
impl ModuleMetadata {
    /// `immutable` or `updatable`.
    #[getter]
    fn kind(&self) -> &'static str {
        match self.inner {
            CoreModuleMetadata::Immutable => "immutable",
            CoreModuleMetadata::Updatable { .. } => "updatable",
        }
    }

    /// Stored version. `None` for an immutable module.
    #[getter]
    fn version(&self) -> Option<u32> {
        match self.inner {
            CoreModuleMetadata::Immutable => None,
            CoreModuleMetadata::Updatable { version, .. } => Some(version),
        }
    }

    /// Developer scheme. `None` for an immutable module.
    #[getter]
    fn signature_scheme(&self) -> Option<SignatureScheme> {
        match self.inner {
            CoreModuleMetadata::Immutable => None,
            CoreModuleMetadata::Updatable { signature_scheme, .. } => {
                Some(SignatureScheme::from_core(signature_scheme))
            }
        }
    }

    /// Developer verifying key. `None` for an immutable module.
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        match &self.inner {
            CoreModuleMetadata::Immutable => None,
            CoreModuleMetadata::Updatable { public_key, .. } => Some(PyBytes::new(py, public_key)),
        }
    }

    /// BLAKE3 of the Wasm this signature replaced. `None` on the first stored deploy.
    #[getter]
    fn previous_hash<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        match &self.inner {
            CoreModuleMetadata::Immutable => None,
            CoreModuleMetadata::Updatable { previous_hash, .. } => {
                previous_hash.as_ref().map(|hash| PyBytes::new(py, hash))
            }
        }
    }

    /// Developer signature. `None` for an immutable module.
    #[getter]
    fn signature<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        match &self.inner {
            CoreModuleMetadata::Immutable => None,
            CoreModuleMetadata::Updatable { signature, .. } => Some(PyBytes::new(py, signature)),
        }
    }
}

#[cfg(feature = "prove")]
impl ModuleMetadata {
    pub fn from_core(inner: CoreModuleMetadata) -> Self {
        Self { inner }
    }
}

/// A deploy request whose VK, signature, and `previous_hash` shape have been checked.
#[cfg(feature = "prove")]
#[pyclass(name = "BuiltDeploy", module = "teevm", frozen)]
#[derive(Clone)]
pub struct BuiltDeploy {
    inner: CoreBuiltDeploy,
}

#[cfg(feature = "prove")]
#[pymethods]
impl BuiltDeploy {
    /// VK that this request must produce.
    fn vk(&self) -> Vk {
        Vk::from_core(self.inner.vk())
    }
}

#[cfg(feature = "prove")]
impl BuiltDeploy {
    pub fn inner(&self) -> &CoreBuiltDeploy {
        &self.inner
    }

    pub fn from_core(inner: CoreBuiltDeploy) -> Self {
        Self { inner }
    }
}

/// Falcon-1024 attestation key after the IC certificate check.
#[pyclass(name = "VerifiedAttestationKey", module = "teevm", frozen)]
#[derive(Clone)]
pub struct VerifiedAttestationKey {
    inner: CoreVerifiedAttestationKey,
    certificate: Vec<u8>,
}

#[pymethods]
impl VerifiedAttestationKey {
    /// Certified Falcon-1024 verifying key, 1793 bytes.
    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.public_key())
    }

    /// CBOR IC certificate from the same `attestation_key` reply.
    fn certificate<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.certificate)
    }
}

impl VerifiedAttestationKey {
    pub fn new(inner: CoreVerifiedAttestationKey, certificate: Vec<u8>) -> Self {
        Self { inner, certificate }
    }

    #[cfg(feature = "prove")]
    pub fn from_core(inner: CoreVerifiedAttestationKey) -> Self {
        let certificate = inner.certificate().to_vec();
        Self { inner, certificate }
    }
}

/// Scheme public keys after the Falcon attestation check.
#[pyclass(name = "VerifiedPublicKeys", module = "teevm", frozen)]
#[derive(Clone)]
pub struct VerifiedPublicKeys {
    inner: CoreVerifiedPublicKeys,
}

#[pymethods]
impl VerifiedPublicKeys {
    /// Attested scheme public keys.
    fn keys<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        scheme_map(py, self.inner.keys())
    }

    /// Falcon-1024 attestation bytes from the `public_keys` reply.
    fn attestation<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.attestation())
    }
}

impl VerifiedPublicKeys {
    #[cfg(feature = "prove")]
    pub fn from_core(inner: CoreVerifiedPublicKeys) -> Self {
        Self { inner }
    }
}

/// Guest stdout whose signatures verified under the attested scheme keys.
#[pyclass(name = "VerifiedRun", module = "teevm", frozen)]
#[derive(Clone)]
pub struct VerifiedRun {
    inner: CoreVerifiedRun,
}

#[pymethods]
impl VerifiedRun {
    /// Guest stdout. Signatures cover these bytes.
    fn committed<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.committed())
    }

    /// Stdout signatures.
    fn signatures<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        scheme_map(py, self.inner.signatures())
    }

    /// Attested scheme public keys used to check the signatures.
    fn public_keys<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        scheme_map(py, self.inner.public_keys())
    }

    /// Falcon-1024 attestation of the scheme public keys.
    fn attestation<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.attestation())
    }
}

impl VerifiedRun {
    pub fn from_core(inner: CoreVerifiedRun) -> Self {
        Self { inner }
    }
}
