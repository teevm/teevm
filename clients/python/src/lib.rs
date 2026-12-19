//! Python bindings for the native teeVM client.

mod client;
mod error;
mod identity;
mod ids;
mod types;

use std::collections::BTreeMap;

use candid::Principal;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use teevm_core::{
    CERTIFICATE_MAX_AGE, MAINNET_ROOT_KEY, MAX_WASM_BYTES, ROOT_KEY_LEN, STDOUT_LIMIT, module_hash as core_module_hash,
    signed_message as core_signed_message, updatable_vk as core_updatable_vk,
    verify_attestation_key as core_verify_attestation, verify_public_keys as core_verify_public_keys,
    verify_stdout as core_verify_stdout,
};

use crate::client::{MAINNET_LEDGER_VALUE, MAINNET_TEEVM_VALUE, MAINNET_URL_VALUE, TeevmClient};
use crate::error::from_client;
use crate::identity::{Identity, identity_ed25519, identity_from_pem, identity_secp256k1};
use crate::ids::{Nonce, SigningNonce, Vk};
use crate::types::{
    AttestationKeyResponse, BuiltDeploy, ModuleMetadata, Prices, RootKey, SignatureScheme, VerifiedAttestationKey,
    VerifiedPublicKeys, VerifiedRun,
};

/// Immutable deploy. `gzip` wraps the Wasm. The VK is BLAKE3 of the uncompressed bytes.
#[pyfunction]
#[pyo3(signature = (wasm, gzip=false))]
fn immutable(wasm: &[u8], gzip: bool) -> PyResult<BuiltDeploy> {
    teevm_core::immutable(wasm, gzip)
        .map(BuiltDeploy::from_core)
        .map_err(crate::error::from_argument)
}

/// First developer-signed deploy. `previous_hash` is absent. `version` is at least 1.
#[pyfunction]
#[pyo3(signature = (wasm, version, scheme, public_key, signature, gzip=false))]
fn updatable_first(
    wasm: &[u8],
    version: u32,
    scheme: &SignatureScheme,
    public_key: &[u8],
    signature: &[u8],
    gzip: bool,
) -> PyResult<BuiltDeploy> {
    teevm_core::updatable_first(wasm, version, scheme.inner(), public_key, signature, gzip)
        .map(BuiltDeploy::from_core)
        .map_err(crate::error::from_argument)
}

/// Replacement. `previous_hash` is BLAKE3 of the Wasm stored at this VK.
#[pyfunction]
#[pyo3(signature = (wasm, version, scheme, public_key, signature, previous_hash, gzip=false))]
fn updatable_replace(
    wasm: &[u8],
    version: u32,
    scheme: &SignatureScheme,
    public_key: &[u8],
    signature: &[u8],
    previous_hash: &[u8],
    gzip: bool,
) -> PyResult<BuiltDeploy> {
    let hash: [u8; 32] = previous_hash.try_into().map_err(|_| {
        crate::error::from_argument(teevm_core::ArgumentError::Length {
            field: "previous_hash",
            expected: 32,
            got: previous_hash.len(),
        })
    })?;
    teevm_core::updatable_replace(wasm, version, scheme.inner(), public_key, signature, hash, gzip)
        .map(BuiltDeploy::from_core)
        .map_err(crate::error::from_argument)
}

/// BLAKE3 of the raw Wasm bytes. Immutable VKs use this digest.
#[pyfunction]
fn module_hash<'py>(py: Python<'py>, wasm: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &core_module_hash(wasm))
}

/// `BLAKE3(scheme_id || public_key)`. Updatable VKs use this digest.
#[pyfunction]
fn updatable_vk<'py>(py: Python<'py>, scheme: &SignatureScheme, public_key: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &core_updatable_vk(scheme.inner(), public_key))
}

/// Message a developer signs for an updatable deploy.
#[pyfunction]
#[pyo3(signature = (version, new_hash, previous_hash=None))]
fn signed_message<'py>(
    py: Python<'py>,
    version: u32,
    new_hash: &[u8],
    previous_hash: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let new_hash: [u8; 32] = new_hash.try_into().map_err(|_| {
        crate::error::from_argument(teevm_core::ArgumentError::Length {
            field: "new_hash",
            expected: 32,
            got: new_hash.len(),
        })
    })?;
    let previous = match previous_hash {
        Some(bytes) => Some(bytes.try_into().map_err(|_| {
            crate::error::from_argument(teevm_core::ArgumentError::Length {
                field: "previous_hash",
                expected: 32,
                got: bytes.len(),
            })
        })?),
        None => None,
    };
    Ok(PyBytes::new(
        py,
        &core_signed_message(version, &new_hash, previous.as_ref()),
    ))
}

/// Checks an `attestation_key` reply against the IC root key.
#[pyfunction]
#[pyo3(signature = (public_key, certificate, canister_id, root_key, now_ns, max_age_ns=CERTIFICATE_MAX_AGE))]
fn verify_attestation_key(
    py: Python<'_>,
    public_key: &[u8],
    certificate: &[u8],
    canister_id: &str,
    root_key: &RootKey,
    now_ns: u128,
    max_age_ns: u128,
) -> PyResult<VerifiedAttestationKey> {
    let canister = Principal::from_text(canister_id)
        .map_err(|error| crate::error::ArgumentError::new_err(format!("canister id is invalid: {error}")))?;
    let verified = core_verify_attestation(
        public_key,
        certificate,
        &canister,
        &root_key.inner(),
        now_ns,
        max_age_ns,
    )
    .map_err(|error| from_client(py, error))?;
    Ok(VerifiedAttestationKey::new(verified, certificate.to_vec()))
}

/// Verifies a `public_keys` attestation under the canister attestation key.
#[pyfunction]
fn verify_public_keys(
    attestation_key: &[u8],
    vk: &Vk,
    signing_nonce: &SigningNonce,
    canister_id: &str,
    keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: &[u8],
) -> PyResult<bool> {
    let canister = Principal::from_text(canister_id)
        .map_err(|error| crate::error::ArgumentError::new_err(format!("canister id is invalid: {error}")))?;
    let keys = keys
        .into_iter()
        .map(|(scheme, bytes)| (scheme.inner(), bytes))
        .collect::<BTreeMap<_, _>>();
    Ok(core_verify_public_keys(
        attestation_key,
        &vk.inner(),
        &signing_nonce.inner(),
        canister.as_slice(),
        &keys,
        attestation,
    ))
}

/// Verifies a stdout signature. The message is the raw stdout.
#[pyfunction]
fn verify_stdout(scheme: &SignatureScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    core_verify_stdout(scheme.inner(), public_key, message, signature)
}

/// Python module implemented with PyO3.
#[pymodule]
mod _native {
    use super::*;

    #[pymodule_init]
    fn init(module: &Bound<'_, PyModule>) -> PyResult<()> {
        crate::error::register(module)?;
        module.add_class::<Identity>()?;
        module.add_class::<TeevmClient>()?;
        module.add_class::<RootKey>()?;
        module.add_class::<Vk>()?;
        module.add_class::<Nonce>()?;
        module.add_class::<SigningNonce>()?;
        module.add_class::<SignatureScheme>()?;
        module.add_class::<Prices>()?;
        module.add_class::<ModuleMetadata>()?;
        module.add_class::<BuiltDeploy>()?;
        module.add_class::<VerifiedAttestationKey>()?;
        module.add_class::<VerifiedPublicKeys>()?;
        module.add_class::<VerifiedRun>()?;
        module.add_class::<AttestationKeyResponse>()?;
        module.add_function(wrap_pyfunction!(identity_from_pem, module)?)?;
        module.add_function(wrap_pyfunction!(identity_ed25519, module)?)?;
        module.add_function(wrap_pyfunction!(identity_secp256k1, module)?)?;
        module.add_function(wrap_pyfunction!(immutable, module)?)?;
        module.add_function(wrap_pyfunction!(updatable_first, module)?)?;
        module.add_function(wrap_pyfunction!(updatable_replace, module)?)?;
        module.add_function(wrap_pyfunction!(module_hash, module)?)?;
        module.add_function(wrap_pyfunction!(updatable_vk, module)?)?;
        module.add_function(wrap_pyfunction!(signed_message, module)?)?;
        module.add_function(wrap_pyfunction!(verify_attestation_key, module)?)?;
        module.add_function(wrap_pyfunction!(verify_public_keys, module)?)?;
        module.add_function(wrap_pyfunction!(verify_stdout, module)?)?;
        module.add("MAINNET_URL", MAINNET_URL_VALUE)?;
        module.add("MAINNET_TEEVM", MAINNET_TEEVM_VALUE)?;
        module.add("MAINNET_LEDGER", MAINNET_LEDGER_VALUE)?;
        module.add("MAINNET_ROOT_KEY", PyBytes::new(module.py(), &MAINNET_ROOT_KEY))?;
        module.add("CERTIFICATE_MAX_AGE", CERTIFICATE_MAX_AGE)?;
        module.add("ROOT_KEY_LEN", ROOT_KEY_LEN)?;
        module.add("STDOUT_LIMIT", STDOUT_LIMIT)?;
        module.add("MAX_WASM_BYTES", MAX_WASM_BYTES)?;
        Ok(())
    }
}
