#[cfg(feature = "prove")]
mod client;
mod error;
#[cfg(feature = "prove")]
mod identity;
mod ids;
mod types;

use std::collections::BTreeMap;

use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes};
use teevm_core::{
    ATTESTATION_KEY_LEN, MAINNET_ATTESTATION_KEY, MAINNET_TEEVM, PINNED_ATTESTATION_KEY, PinnedRun, Principal,
    SignatureScheme as CoreScheme, mainnet_teevm, module_hash as core_module_hash,
    signed_message as core_signed_message, updatable_vk as core_updatable_vk,
    verify_pinned_proof as core_verify_pinned_proof, verify_public_keys as core_verify_public_keys,
    verify_stdout as core_verify_stdout,
};
#[cfg(feature = "prove")]
use teevm_core::{MAINNET_ROOT_KEY, MAX_WASM_BYTES, ROOT_KEY_LEN, STDOUT_LIMIT};

#[cfg(feature = "prove")]
use crate::client::{MAINNET_LEDGER_VALUE, MAINNET_URL_VALUE, TeevmClient};
use crate::error::from_client;
#[cfg(feature = "prove")]
use crate::identity::{Identity, identity_ed25519, identity_from_pem, identity_secp256k1};
use crate::ids::{Nonce, SigningNonce, Vk, coerce_signing_nonce, coerce_vk};
#[cfg(feature = "prove")]
use crate::types::{BuiltDeploy, ModuleMetadata, Prices, RootKey};
use crate::types::{SignatureScheme, VerifiedPublicKeys, VerifiedRun};

/// Immutable deploy. `gzip` wraps the Wasm. The VK is BLAKE3 of the uncompressed bytes.
#[cfg(feature = "prove")]
#[pyfunction]
#[pyo3(signature = (wasm, gzip=false))]
fn immutable(wasm: &[u8], gzip: bool) -> PyResult<BuiltDeploy> {
    teevm_core::immutable(wasm, gzip)
        .map(BuiltDeploy::from_core)
        .map_err(crate::error::from_argument)
}

/// First developer-signed deploy. `previous_hash` is absent. `version` is at least 1.
#[cfg(feature = "prove")]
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
#[cfg(feature = "prove")]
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

/// Verifies a `public_keys` attestation against this build's compile-time `PINNED_ATTESTATION_KEY`.
///
/// `canister_id` defaults to `MAINNET_TEEVM`.
#[pyfunction]
#[pyo3(signature = (vk, signing_nonce, keys, attestation, *, canister_id=None))]
fn verify_public_keys(
    vk: &Bound<'_, PyAny>,
    signing_nonce: &Bound<'_, PyAny>,
    keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: &[u8],
    canister_id: Option<&str>,
) -> PyResult<bool> {
    let canister = match canister_id {
        Some(text) => canister(text)?,
        None => mainnet_teevm(),
    };
    Ok(core_verify_public_keys(
        &coerce_vk(vk)?,
        &coerce_signing_nonce(signing_nonce)?,
        canister.as_slice(),
        &core_schemes(keys),
        attestation,
    ))
}

/// Verifies a stdout signature. The message is the raw stdout.
#[pyfunction]
fn verify_stdout(scheme: &SignatureScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    core_verify_stdout(scheme.inner(), public_key, message, signature)
}

/// Checks a whole run offline under this build's `PINNED_ATTESTATION_KEY`:
/// attestation, then every stdout signature.
///
/// Needs no IC certificate, IC root key, runtime key override, or wall clock.
/// `canister_id` defaults to `MAINNET_TEEVM`.
#[pyfunction]
#[pyo3(signature = (vk, signing_nonce, public_keys, attestation, committed, signatures, *, canister_id=None))]
#[allow(clippy::too_many_arguments)]
fn verify_pinned_proof(
    py: Python<'_>,
    vk: &Bound<'_, PyAny>,
    signing_nonce: &Bound<'_, PyAny>,
    public_keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: &[u8],
    committed: &[u8],
    signatures: BTreeMap<SignatureScheme, Vec<u8>>,
    canister_id: Option<&str>,
) -> PyResult<VerifiedRun> {
    let canister_id = canister_id.map(canister).transpose()?;
    let public_keys = core_schemes(public_keys);
    let signatures = core_schemes(signatures);
    let proof = PinnedRun {
        canister_id,
        vk: coerce_vk(vk)?,
        signing_nonce: coerce_signing_nonce(signing_nonce)?,
        public_keys: &public_keys,
        attestation,
        committed,
        signatures: &signatures,
    };
    core_verify_pinned_proof(&proof)
        .map(VerifiedRun::from_core)
        .map_err(|error| from_client(py, error))
}

fn canister(text: &str) -> PyResult<Principal> {
    Principal::from_text(text)
        .map_err(|error| crate::error::ArgumentError::new_err(format!("canister id is invalid: {error}")))
}

fn core_schemes(map: BTreeMap<SignatureScheme, Vec<u8>>) -> BTreeMap<CoreScheme, Vec<u8>> {
    map.into_iter().map(|(scheme, bytes)| (scheme.inner(), bytes)).collect()
}

/// Native teeVM client module.
#[pymodule]
mod _native {
    use super::*;

    #[pymodule_init]
    fn init(module: &Bound<'_, PyModule>) -> PyResult<()> {
        crate::error::register(module)?;
        module.add_class::<Vk>()?;
        module.add_class::<Nonce>()?;
        module.add_class::<SigningNonce>()?;
        module.add_class::<SignatureScheme>()?;
        module.add_class::<VerifiedPublicKeys>()?;
        module.add_class::<VerifiedRun>()?;
        module.add_function(wrap_pyfunction!(module_hash, module)?)?;
        module.add_function(wrap_pyfunction!(updatable_vk, module)?)?;
        module.add_function(wrap_pyfunction!(signed_message, module)?)?;
        module.add_function(wrap_pyfunction!(verify_public_keys, module)?)?;
        module.add_function(wrap_pyfunction!(verify_stdout, module)?)?;
        module.add_function(wrap_pyfunction!(verify_pinned_proof, module)?)?;
        module.add("MAINNET_TEEVM", MAINNET_TEEVM)?;
        module.add(
            "MAINNET_ATTESTATION_KEY",
            PyBytes::new(module.py(), &MAINNET_ATTESTATION_KEY),
        )?;
        module.add(
            "PINNED_ATTESTATION_KEY",
            PyBytes::new(module.py(), &PINNED_ATTESTATION_KEY),
        )?;
        module.add("ATTESTATION_KEY_LEN", ATTESTATION_KEY_LEN)?;
        #[cfg(feature = "prove")]
        add_prove(module)?;
        Ok(())
    }

    #[cfg(feature = "prove")]
    fn add_prove(module: &Bound<'_, PyModule>) -> PyResult<()> {
        module.add_class::<RootKey>()?;
        module.add_class::<Identity>()?;
        module.add_class::<TeevmClient>()?;
        module.add_class::<Prices>()?;
        module.add_class::<ModuleMetadata>()?;
        module.add_class::<BuiltDeploy>()?;
        module.add_function(wrap_pyfunction!(identity_from_pem, module)?)?;
        module.add_function(wrap_pyfunction!(identity_ed25519, module)?)?;
        module.add_function(wrap_pyfunction!(identity_secp256k1, module)?)?;
        module.add_function(wrap_pyfunction!(immutable, module)?)?;
        module.add_function(wrap_pyfunction!(updatable_first, module)?)?;
        module.add_function(wrap_pyfunction!(updatable_replace, module)?)?;
        module.add("MAINNET_ROOT_KEY", PyBytes::new(module.py(), &MAINNET_ROOT_KEY))?;
        module.add("ROOT_KEY_LEN", ROOT_KEY_LEN)?;
        module.add("MAINNET_URL", MAINNET_URL_VALUE)?;
        module.add("MAINNET_LEDGER", MAINNET_LEDGER_VALUE)?;
        module.add("STDOUT_LIMIT", STDOUT_LIMIT)?;
        module.add("MAX_WASM_BYTES", MAX_WASM_BYTES)?;
        Ok(())
    }
}
