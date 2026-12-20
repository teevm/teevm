use std::future::Future;

use candid::Principal;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes};
use teevm_client::{MAINNET_LEDGER, MAINNET_TEEVM, MAINNET_URL, TeevmClient as NativeClient};
use teevm_core::{
    AttestationKey as CoreAttestationKey, AttestationPolicy, ClientError, RunOptions, SignatureScheme as CoreScheme,
};

use crate::error::from_client;
use crate::identity::Identity;
use crate::ids::{Vk, coerce_nonce, coerce_signing_nonce, coerce_vk};
use crate::types::{
    AttestationKey, BuiltDeploy, ModuleMetadata, Prices, RootKey, SignatureScheme, VerifiedAttestationKey,
    VerifiedPublicKeys, VerifiedRun,
};

/// Native teeVM client.
///
/// Methods block until the replica replies. Paid methods need a non-anonymous
/// identity with a ledger credit account.
#[pyclass(name = "TeevmClient", module = "teevm")]
pub struct TeevmClient {
    inner: NativeClient,
    runtime: tokio::runtime::Runtime,
    teevm: Principal,
    ledger: Principal,
    root_key: teevm_core::RootKey,
}

#[pymethods]
impl TeevmClient {
    /// Mainnet canister ids, `https://ic0.app`, the mainnet IC root key, and the pinned mainnet
    /// Falcon-1024 attestation key.
    ///
    /// By default, `public_keys` and `run` verify directly against the pinned key without a
    /// cold-start `attestation_key()` query and reject unexpected key swaps.
    /// Pass `attestation_key` or `attestation_keys` to override or rotate the pin, or
    /// `use_ic_certificate=True` to opt into IC-certificate verification.
    #[staticmethod]
    #[pyo3(signature = (identity, *, attestation_key=None, attestation_keys=None, use_ic_certificate=false))]
    fn mainnet(
        identity: &Identity,
        attestation_key: Option<&Bound<'_, PyAny>>,
        attestation_keys: Option<Vec<Bound<'_, PyAny>>>,
        use_ic_certificate: bool,
    ) -> PyResult<Self> {
        let mut native =
            NativeClient::mainnet(identity.inner()).map_err(|error| Python::attach(|py| from_client(py, error)))?;
        native = apply_attestation_options(native, attestation_key, attestation_keys, use_ic_certificate)?;
        Self::from_native(
            native,
            principal(MAINNET_TEEVM)?,
            principal(MAINNET_LEDGER)?,
            teevm_core::RootKey::mainnet(),
        )
    }

    /// Client for `url`, `teevm`, `ledger`, `root_key`, and a verified pinned `attestation_key`.
    ///
    /// Available only when the native module is built with `test-overrides`.
    /// Custom and PocketIC clients verify `public_keys` directly against `attestation_key`
    /// without calling `attestation_key()` at runtime.
    #[cfg(feature = "test-overrides")]
    #[staticmethod]
    #[pyo3(signature = (url, teevm, ledger, root_key, attestation_key, identity, *, attestation_keys=None))]
    #[allow(clippy::too_many_arguments)]
    fn custom(
        url: &str,
        teevm: &str,
        ledger: &str,
        root_key: &RootKey,
        attestation_key: &Bound<'_, PyAny>,
        identity: &Identity,
        attestation_keys: Option<Vec<Bound<'_, PyAny>>>,
    ) -> PyResult<Self> {
        let teevm = Principal::from_text(teevm)
            .map_err(|error| crate::error::ArgumentError::new_err(format!("teevm canister id is invalid: {error}")))?;
        let ledger = Principal::from_text(ledger)
            .map_err(|error| crate::error::ArgumentError::new_err(format!("ledger canister id is invalid: {error}")))?;
        let primary = coerce_attestation_key(attestation_key)?;
        let mut native = NativeClient::custom(url, teevm, ledger, root_key.inner(), primary.clone(), identity.inner())
            .map_err(|error| Python::attach(|py| from_client(py, error)))?;
        if let Some(extra) = attestation_keys {
            let mut list = vec![primary];
            for item in &extra {
                list.push(coerce_attestation_key(item)?);
            }
            native = native.with_pinned_attestation_keys(list);
        }
        Self::from_native(native, teevm, ledger, root_key.inner())
    }

    /// Principal of this client's identity.
    ///
    /// `run` seals the private input to this principal.
    fn caller(&self) -> String {
        self.inner.caller().to_text()
    }

    /// teeVM canister id.
    fn teevm(&self) -> String {
        self.teevm.to_text()
    }

    /// Credit ledger canister id.
    fn ledger(&self) -> String {
        self.ledger.to_text()
    }

    /// IC root key pinned by this client.
    fn root_key(&self) -> RootKey {
        crate::types::RootKey::from_core(self.root_key.clone())
    }

    /// Pinned attestation keys used by this client, or `None` when using IC-certificate mode.
    fn pinned_attestation_keys(&self) -> Option<Vec<AttestationKey>> {
        match self.inner.attestation_policy() {
            AttestationPolicy::Pinned(keys) => Some(keys.iter().cloned().map(AttestationKey::from_core).collect()),
            AttestationPolicy::IcCertificate => None,
        }
    }

    /// Uncertified `prices` query.
    fn prices(&self, py: Python<'_>) -> PyResult<Prices> {
        let prices = self.block_on(py, self.inner.prices())?;
        Ok(Prices::from_core(prices))
    }

    /// Caller's ledger balance in microcents.
    fn ledger_balance(&self, py: Python<'_>) -> PyResult<i64> {
        self.block_on(py, self.inner.ledger_balance())
    }

    /// Uncertified `module_metadata` query.
    fn module_metadata(&self, py: Python<'_>, vk: &Bound<'_, PyAny>) -> PyResult<ModuleMetadata> {
        let vk = coerce_vk(vk)?;
        let metadata = self.block_on(py, self.inner.module_metadata(vk))?;
        Ok(ModuleMetadata::from_core(metadata))
    }

    /// Fetches the canister attestation key and checks its IC certificate.
    fn attestation_key(&self, py: Python<'_>) -> PyResult<VerifiedAttestationKey> {
        let verified = self.block_on(py, self.inner.attestation_key())?;
        Ok(VerifiedAttestationKey::from_core(verified))
    }

    /// Fetches scheme public keys and checks the Falcon attestation.
    ///
    /// `schemes` defaults to Falcon-1024.
    #[pyo3(signature = (vk, signing_nonce=None, schemes=None))]
    fn public_keys(
        &self,
        py: Python<'_>,
        vk: &Bound<'_, PyAny>,
        signing_nonce: Option<&Bound<'_, PyAny>>,
        schemes: Option<Vec<SignatureScheme>>,
    ) -> PyResult<VerifiedPublicKeys> {
        let vk = coerce_vk(vk)?;
        let signing_nonce = match signing_nonce {
            Some(value) => coerce_signing_nonce(value)?,
            None => teevm_core::SigningNonce::zeros(),
        };
        let schemes = scheme_list(schemes);
        let keys = self.block_on(py, self.inner.public_keys(vk, signing_nonce, &schemes))?;
        Ok(VerifiedPublicKeys::from_core(keys))
    }

    /// Returns the HPKE encryption key for `(vk, nonce)`.
    fn prepare<'py>(
        &self,
        py: Python<'py>,
        vk: &Bound<'_, PyAny>,
        nonce: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let vk = coerce_vk(vk)?;
        let nonce = coerce_nonce(nonce)?;
        let key = self.block_on(py, self.inner.prepare(vk, nonce))?;
        Ok(PyBytes::new(py, &key))
    }

    /// Deploys uncompressed `wasm` as an immutable module and returns the VK.
    #[pyo3(signature = (wasm, gzip=false))]
    fn deploy(&self, py: Python<'_>, wasm: &[u8], gzip: bool) -> PyResult<Vk> {
        let vk = if gzip {
            self.block_on(py, self.inner.deploy_gzip(wasm))?
        } else {
            self.block_on(py, self.inner.deploy(wasm))?
        };
        Ok(Vk::from_core(vk))
    }

    /// Deploys `built` and returns the VK.
    fn deploy_built(&self, py: Python<'_>, built: &BuiltDeploy) -> PyResult<Vk> {
        let vk = self.block_on(py, self.inner.deploy_built(built.inner()))?;
        Ok(Vk::from_core(vk))
    }

    /// Loads attested public keys, prepares, seals `plaintext` to the caller, runs, and verifies stdout.
    ///
    /// `nonce` defaults to a fresh prepare nonce. `signing_nonce` defaults to 32
    /// zero bytes. `schemes` defaults to Falcon-1024. `expected_stdout` matches
    /// `RunRequest.committed`. `None` is allowed unless `schemes` includes ECDSA
    /// secp256k1.
    #[pyo3(signature = (vk, plaintext, *, nonce=None, signing_nonce=None, schemes=None, expected_stdout=None))]
    fn run(
        &self,
        vk: &Bound<'_, PyAny>,
        plaintext: &[u8],
        nonce: Option<&Bound<'_, PyAny>>,
        signing_nonce: Option<&Bound<'_, PyAny>>,
        schemes: Option<Vec<SignatureScheme>>,
        expected_stdout: Option<&[u8]>,
    ) -> PyResult<VerifiedRun> {
        let vk = coerce_vk(vk)?;
        let options = RunOptions {
            nonce: nonce.map(coerce_nonce).transpose()?,
            signing_nonce: signing_nonce.map(coerce_signing_nonce).transpose()?,
            schemes: schemes.map(|list| list.into_iter().map(|scheme| scheme.inner()).collect()),
            expected_stdout: expected_stdout.map(|bytes| bytes.to_vec()),
        };
        Python::attach(|py| {
            let ran = self.block_on(py, self.inner.run_with(vk, plaintext, options))?;
            Ok(VerifiedRun::from_core(ran))
        })
    }
}

impl TeevmClient {
    fn from_native(
        inner: NativeClient,
        teevm: Principal,
        ledger: Principal,
        root_key: teevm_core::RootKey,
    ) -> PyResult<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|error| crate::error::TransportError::new_err(error.to_string()))?;
        Ok(Self {
            inner,
            runtime,
            teevm,
            ledger,
            root_key,
        })
    }

    fn block_on<T: Send>(
        &self,
        py: Python<'_>,
        future: impl Future<Output = Result<T, ClientError>> + Send,
    ) -> PyResult<T> {
        py.detach(|| self.runtime.block_on(future))
            .map_err(|error| from_client(py, error))
    }
}

fn apply_attestation_options(
    native: NativeClient,
    attestation_key: Option<&Bound<'_, PyAny>>,
    attestation_keys: Option<Vec<Bound<'_, PyAny>>>,
    use_ic_certificate: bool,
) -> PyResult<NativeClient> {
    if attestation_key.is_some() && attestation_keys.is_some() {
        return Err(crate::error::ArgumentError::new_err(
            "pass either attestation_key or attestation_keys, not both",
        ));
    }
    if use_ic_certificate && (attestation_key.is_some() || attestation_keys.is_some()) {
        return Err(crate::error::ArgumentError::new_err(
            "use_ic_certificate cannot be combined with attestation_key or attestation_keys",
        ));
    }
    if use_ic_certificate {
        return Ok(native.with_ic_certificate_attestation());
    }
    if let Some(key) = attestation_key {
        return Ok(native.with_pinned_attestation_key(coerce_attestation_key(key)?));
    }
    if let Some(keys) = attestation_keys {
        let parsed = keys.iter().map(coerce_attestation_key).collect::<PyResult<Vec<_>>>()?;
        return Ok(native.with_pinned_attestation_keys(parsed));
    }
    Ok(native)
}

fn coerce_attestation_key(value: &Bound<'_, PyAny>) -> PyResult<CoreAttestationKey> {
    if let Ok(key) = value.extract::<PyRef<'_, AttestationKey>>() {
        return Ok(key.inner());
    }
    let bytes: Vec<u8> = value.extract()?;
    CoreAttestationKey::from_bytes(bytes).map_err(crate::error::from_argument)
}

fn scheme_list(schemes: Option<Vec<SignatureScheme>>) -> Vec<CoreScheme> {
    match schemes {
        Some(list) if !list.is_empty() => list.into_iter().map(|scheme| scheme.inner()).collect(),
        _ => vec![CoreScheme::Fn_Dsa_1024_V0_4_0],
    }
}

fn principal(text: &str) -> PyResult<Principal> {
    Principal::from_text(text).map_err(|error| crate::error::TransportError::new_err(error.to_string()))
}

pub const MAINNET_URL_VALUE: &str = MAINNET_URL;
pub const MAINNET_LEDGER_VALUE: &str = MAINNET_LEDGER;
