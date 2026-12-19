use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::time::{SystemTime, UNIX_EPOCH};

use candid::{Principal, decode_args, encode_args};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rand_core::{TryCryptoRng, TryRng};
use serde_bytes::ByteBuf;
use teevm_client::{MAINNET_LEDGER, MAINNET_TEEVM, MAINNET_URL, TeevmClient as NativeClient};
use teevm_core::{
    ArgumentError, AttestationKeyResult, CERTIFICATE_MAX_AGE, ClientError, RunRequest, RunResult, STDOUT_LIMIT,
    SignatureScheme as CoreScheme, VerificationFailure, ecdsa_prehash_is_zero, seal, verify_attestation_key,
    verify_stdout,
};
use zeroize::Zeroizing;

use crate::error::from_client;
use crate::identity::Identity;
use crate::ids::{Nonce, SigningNonce, Vk};
use crate::types::{
    AttestationKeyResponse, BuiltDeploy, ModuleMetadata, Prices, RootKey, SignatureScheme, VerifiedAttestationKey,
    VerifiedPublicKeys, VerifiedRun, scheme_set,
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
    /// Mainnet canister ids, `https://ic0.app`, and the mainnet IC root key.
    #[staticmethod]
    fn mainnet(identity: &Identity) -> PyResult<Self> {
        Self::from_native(
            NativeClient::mainnet(identity.inner()).map_err(|error| Python::attach(|py| from_client(py, error)))?,
            principal(MAINNET_TEEVM)?,
            principal(MAINNET_LEDGER)?,
            teevm_core::RootKey::mainnet(),
        )
    }

    /// Client for `url`, `teevm`, `ledger`, and `root_key`.
    ///
    /// Use this constructor for PocketIC or another network. `url` must parse
    /// as a URL. The agent pins `root_key` for replica responses.
    #[staticmethod]
    fn custom(url: &str, teevm: &str, ledger: &str, root_key: &RootKey, identity: &Identity) -> PyResult<Self> {
        let teevm = Principal::from_text(teevm)
            .map_err(|error| crate::error::ArgumentError::new_err(format!("teevm canister id is invalid: {error}")))?;
        let ledger = Principal::from_text(ledger)
            .map_err(|error| crate::error::ArgumentError::new_err(format!("ledger canister id is invalid: {error}")))?;
        let native = NativeClient::custom(url, teevm, ledger, root_key.inner(), identity.inner())
            .map_err(|error| Python::attach(|py| from_client(py, error)))?;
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

    /// Query `canister.method` with Candid `args` and return the reply bytes.
    ///
    /// The reply is not decoded and not certified.
    fn query<'py>(&self, py: Python<'py>, canister: &str, method: &str, args: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let canister = Principal::from_text(canister)
            .map_err(|error| crate::error::ArgumentError::new_err(format!("canister id is invalid: {error}")))?;
        let method = method.to_string();
        let args = args.to_vec();
        let bytes = self.block_on(py, self.inner.query(canister, &method, &args))?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// Update `canister.method` with Candid `args` and return the reply bytes.
    ///
    /// The reply is not decoded and not certified.
    fn update<'py>(&self, py: Python<'py>, canister: &str, method: &str, args: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let canister = Principal::from_text(canister)
            .map_err(|error| crate::error::ArgumentError::new_err(format!("canister id is invalid: {error}")))?;
        let method = method.to_string();
        let args = args.to_vec();
        let bytes = self.block_on(py, self.inner.update(canister, &method, &args))?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// Uncertified `prices` query.
    fn prices(&self, py: Python<'_>) -> PyResult<Prices> {
        let prices = self.block_on(py, self.inner.prices())?;
        Ok(Prices::from_core(prices))
    }

    /// Caller's ledger balance in microcents.
    fn balance(&self, py: Python<'_>) -> PyResult<i64> {
        self.block_on(py, self.inner.ledger_balance())
    }

    /// Uncertified `module_metadata` query.
    fn module_metadata(&self, py: Python<'_>, vk: &Vk) -> PyResult<ModuleMetadata> {
        let metadata = self.block_on(py, self.inner.module_metadata(&vk.inner()))?;
        Ok(ModuleMetadata::from_core(metadata))
    }

    /// Fetches the canister attestation key and checks its IC certificate.
    fn attestation_key(&self, py: Python<'_>) -> PyResult<VerifiedAttestationKey> {
        let response = self.fetch_attestation_key(py)?;
        let verified = verify_attestation_key(
            response.public_key_bytes(),
            response.certificate_bytes(),
            &self.teevm,
            &self.root_key,
            unix_time_ns(),
            CERTIFICATE_MAX_AGE,
        )
        .map_err(|error| from_client(py, error))?;
        Ok(VerifiedAttestationKey::new(
            verified,
            response.certificate_bytes().to_vec(),
        ))
    }

    /// Unverified `attestation_key` query. Prefer `attestation_key`.
    fn attestation_key_response(&self, py: Python<'_>) -> PyResult<AttestationKeyResponse> {
        self.fetch_attestation_key(py)
    }

    /// Fetches scheme public keys and checks the Falcon attestation.
    #[pyo3(signature = (vk, signing_nonce, schemes))]
    fn public_keys(
        &self,
        py: Python<'_>,
        vk: &Vk,
        signing_nonce: &SigningNonce,
        schemes: Vec<SignatureScheme>,
    ) -> PyResult<VerifiedPublicKeys> {
        let set = scheme_set(schemes);
        let keys = self.block_on(py, self.inner.public_keys(&vk.inner(), &signing_nonce.inner(), &set))?;
        Ok(VerifiedPublicKeys::from_core(keys))
    }

    /// Fetches scheme public keys and checks the Falcon attestation.
    ///
    /// Same as `public_keys`. The canister method is `public_keys`.
    #[pyo3(signature = (vk, signing_nonce, schemes))]
    fn public_key(
        &self,
        py: Python<'_>,
        vk: &Vk,
        signing_nonce: &SigningNonce,
        schemes: Vec<SignatureScheme>,
    ) -> PyResult<VerifiedPublicKeys> {
        self.public_keys(py, vk, signing_nonce, schemes)
    }

    /// Returns the HPKE encryption key for `(vk, nonce)`.
    fn prepare<'py>(&self, py: Python<'py>, vk: &Vk, nonce: &Nonce) -> PyResult<Bound<'py, PyBytes>> {
        let key = self.block_on(py, self.inner.prepare(&vk.inner(), &nonce.inner()))?;
        Ok(PyBytes::new(py, &key))
    }

    /// Deploys `built` and returns the VK.
    fn deploy(&self, py: Python<'_>, built: &BuiltDeploy) -> PyResult<Vk> {
        let vk = self.block_on(py, self.inner.deploy(built.inner()))?;
        Ok(Vk::from_core(vk))
    }

    /// Loads attested public keys, prepares, seals `plaintext` to the caller, runs, and verifies stdout.
    ///
    /// `expected_stdout` matches `RunRequest.committed`. `None` is allowed unless
    /// `schemes` includes ECDSA secp256k1. When `expected_stdout` is `None`, the
    /// client skips the committed equality check and still verifies signatures
    /// over `response.committed`.
    #[pyo3(signature = (vk, nonce, signing_nonce, plaintext, schemes, expected_stdout=None))]
    fn run(
        &self,
        vk: &Vk,
        nonce: &Nonce,
        signing_nonce: &SigningNonce,
        plaintext: &[u8],
        schemes: Vec<SignatureScheme>,
        expected_stdout: Option<&[u8]>,
    ) -> PyResult<VerifiedRun> {
        Python::attach(|py| {
            self.run_inner(
                py,
                RunCall {
                    vk,
                    nonce,
                    signing_nonce,
                    plaintext,
                    schemes,
                    expected_stdout,
                },
            )
        })
    }
}

struct RunCall<'a> {
    vk: &'a Vk,
    nonce: &'a Nonce,
    signing_nonce: &'a SigningNonce,
    plaintext: &'a [u8],
    schemes: Vec<SignatureScheme>,
    expected_stdout: Option<&'a [u8]>,
}

impl TeevmClient {
    fn run_inner(&self, py: Python<'_>, call: RunCall<'_>) -> PyResult<VerifiedRun> {
        let vk = call.vk;
        let nonce = call.nonce;
        let signing_nonce = call.signing_nonce;
        let plaintext = call.plaintext;
        let expected_stdout = call.expected_stdout;
        let schemes = scheme_set(call.schemes);
        if schemes.is_empty() {
            return Err(from_client(py, ArgumentError::EmptySchemes.into()));
        }
        if let Some(expected) = expected_stdout
            && expected.len() > STDOUT_LIMIT
        {
            return Err(from_client(
                py,
                ArgumentError::StdoutTooLarge {
                    got: expected.len(),
                    limit: STDOUT_LIMIT,
                }
                .into(),
            ));
        }
        if schemes.contains(&CoreScheme::Ecdsa_Secp256k1) {
            let Some(expected) = expected_stdout else {
                return Err(from_client(py, ArgumentError::EcdsaLength { got: 0 }.into()));
            };
            if expected.len() != 32 {
                return Err(from_client(
                    py,
                    ArgumentError::EcdsaLength { got: expected.len() }.into(),
                ));
            }
            if ecdsa_prehash_is_zero(expected) {
                return Err(from_client(py, ArgumentError::EcdsaZero.into()));
            }
        }
        let keys = self.block_on(
            py,
            self.inner.public_keys(&vk.inner(), &signing_nonce.inner(), &schemes),
        )?;
        let encryption_key = self.block_on(py, self.inner.prepare(&vk.inner(), &nonce.inner()))?;
        let plaintext = Zeroizing::new(plaintext.to_vec());
        let encrypted = seal(
            &encryption_key,
            &vk.inner(),
            &nonce.inner(),
            &self.inner.caller(),
            &plaintext,
            &mut OsRng,
        )
        .map_err(|error| from_client(py, error.into()))?;
        let request = RunRequest {
            vk: ByteBuf::from(vk.inner().as_bytes().to_vec()),
            nonce: ByteBuf::from(nonce.inner().as_bytes().to_vec()),
            encrypted_input: ByteBuf::from(encrypted),
            schemes: schemes.clone(),
            signing_nonce: ByteBuf::from(signing_nonce.inner().as_bytes().to_vec()),
            committed: expected_stdout.map(|bytes| ByteBuf::from(bytes.to_vec())),
        };
        let args = encode_args((request,)).map_err(|_| crate::error::DecodeError::new_err("candid decode failed"))?;
        let reply = self.block_on(py, self.inner.update(self.teevm, "run", &args))?;
        let (result,): (RunResult,) =
            decode_args(&reply).map_err(|_| crate::error::DecodeError::new_err("candid decode failed"))?;
        let response = result.map_err(|error| from_client(py, ClientError::Canister(error)))?;
        if let Some(expected) = expected_stdout
            && response.committed.as_slice() != expected
        {
            return Err(from_client(py, VerificationFailure::Stdout.into()));
        }
        let mut signatures = BTreeMap::new();
        for scheme in &schemes {
            let Some(signature) = response.signatures.get(scheme) else {
                return Err(from_client(
                    py,
                    VerificationFailure::Signature { scheme: *scheme }.into(),
                ));
            };
            let Some(public_key) = keys.keys().get(scheme) else {
                return Err(from_client(
                    py,
                    VerificationFailure::Signature { scheme: *scheme }.into(),
                ));
            };
            if !verify_stdout(*scheme, public_key, response.committed.as_slice(), signature) {
                return Err(from_client(
                    py,
                    VerificationFailure::Signature { scheme: *scheme }.into(),
                ));
            }
            signatures.insert(*scheme, signature.to_vec());
        }
        if let Some(scheme) = response.signatures.keys().find(|scheme| !schemes.contains(scheme)) {
            return Err(from_client(
                py,
                VerificationFailure::Signature { scheme: *scheme }.into(),
            ));
        }
        Ok(VerifiedRun::new(
            response.committed.into_vec(),
            signatures,
            keys.keys().clone(),
        ))
    }
}

struct OsRng;

impl TryRng for OsRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).expect("operating system randomness");
        Ok(())
    }
}

impl TryCryptoRng for OsRng {}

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

    fn fetch_attestation_key(&self, py: Python<'_>) -> PyResult<AttestationKeyResponse> {
        let empty = encode_args(()).map_err(|_| crate::error::DecodeError::new_err("candid decode failed"))?;
        let reply = self.block_on(py, self.inner.query(self.teevm, "attestation_key", &empty))?;
        let (result,): (AttestationKeyResult,) =
            decode_args(&reply).map_err(|_| crate::error::DecodeError::new_err("candid decode failed"))?;
        let response = result.map_err(|error| from_client(py, ClientError::Canister(error)))?;
        Ok(AttestationKeyResponse::new(
            response.public_key.into_vec(),
            response.certificate.into_vec(),
        ))
    }
}

fn principal(text: &str) -> PyResult<Principal> {
    Principal::from_text(text).map_err(|error| crate::error::TransportError::new_err(error.to_string()))
}

fn unix_time_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

pub const MAINNET_URL_VALUE: &str = MAINNET_URL;
pub const MAINNET_TEEVM_VALUE: &str = MAINNET_TEEVM;
pub const MAINNET_LEDGER_VALUE: &str = MAINNET_LEDGER;
