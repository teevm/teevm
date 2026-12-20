use std::collections::{BTreeMap, BTreeSet};

use candid::{CandidType, Principal, encode_args};
use hpke::rand_core::{CryptoRng, Rng};
use serde::Deserialize;
use serde_bytes::ByteBuf;

use crate::certificate::{CERTIFICATE_MAX_AGE, RootKey, verify_attestation_key};
use crate::deploy::{BuiltDeploy, check_against_stored};
use crate::error::{ArgumentError, ClientError, VerificationFailure};
use crate::ids::{IdBytes, Nonce, SigningNonce, Vk};
use crate::pinned::{AttestationKey, AttestationPolicy};
use crate::seal::seal;
use crate::signature::{ecdsa_prehash_is_zero, verify_public_keys, verify_public_keys_any, verify_stdout};
use crate::transport::{Clock, Transport, TransportError};
use crate::types::{
    AttestationKeyResult, BalanceResult, Error, ModuleMetadata, ModuleMetadataResult, PrepareRequest, PrepareResult,
    Prices, PublicKeyRequest, PublicKeyResult, RunRequest, RunResult, SignatureScheme,
};
use crate::verified::{VerifiedAttestationKey, VerifiedPublicKeys, VerifiedRun};
use zeroize::Zeroizing;

/// teeVM client over a [`Transport`] and a [`Clock`].
///
/// Paid methods reject the anonymous principal. `attestation_key`,
/// `public_keys`, and `run` verify their replies before they return.
pub struct Client<T, C> {
    transport: T,
    clock: C,
    teevm: Principal,
    ledger: Principal,
    root_key: RootKey,
    certificate_max_age: u128,
    attestation_policy: AttestationPolicy,
}

/// Maximum `expected_stdout` length accepted by [`Client::run`], in bytes.
pub const STDOUT_LIMIT: usize = 1024 * 1024;

/// Optional fields for [`Client::run_with`].
///
/// Missing `nonce` draws 32 bytes from the caller RNG. Missing `signing_nonce`
/// is 32 zero bytes. Missing `schemes` is Falcon-1024.
#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    /// Prepare nonce. `None` draws a fresh nonce.
    pub nonce: Option<Nonce>,
    /// Public label mixed into signing-key derivation.
    pub signing_nonce: Option<SigningNonce>,
    /// Schemes that must sign stdout. `None` selects Falcon-1024.
    pub schemes: Option<BTreeSet<SignatureScheme>>,
    /// Expected guest stdout. `None` omits `RunRequest.committed`.
    ///
    /// ECDSA requires `Some` of 32 bytes that are not zero modulo the secp256k1 order.
    /// When `Some`, the value must be at most [`STDOUT_LIMIT`] bytes, and stdout must
    /// equal those bytes.
    pub expected_stdout: Option<Vec<u8>>,
}

impl<T, C> Client<T, C>
where
    T: Transport,
    C: Clock,
{
    /// Builds a client for `teevm` and `ledger`.
    ///
    /// Certificate checks for IC HTTP transport and explicit [`Self::attestation_key`]
    /// calls use `root_key` and [`CERTIFICATE_MAX_AGE`]. Defaults to
    /// [`AttestationPolicy::Pinned`] with [`AttestationKey::pinned`], so `public_keys`
    /// and `run` never issue a cold-start `attestation_key` query. Call
    /// [`Self::with_pinned_attestation_key`] or [`Self::with_pinned_attestation_keys`]
    /// to pin a custom or rotated key set, or [`Self::with_ic_certificate_attestation`]
    /// to explicitly opt into IC-certificate attestation fetching.
    pub fn new(transport: T, clock: C, teevm: Principal, ledger: Principal, root_key: RootKey) -> Self {
        Self {
            transport,
            clock,
            teevm,
            ledger,
            root_key,
            certificate_max_age: CERTIFICATE_MAX_AGE,
            attestation_policy: AttestationPolicy::Pinned(vec![AttestationKey::pinned()]),
        }
    }

    /// Verifies `public_keys` directly against `key` without querying `attestation_key`.
    ///
    /// Explicit [`Self::attestation_key`] calls also verify that the certified key equals `key`.
    pub fn with_pinned_attestation_key(self, key: AttestationKey) -> Self {
        self.with_pinned_attestation_keys([key])
    }

    /// Verifies `public_keys` directly against any key in `keys` without querying `attestation_key`.
    ///
    /// Supports key rotation. An empty key list fails closed. Explicit [`Self::attestation_key`]
    /// calls also require the certified key to appear in `keys`.
    pub fn with_pinned_attestation_keys(mut self, keys: impl IntoIterator<Item = AttestationKey>) -> Self {
        self.attestation_policy = AttestationPolicy::Pinned(keys.into_iter().collect());
        self
    }

    /// Opts into fetching `attestation_key` and verifying its IC certificate under `root_key`.
    pub fn with_ic_certificate_attestation(mut self) -> Self {
        self.attestation_policy = AttestationPolicy::IcCertificate;
        self
    }

    /// Active attestation verification policy for this client.
    pub fn attestation_policy(&self) -> &AttestationPolicy {
        &self.attestation_policy
    }

    /// Replaces the active attestation verification policy in place.
    pub fn set_attestation_policy(&mut self, policy: AttestationPolicy) {
        self.attestation_policy = policy;
    }

    /// Replaces the certificate age limit. The unit is nanoseconds.
    pub fn with_certificate_max_age(mut self, max_age_ns: u128) -> Self {
        self.certificate_max_age = max_age_ns;
        self
    }

    /// Returns a client with `clock` and the same transport, canisters, root key, and attestation policy.
    pub fn map_clock<C2: Clock>(self, clock: C2) -> Client<T, C2> {
        Client {
            transport: self.transport,
            clock,
            teevm: self.teevm,
            ledger: self.ledger,
            root_key: self.root_key,
            certificate_max_age: self.certificate_max_age,
            attestation_policy: self.attestation_policy,
        }
    }

    /// Query `canister.method` with Candid `args` and return the reply bytes.
    ///
    /// The reply is not decoded and not certified.
    pub async fn query_raw(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.query_canister(canister, method, args).await
    }

    /// Update `canister.method` with Candid `args` and return the reply bytes.
    ///
    /// The reply is not decoded and not certified.
    pub async fn update_raw(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.transport.update(canister, method, args).await.map_err(transport)
    }

    /// Principal that [`Transport::caller`] reports.
    ///
    /// [`seal`] binds this principal into HPKE `info`.
    pub fn caller(&self) -> Principal {
        self.transport.caller()
    }

    /// teeVM canister id.
    pub fn teevm(&self) -> Principal {
        self.teevm
    }

    /// Credit ledger canister id.
    pub fn ledger(&self) -> Principal {
        self.ledger
    }

    /// Uncertified query.
    pub async fn prices(&self) -> Result<Prices, ClientError> {
        let bytes = self.query("prices", &empty_args()?).await?;
        decode(&bytes)
    }

    /// The caller's ledger balance in microcents.
    pub async fn ledger_balance(&self) -> Result<i64, ClientError> {
        let bytes = self
            .query_canister(self.ledger, "balance_of", &encode(&self.caller())?)
            .await?;
        let result: BalanceResult = decode(&bytes)?;
        let balance = result?;
        i64::try_from(&balance.0).map_err(|_| ClientError::BalanceRange)
    }

    /// Uncertified query.
    pub async fn module_metadata(&self, vk: impl IdBytes) -> Result<ModuleMetadata, ClientError> {
        let vk = Vk::parse_id(vk)?;
        let request = crate::types::ModuleMetadataRequest {
            vk: bytes32(vk.as_bytes()),
        };
        let bytes = self.query("module_metadata", &encode(&request)?).await?;
        let result: ModuleMetadataResult = decode(&bytes)?;
        result.map_err(ClientError::Canister)
    }

    /// Fetches the canister attestation key and checks its IC certificate.
    ///
    /// The certificate must verify under this client's root key. Freshness
    /// uses [`Clock::unix_time_ns`] and the configured max age. When the client
    /// uses [`AttestationPolicy::Pinned`], the certified key must also match one
    /// of the pinned keys or [`VerificationFailure::AttestationKeyMismatch`] is returned.
    pub async fn attestation_key(&self) -> Result<VerifiedAttestationKey, ClientError> {
        let bytes = self.query("attestation_key", &empty_args()?).await?;
        let result: AttestationKeyResult = decode(&bytes)?;
        let response = result?;
        let verified = verify_attestation_key(
            &response.public_key,
            &response.certificate,
            &self.teevm,
            &self.root_key,
            self.clock.unix_time_ns(),
            self.certificate_max_age,
        )?;
        if let AttestationPolicy::Pinned(pinned) = &self.attestation_policy
            && !pinned.iter().any(|key| key.as_bytes() == verified.public_key())
        {
            return Err(VerificationFailure::AttestationKeyMismatch.into());
        }
        Ok(verified)
    }

    /// Fetches scheme public keys and checks the Falcon attestation.
    ///
    /// `schemes` must not be empty. The caller must not be anonymous. Under
    /// [`AttestationPolicy::Pinned`], no `attestation_key` query is sent and the
    /// reply is verified directly against the pinned key(s). Under
    /// [`AttestationPolicy::IcCertificate`], [`Self::attestation_key`] is fetched
    /// first. The returned keys must match `schemes`, and the attestation must
    /// verify for this VK, signing nonce, and canister id.
    pub async fn public_keys(
        &self,
        vk: impl IdBytes,
        signing_nonce: impl IdBytes,
        schemes: &BTreeSet<SignatureScheme>,
    ) -> Result<VerifiedPublicKeys, ClientError> {
        self.paid()?;
        if schemes.is_empty() {
            return Err(ArgumentError::EmptySchemes.into());
        }
        let vk = Vk::parse_id(vk)?;
        let signing_nonce = SigningNonce::parse_id(signing_nonce)?;
        let certified_key = match &self.attestation_policy {
            AttestationPolicy::Pinned(_) => None,
            AttestationPolicy::IcCertificate => Some(self.attestation_key().await?),
        };
        let request = PublicKeyRequest {
            vk: bytes32(vk.as_bytes()),
            signing_nonce: bytes32(signing_nonce.as_bytes()),
            schemes: schemes.clone(),
        };
        let bytes = self.update("public_keys", &encode(&request)?).await?;
        let result: PublicKeyResult = decode(&bytes)?;
        let response = result?;
        let keys = response
            .keys
            .iter()
            .map(|(scheme, key)| (*scheme, key.to_vec()))
            .collect::<BTreeMap<_, _>>();
        let got: BTreeSet<_> = keys.keys().copied().collect();
        let attestation_ok = match (&self.attestation_policy, certified_key.as_ref()) {
            (AttestationPolicy::Pinned(pinned), None) => {
                let raw: Vec<&[u8]> = pinned.iter().map(AttestationKey::as_bytes).collect();
                verify_public_keys_any(
                    &raw,
                    &vk,
                    &signing_nonce,
                    self.teevm.as_slice(),
                    &keys,
                    &response.attestation,
                )
            }
            (AttestationPolicy::IcCertificate, Some(attestation)) => verify_public_keys(
                attestation.public_key(),
                &vk,
                &signing_nonce,
                self.teevm.as_slice(),
                &keys,
                &response.attestation,
            ),
            _ => unreachable!(),
        };
        if &got != schemes || !attestation_ok {
            return Err(VerificationFailure::Attestation.into());
        }
        Ok(VerifiedPublicKeys::new(keys, response.attestation.into_vec()))
    }

    /// Returns the HPKE encryption key for `(vk, nonce)`.
    ///
    /// The caller must not be anonymous. A `prepare` error becomes
    /// [`ClientError::Prepare`]. When the module is not deployed, the canister
    /// can still include an encryption key on [`crate::PrepareError`]. Match
    /// that error to read [`crate::PrepareError::encryption_key`].
    pub async fn prepare(&self, vk: impl IdBytes, nonce: impl IdBytes) -> Result<Vec<u8>, ClientError> {
        self.paid()?;
        let vk = Vk::parse_id(vk)?;
        let nonce = Nonce::parse_id(nonce)?;
        let request = PrepareRequest {
            vk: bytes32(vk.as_bytes()),
            nonce: bytes32(nonce.as_bytes()),
        };
        let bytes = self.update("prepare", &encode(&request)?).await?;
        let result: PrepareResult = decode(&bytes)?;
        match result {
            Ok(response) => Ok(response.encryption_key.into_vec()),
            Err(error) => Err(ClientError::Prepare(error)),
        }
    }

    /// Deploys `wasm` as an immutable module and returns the VK.
    ///
    /// The wire payload is uncompressed. Use [`Self::deploy_gzip`] to gzip it.
    pub async fn deploy(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        let built = crate::deploy::immutable(wasm, false)?;
        self.deploy_built(&built).await
    }

    /// Deploys gzipped `wasm` as an immutable module and returns the VK.
    pub async fn deploy_gzip(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        let built = crate::deploy::immutable(wasm, true)?;
        self.deploy_built(&built).await
    }

    /// Deploys `built` and returns the VK.
    ///
    /// The caller must not be anonymous. The method reads [`Self::module_metadata`],
    /// runs [`check_against_stored`], then calls `deploy`. The reply VK must
    /// equal [`BuiltDeploy::vk`].
    pub async fn deploy_built(&self, built: &BuiltDeploy) -> Result<Vk, ClientError> {
        self.paid()?;
        let stored = match self.module_metadata(built.vk()).await {
            Ok(metadata) => Some(metadata),
            Err(ClientError::Canister(Error::ModuleNotFound)) => None,
            Err(error) => return Err(error),
        };
        check_against_stored(stored.as_ref(), built)?;
        let bytes = self.update("deploy", &encode(built.request())?).await?;
        let result: crate::types::DeployResult = decode(&bytes)?;
        let response = result?;
        let vk = Vk::parse(&response.vk)?;
        if vk != built.vk() {
            return Err(VerificationFailure::DeployVk.into());
        }
        Ok(vk)
    }

    /// Loads attested public keys, prepares, seals `plaintext` to the caller, runs, and verifies
    /// stdout offline. The prepare nonce is drawn from `rng`. The signing nonce is 32 zero bytes.
    /// The scheme set is Falcon-1024.
    pub async fn run<R: CryptoRng + Rng + Send>(
        &self,
        vk: impl IdBytes,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<VerifiedRun, ClientError> {
        self.run_with(vk, plaintext, RunOptions::default(), rng).await
    }

    /// Same as [`Self::run`], with optional nonce, signing nonce, schemes, and expected stdout.
    ///
    /// The key lookup happens before `prepare`, so a billing failure there cannot
    /// discard a guest run that already succeeded.
    ///
    /// `schemes` must not be empty when set. When `expected_stdout` is `Some`, it
    /// must be at most [`STDOUT_LIMIT`] bytes. ECDSA requires `Some` of a
    /// 32-byte digest that is not zero modulo the secp256k1 order. `rng` must
    /// be a cryptographic RNG.
    ///
    /// When `expected_stdout` is `None`, this method still verifies every
    /// requested signature over `response.committed`.
    pub async fn run_with<R: CryptoRng + Rng + Send>(
        &self,
        vk: impl IdBytes,
        plaintext: &[u8],
        options: RunOptions,
        rng: &mut R,
    ) -> Result<VerifiedRun, ClientError> {
        self.paid()?;
        let vk = Vk::parse_id(vk)?;
        let schemes = options.schemes.unwrap_or_else(SignatureScheme::default_set);
        if schemes.is_empty() {
            return Err(ArgumentError::EmptySchemes.into());
        }
        check_expected_stdout(&schemes, options.expected_stdout.as_deref())?;
        let signing_nonce = options.signing_nonce.unwrap_or_else(SigningNonce::zeros);
        let nonce = match options.nonce {
            Some(nonce) => nonce,
            None => {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                Nonce::new(bytes)
            }
        };
        let plaintext = Zeroizing::new(plaintext.to_vec());
        let keys = self.public_keys(vk, signing_nonce, &schemes).await?;
        let encryption_key = self.prepare(vk, nonce).await?;
        let encrypted = seal(&encryption_key, &vk, &nonce, &self.caller(), &plaintext, rng)?;
        let request = RunRequest {
            vk: bytes32(vk.as_bytes()),
            nonce: bytes32(nonce.as_bytes()),
            encrypted_input: ByteBuf::from(encrypted),
            schemes: schemes.clone(),
            signing_nonce: bytes32(signing_nonce.as_bytes()),
            committed: options.expected_stdout.as_deref().map(|b| ByteBuf::from(b.to_vec())),
        };
        let bytes = self.update("run", &encode(&request)?).await?;
        let result: RunResult = decode(&bytes)?;
        let response = result?;
        if let Some(expected) = options.expected_stdout.as_deref()
            && response.committed.as_slice() != expected
        {
            return Err(VerificationFailure::Stdout.into());
        }
        let mut signatures = BTreeMap::new();
        for scheme in &schemes {
            let Some(signature) = response.signatures.get(scheme) else {
                return Err(VerificationFailure::Signature { scheme: *scheme }.into());
            };
            let Some(public_key) = keys.keys().get(scheme) else {
                return Err(VerificationFailure::Signature { scheme: *scheme }.into());
            };
            if !verify_stdout(*scheme, public_key, response.committed.as_slice(), signature) {
                return Err(VerificationFailure::Signature { scheme: *scheme }.into());
            }
            signatures.insert(*scheme, signature.to_vec());
        }
        if let Some(scheme) = response.signatures.keys().find(|scheme| !schemes.contains(scheme)) {
            return Err(VerificationFailure::Signature { scheme: *scheme }.into());
        }
        Ok(VerifiedRun::new(
            response.committed.into_vec(),
            signatures,
            keys.keys().clone(),
            keys.attestation().to_vec(),
        ))
    }

    fn paid(&self) -> Result<(), ClientError> {
        if self.caller() == Principal::anonymous() {
            Err(ArgumentError::Anonymous.into())
        } else {
            Ok(())
        }
    }

    async fn query(&self, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.query_canister(self.teevm, method, args).await
    }

    async fn query_canister(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.transport.query(canister, method, args).await.map_err(transport)
    }

    async fn update(&self, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.transport.update(self.teevm, method, args).await.map_err(transport)
    }
}

fn transport(error: TransportError) -> ClientError {
    ClientError::Transport(error.message)
}

fn encode<T: CandidType>(value: &T) -> Result<Vec<u8>, ClientError> {
    encode_args((value,)).map_err(|_| ClientError::Decode)
}

fn empty_args() -> Result<Vec<u8>, ClientError> {
    encode_args(()).map_err(|_| ClientError::Decode)
}

fn decode<T>(bytes: &[u8]) -> Result<T, ClientError>
where
    T: CandidType + for<'a> Deserialize<'a>,
{
    let (value,): (T,) = candid::decode_args(bytes).map_err(|_| ClientError::Decode)?;
    Ok(value)
}

fn bytes32(bytes: &[u8]) -> ByteBuf {
    ByteBuf::from(bytes.to_vec())
}

/// Checks `expected_stdout` against `schemes`.
///
/// ECDSA requires `Some` of 32 bytes that are not zero modulo the secp256k1 order.
pub fn check_expected_stdout(
    schemes: &BTreeSet<SignatureScheme>,
    expected_stdout: Option<&[u8]>,
) -> Result<(), ArgumentError> {
    let needs_ecdsa = schemes.contains(&SignatureScheme::Ecdsa_Secp256k1);
    match expected_stdout {
        Some(bytes) if needs_ecdsa => {
            if bytes.len() != 32 {
                return Err(ArgumentError::EcdsaLength { got: bytes.len() });
            }
            if ecdsa_prehash_is_zero(bytes) {
                return Err(ArgumentError::EcdsaZero);
            }
            Ok(())
        }
        Some(bytes) if bytes.len() > STDOUT_LIMIT => Err(ArgumentError::StdoutTooLarge {
            got: bytes.len(),
            limit: STDOUT_LIMIT,
        }),
        Some(_) => Ok(()),
        None if needs_ecdsa => Err(ArgumentError::EcdsaRequired),
        None => Ok(()),
    }
}
