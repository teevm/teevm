use std::collections::{BTreeMap, BTreeSet};

use candid::{CandidType, Principal, encode_args};
use hpke::rand_core::CryptoRng;
use serde::Deserialize;
use serde_bytes::ByteBuf;

use crate::certificate::{CERTIFICATE_MAX_AGE, RootKey, verify_attestation_key};
use crate::deploy::{BuiltDeploy, check_against_stored};
use crate::error::{ArgumentError, ClientError, VerificationFailure};
use crate::ids::{Nonce, SigningNonce, Vk};
use crate::seal::seal;
use crate::signature::verify_public_keys;
use crate::signature::{ecdsa_prehash_is_zero, verify_stdout};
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
}

/// Maximum `expected_stdout` length accepted by [`Client::run`], in bytes.
pub const STDOUT_LIMIT: usize = 1024 * 1024;

/// Inputs for one [`Client::run`] call.
pub struct RunInput {
    /// Module VK.
    pub vk: Vk,
    /// Prepare nonce. Selects the HPKE input key.
    pub nonce: Nonce,
    /// Public label mixed into signing-key derivation.
    pub signing_nonce: SigningNonce,
    /// Private guest input. [`Client::run`] seals these bytes to the caller.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// Schemes that must sign stdout. The set must not be empty.
    pub schemes: BTreeSet<SignatureScheme>,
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
    /// Certificate checks use `root_key` and [`CERTIFICATE_MAX_AGE`].
    pub fn new(transport: T, clock: C, teevm: Principal, ledger: Principal, root_key: RootKey) -> Self {
        Self {
            transport,
            clock,
            teevm,
            ledger,
            root_key,
            certificate_max_age: CERTIFICATE_MAX_AGE,
        }
    }

    /// Replaces the certificate age limit. The unit is nanoseconds.
    pub fn with_certificate_max_age(mut self, max_age_ns: u128) -> Self {
        self.certificate_max_age = max_age_ns;
        self
    }

    /// Returns a client with `clock` and the same transport, canisters, and root key.
    pub fn map_clock<C2: Clock>(self, clock: C2) -> Client<T, C2> {
        Client {
            transport: self.transport,
            clock,
            teevm: self.teevm,
            ledger: self.ledger,
            root_key: self.root_key,
            certificate_max_age: self.certificate_max_age,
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
    pub async fn module_metadata(&self, vk: &Vk) -> Result<ModuleMetadata, ClientError> {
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
    /// uses [`Clock::unix_time_ns`] and the configured max age.
    pub async fn attestation_key(&self) -> Result<VerifiedAttestationKey, ClientError> {
        let bytes = self.query("attestation_key", &empty_args()?).await?;
        let result: AttestationKeyResult = decode(&bytes)?;
        let response = result?;
        verify_attestation_key(
            &response.public_key,
            &response.certificate,
            &self.teevm,
            &self.root_key,
            self.clock.unix_time_ns(),
            self.certificate_max_age,
        )
    }

    /// Fetches scheme public keys and checks the Falcon attestation.
    ///
    /// `schemes` must not be empty. The caller must not be anonymous. The
    /// method first loads [`Self::attestation_key`], then calls `public_keys`.
    /// The returned keys must match `schemes`, and the attestation must verify
    /// under the certified attestation key for this VK, signing nonce, and
    /// canister id.
    pub async fn public_keys(
        &self,
        vk: &Vk,
        signing_nonce: &SigningNonce,
        schemes: &BTreeSet<SignatureScheme>,
    ) -> Result<VerifiedPublicKeys, ClientError> {
        self.paid()?;
        if schemes.is_empty() {
            return Err(ArgumentError::EmptySchemes.into());
        }
        let attestation = self.attestation_key().await?;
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
        if &got != schemes
            || !verify_public_keys(
                attestation.public_key(),
                vk,
                signing_nonce,
                self.teevm.as_slice(),
                &keys,
                &response.attestation,
            )
        {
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
    pub async fn prepare(&self, vk: &Vk, nonce: &Nonce) -> Result<Vec<u8>, ClientError> {
        self.paid()?;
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

    /// Deploys `built` and returns the VK.
    ///
    /// The caller must not be anonymous. The method reads [`Self::module_metadata`],
    /// runs [`check_against_stored`], then calls `deploy`. The reply VK must
    /// equal [`BuiltDeploy::vk`].
    pub async fn deploy(&self, built: &BuiltDeploy) -> Result<Vk, ClientError> {
        self.paid()?;
        let stored = match self.module_metadata(&built.vk()).await {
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
    /// stdout offline. The key lookup happens before `prepare`, so a billing failure there cannot
    /// discard a guest run that already succeeded.
    ///
    /// `input.schemes` must not be empty. When `expected_stdout` is `Some`, it
    /// must be at most [`STDOUT_LIMIT`] bytes. ECDSA requires `Some` of a
    /// 32-byte digest that is not zero modulo the secp256k1 order. `rng` must
    /// be a cryptographic RNG.
    ///
    /// When `expected_stdout` is `None`, this method still verifies every
    /// requested signature over `response.committed`.
    pub async fn run<R: CryptoRng + Send>(&self, input: &RunInput, rng: &mut R) -> Result<VerifiedRun, ClientError> {
        self.paid()?;
        if input.schemes.is_empty() {
            return Err(ArgumentError::EmptySchemes.into());
        }
        check_expected_stdout(&input.schemes, input.expected_stdout.as_deref())?;
        let keys = self
            .public_keys(&input.vk, &input.signing_nonce, &input.schemes)
            .await?;
        let encryption_key = self.prepare(&input.vk, &input.nonce).await?;
        let encrypted = seal(
            &encryption_key,
            &input.vk,
            &input.nonce,
            &self.caller(),
            &input.plaintext,
            rng,
        )?;
        let request = RunRequest {
            vk: bytes32(input.vk.as_bytes()),
            nonce: bytes32(input.nonce.as_bytes()),
            encrypted_input: ByteBuf::from(encrypted),
            schemes: input.schemes.clone(),
            signing_nonce: bytes32(input.signing_nonce.as_bytes()),
            committed: input.expected_stdout.as_deref().map(|b| ByteBuf::from(b.to_vec())),
        };
        let bytes = self.update("run", &encode(&request)?).await?;
        let result: RunResult = decode(&bytes)?;
        let response = result?;
        if let Some(expected) = input.expected_stdout.as_deref()
            && response.committed.as_slice() != expected
        {
            return Err(VerificationFailure::Stdout.into());
        }
        let mut signatures = BTreeMap::new();
        for scheme in &input.schemes {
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
        if let Some(scheme) = response
            .signatures
            .keys()
            .find(|scheme| !input.schemes.contains(scheme))
        {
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

fn check_expected_stdout(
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

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize as _;

    #[test]
    fn run_input_wipes_plaintext() {
        let mut input = RunInput {
            vk: Vk::new([0; 32]),
            nonce: Nonce::new([0; 32]),
            signing_nonce: SigningNonce::new([0; 32]),
            plaintext: Zeroizing::new(b"secret-bytes".to_vec()),
            schemes: BTreeSet::new(),
            expected_stdout: None,
        };
        input.plaintext.zeroize();
        assert!(input.plaintext.is_empty());
    }
}
