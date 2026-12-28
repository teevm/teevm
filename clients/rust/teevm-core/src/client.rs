use std::collections::{BTreeMap, BTreeSet};

use candid::{CandidType, Principal, encode_args};
use hpke::rand_core::{CryptoRng, Rng};
use serde::Deserialize;
use serde_bytes::ByteBuf;

use crate::deploy::{BuiltDeploy, check_against_stored};
use crate::error::{ArgumentError, ClientError, VerificationFailure};
use crate::ids::{IdBytes, Nonce, SigningNonce, Vk};
use crate::seal::seal;
use crate::signature::{ecdsa_prehash_is_zero, verify_public_keys, verify_stdout};
use crate::transport::{Transport, TransportError};
use crate::types::{
    BalanceResult, DepositAddressResult, Error, ModuleMetadata, ModuleMetadataResult, PrepareRequest, PrepareResult,
    Prices, PublicKeyRequest, PublicKeyResult, Purchase, PurchaseResult, RunRequest, RunResult, SignatureScheme,
};
use crate::verified::{VerifiedPublicKeys, VerifiedRun};
use zeroize::Zeroizing;

/// teeVM client over a [`Transport`].
///
/// Paid methods reject the anonymous principal. `public_keys` and `run` verify
/// their replies against this build's compile-time [`crate::PINNED_ATTESTATION_KEY`]
/// without calling `attestation_key()` at runtime.
pub struct Client<T> {
    transport: T,
    teevm: Principal,
    ledger: Principal,
}

/// Maximum `expected_stdout` length accepted by [`Client::run`], in bytes.
pub const STDOUT_LIMIT: usize = 1024 * 1024;

/// Maximum number of distinct transaction hashes accepted by [`Client::claim_deposits`].
pub const MAX_CLAIM_TRANSACTIONS: usize = 20;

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

impl<T> Client<T>
where
    T: Transport,
{
    /// Builds a client for `teevm` and `ledger`.
    ///
    /// Attestation verification always uses this build's compile-time
    /// [`crate::PINNED_ATTESTATION_KEY`].
    pub fn new(transport: T, teevm: Principal, ledger: Principal) -> Self {
        Self {
            transport,
            teevm,
            ledger,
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
        self.update_canister(canister, method, args).await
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

    /// The caller's Ethereum deposit address for USDC and USDT credits.
    ///
    /// The caller must not be anonymous. Registers the caller principal with
    /// the deposit watcher best-effort after retrieving the address.
    pub async fn deposit_address(&self) -> Result<String, ClientError> {
        self.paid()?;
        let bytes = self
            .update_canister(self.ledger, "deposit_address", &empty_args()?)
            .await?;
        let result: DepositAddressResult = decode(&bytes)?;
        let address = result.map_err(ClientError::Ledger)?;
        let _ = self.transport.watch_deposit_address(self.caller()).await;
        Ok(address)
    }

    /// Claims finalized USDC and USDT transfers sent to the caller's deposit address.
    ///
    /// Accepts 1 to [`MAX_CLAIM_TRANSACTIONS`] distinct `0x`-prefixed 32-byte transaction hashes.
    /// The caller must not be anonymous; a qualifying first claim opens and funds a new ledger
    /// account self-serve (rate-limited for new or underfunded accounts).
    ///
    /// Uncredited finalized transfers in the claim must total at least $10 (`1_000_000_000`
    /// microcents). For an existing account, the ledger debits a $0.25 (`25_000_000` microcents)
    /// pointless-claim fee up front and refunds it only when the claim credits the account; a
    /// claim that adds no credit (including a below-minimum finalized transfer returning
    /// `PurchaseTooSmall`, repeated or unfinalized transactions, or a failed network read) keeps
    /// the fee, so retrying errors can spend credits.
    pub async fn claim_deposits<S: AsRef<str>>(&self, tx_hashes: &[S]) -> Result<Purchase, ClientError> {
        self.paid()?;
        let hashes = validate_tx_hashes(tx_hashes)?;
        let bytes = self
            .update_canister(self.ledger, "claim_deposits", &encode(&hashes)?)
            .await?;
        let result: PurchaseResult = decode(&bytes)?;
        let purchase = result?;
        let credited = u64::try_from(&purchase.credited.0).map_err(|_| ClientError::BalanceRange)?;
        let balance = i64::try_from(&purchase.balance.0).map_err(|_| ClientError::BalanceRange)?;
        Ok(Purchase { credited, balance })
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

    /// Fetches scheme public keys and verifies the Falcon attestation against this
    /// build's compile-time [`crate::PINNED_ATTESTATION_KEY`].
    ///
    /// `schemes` must not be empty. The caller must not be anonymous. The returned
    /// keys must match `schemes`, and the attestation must verify for this VK,
    /// signing nonce, and canister id.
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
        let attestation_ok =
            verify_public_keys(&vk, &signing_nonce, self.teevm.as_slice(), &keys, &response.attestation);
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
    /// The wire payload is uncompressed. Use [`Self::deploy_gzip`], [`Self::deploy_xz`], or
    /// [`Self::deploy_auto`] to send compressed wire bytes.
    pub async fn deploy(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        let built = crate::deploy::immutable(wasm, false)?;
        self.deploy_built(&built).await
    }

    /// Deploys gzipped `wasm` as an immutable module and returns the VK.
    pub async fn deploy_gzip(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        let built = crate::deploy::immutable(wasm, true)?;
        self.deploy_built(&built).await
    }

    /// Deploys xz-compressed `wasm` as an immutable module and returns the VK.
    ///
    /// Accepts raw, gzip-compressed, or xz-compressed input.
    pub async fn deploy_xz(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        let built = crate::deploy::immutable_xz(wasm)?;
        self.deploy_built(&built).await
    }

    /// Deploys raw, gzip-compressed, or xz-compressed `wasm` as an immutable module and returns
    /// the VK, selecting wire compression via [`crate::prepare_wire_wasm`].
    pub async fn deploy_auto(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        let built = crate::deploy::immutable_auto(wasm)?;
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
        self.update_canister(self.teevm, method, args).await
    }

    async fn update_canister(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.transport.update(canister, method, args).await.map_err(transport)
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

/// Validates a `0x`-prefixed 32-byte Ethereum transaction hash and normalizes it to lowercase hex.
pub fn validate_tx_hash(text: &str) -> Result<String, ArgumentError> {
    let Some(hex) = text.strip_prefix("0x") else {
        return Err(ArgumentError::InvalidTxHash);
    };
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ArgumentError::InvalidTxHash);
    }
    Ok(format!("0x{}", hex.to_ascii_lowercase()))
}

/// Validates and deduplicates transaction hashes for [`Client::claim_deposits`].
pub fn validate_tx_hashes<S: AsRef<str>>(tx_hashes: &[S]) -> Result<Vec<String>, ArgumentError> {
    if tx_hashes.is_empty() {
        return Err(ArgumentError::EmptyTxHashes);
    }
    let mut seen = BTreeSet::new();
    let mut distinct = Vec::new();
    for hash in tx_hashes {
        let normalized = validate_tx_hash(hash.as_ref())?;
        if seen.insert(normalized.clone()) {
            distinct.push(normalized);
        }
    }
    if distinct.len() > MAX_CLAIM_TRANSACTIONS {
        return Err(ArgumentError::TooManyTxHashes {
            got: distinct.len(),
            limit: MAX_CLAIM_TRANSACTIONS,
        });
    }
    Ok(distinct)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use super::*;

    struct WatchRecordingTransport {
        caller: Principal,
        watched: Mutex<Vec<Principal>>,
        fail_watch: bool,
    }

    impl Transport for WatchRecordingTransport {
        fn caller(&self) -> Principal {
            self.caller
        }

        async fn query(&self, _canister: Principal, _method: &str, _args: &[u8]) -> Result<Vec<u8>, TransportError> {
            Err(TransportError::new("unexpected query"))
        }

        async fn update(&self, _canister: Principal, method: &str, _args: &[u8]) -> Result<Vec<u8>, TransportError> {
            assert_eq!(method, "deposit_address");
            let reply: DepositAddressResult = Ok("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf".to_string());
            Ok(candid::encode_one(reply).unwrap())
        }

        async fn watch_deposit_address(&self, principal: Principal) -> Result<(), TransportError> {
            self.watched.lock().unwrap().push(principal);
            if self.fail_watch {
                Err(TransportError::new("watcher unreachable"))
            } else {
                Ok(())
            }
        }
    }

    fn poll_ready<F: std::future::Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("future unexpectedly pending"),
        }
    }

    #[test]
    fn deposit_address_triggers_best_effort_watch_even_when_watcher_fails() {
        let caller = Principal::self_authenticating([0x42; 32]);
        let teevm = crate::mainnet_teevm();
        let ledger = Principal::from_text("thdmq-qqaaa-aaaay-aae4a-cai").unwrap();

        for fail_watch in [false, true] {
            let transport = WatchRecordingTransport {
                caller,
                watched: Mutex::new(Vec::new()),
                fail_watch,
            };
            let client = Client::new(transport, teevm, ledger);
            let address = poll_ready(client.deposit_address()).unwrap();
            assert_eq!(address, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
            assert_eq!(*client.transport.watched.lock().unwrap(), vec![caller]);
        }
    }
}
