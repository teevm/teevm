#![warn(missing_docs)]
//! Native teeVM client backed by `ic-agent`.
//!
//! [`TeevmClient`] wraps the `teevm-core` client with HTTP transport, PEM and
//! raw-key identities, the mainnet canister ids, and this build's compile-time
//! [`PINNED_ATTESTATION_KEY`]. Offline checks and Candid types are re-exported
//! from `teevm-core`.
//!
//! Use this crate from a native Rust program. Use `teevm-core` when you need a
//! custom transport, a `wasm32` build, or only the offline checks. See
//! `README.md` in this crate for deploy, sealed-run, and verification examples.
//!
//! # Trust
//!
//! `ic-agent` verifies IC update and `read_state` response certificates under
//! the configured IC root key. `public_keys` and `run` verify canister
//! attestations directly against the build-time constant [`PINNED_ATTESTATION_KEY`]
//! without calling `attestation_key()` at runtime.
//!
//! [`TeevmClient::prices`] and [`TeevmClient::module_metadata`] are uncertified
//! queries. Confidentiality of the private input also needs a confidential ICP
//! subnet.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use core::convert::Infallible;

use ic_agent::identity::{BasicIdentity, Secp256k1Identity};
use ic_agent::{Agent, Identity};
use k256::SecretKey;
use rand_core::{TryCryptoRng, TryRng};
use teevm_core::{Client, Transport, TransportError};
use zeroize::Zeroize;

#[cfg(feature = "test-overrides")]
pub use teevm_core::CUSTOM_DEPOSIT_WATCHER_URL;
pub use teevm_core::{
    ATTESTATION_KEY_LEN, ArgumentError, BuiltDeploy, ClientError, Error as CanisterError, FnDsaSignature, IdBytes,
    LedgerError, MAINNET_ATTESTATION_KEY, MAINNET_DEPOSIT_WATCHER_URL, MAINNET_ROOT_KEY, MAINNET_SIGNER,
    MAINNET_SIGNER_PRINCIPAL, MAINNET_TEEVM, MAINNET_TEEVM_PRINCIPAL, MAX_CLAIM_TRANSACTIONS, ModuleMetadata, Nonce,
    PINNED_ATTESTATION_KEY, PINNED_DEPOSIT_WATCHER_URL, PinnedRun, Prices, Principal, Purchase, RootKey, RunOptions,
    SIGNER_MAX_IDENTIFIER_LEN, STDOUT_LIMIT, SignatureScheme, SigningNonce, VerificationFailure, VerifiedPublicKeys,
    VerifiedRun, Vk, attestation_key_hash, check_expected_stdout, immutable, immutable_auto, immutable_xz,
    mainnet_signer, mainnet_teevm, module_hash, signed_message, updatable_first, updatable_replace, updatable_vk,
    validate_tx_hash, validate_tx_hashes, verify_deploy, verify_pinned_proof, verify_public_keys, verify_stdout,
};
#[cfg(feature = "check-guest")]
pub use teevm_core::{GuestCheckError, GuestInfo, check_guest};

/// Internet Computer mainnet HTTP endpoint used by [`TeevmClient::mainnet`].
pub const MAINNET_URL: &str = "https://ic0.app";
/// Mainnet credit-ledger canister id.
pub const MAINNET_LEDGER: &str = "thdmq-qqaaa-aaaay-aae4a-cai";

/// Failure to build an [`Identity`].
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// PEM bytes were not an Ed25519 or secp256k1 private key.
    #[error("PEM is not an Ed25519 or secp256k1 private key")]
    Pem(String),
    /// secp256k1 secret was not a valid private key.
    #[error("secp256k1 private key is invalid")]
    Secp256k1,
}

/// PKCS#8 PEM for Ed25519 or secp256k1. `icp identity new` writes secp256k1.
pub fn identity_from_pem(pem: &[u8]) -> Result<Arc<dyn Identity>, IdentityError> {
    if let Ok(identity) = BasicIdentity::from_pem(pem) {
        return Ok(Arc::new(identity));
    }
    Secp256k1Identity::from_pem(pem)
        .map(|identity| Arc::new(identity) as Arc<dyn Identity>)
        .map_err(|error| IdentityError::Pem(error.to_string()))
}

/// Ed25519 seed, RFC 8032.
///
/// The seed bytes are wiped before this function returns.
pub fn identity_ed25519(mut secret: [u8; 32]) -> Arc<dyn Identity> {
    let identity = BasicIdentity::from_raw_key(&secret);
    secret.zeroize();
    Arc::new(identity)
}

/// secp256k1 identity from a 32-byte secret.
///
/// The secret bytes are wiped before this function returns. Returns
/// [`IdentityError::Secp256k1`] when the bytes are not a valid secret.
pub fn identity_secp256k1(mut secret: [u8; 32]) -> Result<Arc<dyn Identity>, IdentityError> {
    let key = SecretKey::from_slice(&secret);
    secret.zeroize();
    let key = key.map_err(|_| IdentityError::Secp256k1)?;
    Ok(Arc::new(Secp256k1Identity::from_private_key(key)))
}

struct AgentTransport {
    agent: Agent,
    caller: Principal,
    watcher_http: reqwest::Client,
    watcher_url: Option<String>,
}

impl Transport for AgentTransport {
    fn caller(&self) -> Principal {
        self.caller
    }

    async fn query(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.agent
            .query(&canister, method)
            .with_arg(args)
            .call()
            .await
            .map_err(|error| TransportError::new(error.to_string()))
    }

    async fn update(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.agent
            .update(&canister, method)
            .with_arg(args)
            .call_and_wait()
            .await
            .map_err(|error| TransportError::new(error.to_string()))
    }

    async fn watch_deposit_address(&self, principal: Principal) -> Result<(), TransportError> {
        let Some(base_url) = self.watcher_url.as_deref() else {
            return Ok(());
        };
        let endpoint = teevm_core::watch_endpoint(base_url);
        let body = teevm_core::watch_request_body(principal);
        let response = self
            .watcher_http
            .post(&endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| TransportError::new(error.to_string()))?;
        if !response.status().is_success() {
            return Err(TransportError::new(format!(
                "deposit watcher returned HTTP {}",
                response.status()
            )));
        }
        Ok(())
    }
}

/// Native teeVM client.
///
/// Paid methods need a non-anonymous identity with a ledger credit account.
pub struct TeevmClient {
    inner: Client<AgentTransport>,
}

impl TeevmClient {
    /// Mainnet canister ids, `https://ic0.app`, the mainnet IC root key, and this
    /// build's compile-time [`PINNED_ATTESTATION_KEY`].
    pub fn mainnet(identity: Arc<dyn Identity>) -> Result<Self, ClientError> {
        Self::connect(
            MAINNET_URL,
            mainnet_teevm(),
            principal(MAINNET_LEDGER),
            RootKey::mainnet(),
            identity,
            non_empty_watcher_url(PINNED_DEPOSIT_WATCHER_URL),
        )
    }

    /// Client for `url`, `teevm`, `ledger`, and `root_key`.
    ///
    /// Available only with the `test-overrides` feature. Production builds talk to
    /// mainnet. Attestation verification uses this build's compile-time
    /// [`PINNED_ATTESTATION_KEY`] (set via `TEEVM_ATTESTATION_KEY` when building
    /// for PocketIC or a custom canister).
    #[cfg(feature = "test-overrides")]
    pub fn custom(
        url: &str,
        teevm: Principal,
        ledger: Principal,
        root_key: RootKey,
        identity: Arc<dyn Identity>,
    ) -> Result<Self, ClientError> {
        Self::connect(
            url,
            teevm,
            ledger,
            root_key,
            identity,
            CUSTOM_DEPOSIT_WATCHER_URL.map(str::to_string),
        )
    }

    fn connect(
        url: &str,
        teevm: Principal,
        ledger: Principal,
        root_key: RootKey,
        identity: Arc<dyn Identity>,
        watcher_url: Option<String>,
    ) -> Result<Self, ClientError> {
        let transport = build_transport(url, root_key, identity, watcher_url)?;
        Ok(Self {
            inner: Client::new(transport, teevm, ledger),
        })
    }

    /// Principal of this client's identity.
    ///
    /// `run` seals the private input to this principal.
    pub fn caller(&self) -> Principal {
        self.inner.caller()
    }

    /// Uncertified `prices` query.
    pub async fn prices(&self) -> Result<Prices, ClientError> {
        self.inner.prices().await
    }

    /// Caller's ledger balance in microcents.
    pub async fn ledger_balance(&self) -> Result<i64, ClientError> {
        self.inner.ledger_balance().await
    }

    /// Caller's Ethereum deposit address for USDC and USDT credits.
    pub async fn deposit_address(&self) -> Result<String, ClientError> {
        self.inner.deposit_address().await
    }

    /// Claims finalized USDC and USDT transfers sent to the caller's deposit address.
    ///
    /// Accepts 1 to [`MAX_CLAIM_TRANSACTIONS`] distinct `0x`-prefixed 32-byte transaction hashes.
    /// A qualifying first claim opens and funds a new account self-serve (rate-limited for new or
    /// underfunded accounts). Uncredited finalized transfers must total at least $10
    /// (`1_000_000_000` microcents); for an existing account, if a claim adds no credit
    /// (including a below-minimum finalized transfer, repeated or unfinalized transactions, or a
    /// failed network read), the ledger keeps a $0.25 (`25_000_000` microcents) pointless-claim
    /// fee, so retrying errors can spend credits.
    pub async fn claim_deposits<S: AsRef<str>>(&self, tx_hashes: &[S]) -> Result<Purchase, ClientError> {
        self.inner.claim_deposits(tx_hashes).await
    }

    /// Uncertified `module_metadata` query.
    pub async fn module_metadata(&self, vk: impl teevm_core::IdBytes) -> Result<ModuleMetadata, ClientError> {
        self.inner.module_metadata(vk).await
    }

    /// Fetches scheme public keys and verifies the Falcon attestation against
    /// [`PINNED_ATTESTATION_KEY`].
    ///
    /// An empty `schemes` slice selects Falcon-1024.
    pub async fn public_keys(
        &self,
        vk: impl teevm_core::IdBytes,
        signing_nonce: impl teevm_core::IdBytes,
        schemes: &[SignatureScheme],
    ) -> Result<VerifiedPublicKeys, ClientError> {
        let set = scheme_set(schemes);
        self.inner.public_keys(vk, signing_nonce, &set).await
    }

    /// Returns the HPKE encryption key for `(vk, nonce)`.
    ///
    /// A `prepare` error becomes [`ClientError::Prepare`]. When the canister
    /// includes an encryption key on that error, match `ClientError::Prepare`
    /// and read the `encryption_key` field.
    pub async fn prepare(
        &self,
        vk: impl teevm_core::IdBytes,
        nonce: impl teevm_core::IdBytes,
    ) -> Result<Vec<u8>, ClientError> {
        self.inner.prepare(vk, nonce).await
    }

    /// Deploys uncompressed `wasm` as an immutable module and returns the VK.
    pub async fn deploy(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        self.inner.deploy(wasm).await
    }

    /// Deploys gzipped `wasm` as an immutable module and returns the VK.
    pub async fn deploy_gzip(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        self.inner.deploy_gzip(wasm).await
    }

    /// Deploys xz-compressed `wasm` as an immutable module and returns the VK.
    pub async fn deploy_xz(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        self.inner.deploy_xz(wasm).await
    }

    /// Deploys raw, gzip-compressed, or xz-compressed `wasm` as an immutable module and returns
    /// the VK, selecting wire compression automatically.
    pub async fn deploy_auto(&self, wasm: &[u8]) -> Result<Vk, ClientError> {
        self.inner.deploy_auto(wasm).await
    }

    /// Deploys `built` and returns the VK.
    pub async fn deploy_built(&self, built: &BuiltDeploy) -> Result<Vk, ClientError> {
        self.inner.deploy_built(built).await
    }

    /// Loads attested public keys, prepares, seals `plaintext` to the caller, runs, and verifies stdout.
    ///
    /// Draws a prepare nonce, uses 32 zero bytes as the signing nonce, and
    /// requests Falcon-1024. Randomness comes from the operating system.
    pub async fn run(&self, vk: impl teevm_core::IdBytes, plaintext: &[u8]) -> Result<VerifiedRun, ClientError> {
        self.run_with(vk, plaintext, RunOptions::default()).await
    }

    /// Same as [`Self::run`], with optional nonce, signing nonce, schemes, and expected stdout.
    pub async fn run_with(
        &self,
        vk: impl teevm_core::IdBytes,
        plaintext: &[u8],
        options: RunOptions,
    ) -> Result<VerifiedRun, ClientError> {
        let mut probe = [0u8; 1];
        getrandom::fill(&mut probe).map_err(|error| ClientError::Transport(error.to_string()))?;
        probe.zeroize();
        self.inner.run_with(vk, plaintext, options, &mut OsRng).await
    }
}

fn scheme_set(schemes: &[SignatureScheme]) -> BTreeSet<SignatureScheme> {
    if schemes.is_empty() {
        SignatureScheme::default_set()
    } else {
        schemes.iter().copied().collect()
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

fn principal(text: &str) -> Principal {
    Principal::from_text(text).unwrap_or_else(|_| panic!("canister id {text}"))
}

fn non_empty_watcher_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn build_transport(
    url: &str,
    root_key: RootKey,
    identity: Arc<dyn Identity>,
    watcher_url: Option<String>,
) -> Result<AgentTransport, ClientError> {
    url::Url::parse(url).map_err(|error| ClientError::Transport(error.to_string()))?;
    let agent = Agent::builder()
        .with_url(url)
        .with_arc_identity(identity)
        .build()
        .map_err(|error| ClientError::Transport(error.to_string()))?;
    agent.set_root_key(root_key.as_bytes().to_vec());
    let caller = agent.get_principal().map_err(ClientError::Transport)?;
    let watcher_http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|error| ClientError::Transport(error.to_string()))?;
    Ok(AgentTransport {
        agent,
        caller,
        watcher_http,
        watcher_url,
    })
}

/// Native client for the teeVM remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`).
///
/// Paid methods require a non-anonymous identity with a credit account on the ledger.
pub struct SignerClient {
    inner: teevm_core::SignerClient<AgentTransport>,
}

impl SignerClient {
    /// Mainnet remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`), `https://ic0.app`,
    /// and the mainnet IC root key.
    pub fn mainnet(identity: Arc<dyn Identity>) -> Result<Self, ClientError> {
        Self::connect(MAINNET_URL, mainnet_signer(), RootKey::mainnet(), identity)
    }

    /// Client for `url`, `signer`, and `root_key`.
    ///
    /// Available only with the `test-overrides` feature. Production builds talk to mainnet.
    #[cfg(feature = "test-overrides")]
    pub fn custom(
        url: &str,
        signer: Principal,
        root_key: RootKey,
        identity: Arc<dyn Identity>,
    ) -> Result<Self, ClientError> {
        Self::connect(url, signer, root_key, identity)
    }

    fn connect(
        url: &str,
        signer: Principal,
        root_key: RootKey,
        identity: Arc<dyn Identity>,
    ) -> Result<Self, ClientError> {
        let transport = build_transport(url, root_key, identity, None)?;
        Ok(Self {
            inner: teevm_core::SignerClient::new(transport, signer),
        })
    }

    /// Principal of this client's identity.
    pub fn caller(&self) -> Principal {
        self.inner.caller()
    }

    /// Remote signer canister principal.
    pub fn signer(&self) -> Principal {
        self.inner.signer()
    }

    /// Fetches the 1793-byte Falcon-1024 verifying key for `(caller, identifier)`.
    pub async fn fn_dsa_public_key(&self, identifier: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.inner.fn_dsa_public_key(identifier).await
    }

    /// Signs a 32-byte `digest` under `(caller, identifier)` with Falcon-1024 (`DOMAIN_NONE`, `HASH_ID_RAW`).
    ///
    /// Returns both the 1793-byte verifying key and 1280-byte signature in one paid call.
    pub async fn sign_fn_dsa(&self, identifier: &[u8], digest: &[u8; 32]) -> Result<FnDsaSignature, ClientError> {
        self.inner.sign_fn_dsa(identifier, digest).await
    }

    /// Signs the [`signed_message`] deploy digest for `(version, new_hash, previous_hash)` in one paid call.
    pub async fn sign_deploy_message(
        &self,
        identifier: &[u8],
        version: u32,
        new_hash: &[u8; 32],
        previous_hash: Option<&[u8; 32]>,
    ) -> Result<FnDsaSignature, ClientError> {
        self.inner
            .sign_deploy_message(identifier, version, new_hash, previous_hash)
            .await
    }

    /// Validates raw or gzip-compressed `wasm`, signs its updatable deploy message via the remote
    /// signer in a single paid `sign` call, and returns a verified [`BuiltDeploy`].
    pub async fn sign_program(
        &self,
        wasm: &[u8],
        identifier: &[u8],
        version: u32,
        previous_hash: Option<[u8; 32]>,
    ) -> Result<BuiltDeploy, ClientError> {
        self.inner.sign_program(wasm, identifier, version, previous_hash).await
    }
}
