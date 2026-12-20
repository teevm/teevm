#![warn(missing_docs)]
//! Native teeVM client backed by `ic-agent`.
//!
//! [`TeevmClient`] wraps the `teevm-core` client with HTTP transport, PEM and
//! raw-key identities, and the mainnet canister ids. Offline checks and Candid
//! types are re-exported from `teevm-core`.
//!
//! Use this crate from a native Rust program. Use `teevm-core` when you need a
//! custom transport, a `wasm32` build, or only the offline checks. See
//! `README.md` in this crate for deploy, sealed-run, and verification examples.
//!
//! # Trust
//!
//! A verified result rests on three keys.
//!
//! 1. The IC root key. [`TeevmClient::mainnet`] pins [`RootKey::mainnet`].
//! 2. The IC subnet certificate. [`TeevmClient::attestation_key`] checks that
//!    certificate under the root key.
//! 3. The teeVM attestation key. That key signs `public_keys` replies.
//!    [`TeevmClient::run`] then checks stdout signatures under the attested
//!    scheme keys.
//!
//! [`TeevmClient::prices`] and [`TeevmClient::module_metadata`] are uncertified
//! queries. Confidentiality of the private input also needs a confidential ICP
//! subnet.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core::convert::Infallible;

use ic_agent::identity::{BasicIdentity, Secp256k1Identity};
use ic_agent::{Agent, Identity};
use k256::SecretKey;
use rand_core::{TryCryptoRng, TryRng};
use teevm_core::{Client, Clock, Transport, TransportError};
use zeroize::Zeroize;

pub use teevm_core::{
    ATTESTATION_KEY_LEN, ArgumentError, AttestationKey, AttestationKeyResponse, AttestationKeyResult,
    AttestationPolicy, BuiltDeploy, CERTIFICATE_MAX_AGE, ClientError, Error as CanisterError, IdBytes,
    MAINNET_ATTESTATION_KEY, MAINNET_ROOT_KEY, MAINNET_TEEVM, MAINNET_TEEVM_PRINCIPAL, ModuleMetadata, Nonce,
    PINNED_ATTESTATION_KEY, PinnedProof, PinnedRun, Prices, Principal, Proof, RootKey, RunOptions, STDOUT_LIMIT,
    SignatureScheme, SigningNonce, VerificationFailure, VerifiedAttestationKey, VerifiedPublicKeys, VerifiedRun, Vk,
    attestation_key_hash, check_expected_stdout, immutable, mainnet_teevm, module_hash, signed_message,
    updatable_first, updatable_replace, updatable_vk, verify_attestation_key, verify_pinned_proof, verify_proof,
    verify_proof_with_attestation_key, verify_public_keys, verify_public_keys_any, verify_stdout,
};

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

/// Clock that reads [`SystemTime`].
#[derive(Clone, Copy, Debug, Default)]
struct SystemClock;

impl Clock for SystemClock {
    fn unix_time_ns(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    }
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
}

/// Native teeVM client.
///
/// Paid methods need a non-anonymous identity with a ledger credit account.
pub struct TeevmClient {
    inner: Client<AgentTransport, SystemClock>,
}

impl TeevmClient {
    /// Mainnet canister ids, `https://ic0.app`, the mainnet IC root key, and the
    /// pinned mainnet Falcon-1024 attestation key.
    ///
    /// `public_keys` and `run` verify directly against [`AttestationKey::pinned`]
    /// without a cold-start `attestation_key` query, rejecting any unexpected key swap.
    /// Call [`Self::with_pinned_attestation_keys`] for key rotation or
    /// [`Self::with_ic_certificate_attestation`] to opt into IC-certificate fetching.
    pub fn mainnet(identity: Arc<dyn Identity>) -> Result<Self, ClientError> {
        Ok(Self::connect(
            MAINNET_URL,
            mainnet_teevm(),
            principal(MAINNET_LEDGER),
            RootKey::mainnet(),
            identity,
        )?
        .with_pinned_attestation_key(AttestationKey::pinned()))
    }

    /// Client for `url`, `teevm`, `ledger`, `root_key`, and a verified pinned `attestation_key`.
    ///
    /// Available only with the `test-overrides` feature. Production builds
    /// talk to mainnet. Custom and PocketIC clients verify `public_keys` directly
    /// against `attestation_key` without calling `attestation_key()` at runtime.
    #[cfg(feature = "test-overrides")]
    pub fn custom(
        url: &str,
        teevm: Principal,
        ledger: Principal,
        root_key: RootKey,
        attestation_key: AttestationKey,
        identity: Arc<dyn Identity>,
    ) -> Result<Self, ClientError> {
        Ok(Self::connect(url, teevm, ledger, root_key, identity)?.with_pinned_attestation_key(attestation_key))
    }

    fn connect(
        url: &str,
        teevm: Principal,
        ledger: Principal,
        root_key: RootKey,
        identity: Arc<dyn Identity>,
    ) -> Result<Self, ClientError> {
        url::Url::parse(url).map_err(|error| ClientError::Transport(error.to_string()))?;
        let agent = Agent::builder()
            .with_url(url)
            .with_arc_identity(identity)
            .build()
            .map_err(|error| ClientError::Transport(error.to_string()))?;
        agent.set_root_key(root_key.as_bytes().to_vec());
        let caller = agent.get_principal().map_err(ClientError::Transport)?;
        Ok(Self {
            inner: Client::new(AgentTransport { agent, caller }, SystemClock, teevm, ledger, root_key),
        })
    }

    /// Verifies `public_keys` directly against `key` without querying `attestation_key`.
    pub fn with_pinned_attestation_key(mut self, key: AttestationKey) -> Self {
        self.inner = self.inner.with_pinned_attestation_key(key);
        self
    }

    /// Verifies `public_keys` directly against any key in `keys` without querying `attestation_key`.
    pub fn with_pinned_attestation_keys(mut self, keys: impl IntoIterator<Item = AttestationKey>) -> Self {
        self.inner = self.inner.with_pinned_attestation_keys(keys);
        self
    }

    /// Opts into fetching `attestation_key` and verifying its IC certificate under the IC root key.
    pub fn with_ic_certificate_attestation(mut self) -> Self {
        self.inner = self.inner.with_ic_certificate_attestation();
        self
    }

    /// Active attestation verification policy for this client.
    pub fn attestation_policy(&self) -> &AttestationPolicy {
        self.inner.attestation_policy()
    }

    /// Replaces the certificate age limit. The unit is nanoseconds.
    pub fn with_certificate_max_age(mut self, max_age_ns: u128) -> Self {
        self.inner = self.inner.with_certificate_max_age(max_age_ns);
        self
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

    /// Uncertified `module_metadata` query.
    pub async fn module_metadata(&self, vk: impl teevm_core::IdBytes) -> Result<ModuleMetadata, ClientError> {
        self.inner.module_metadata(vk).await
    }

    /// Fetches the canister attestation key and checks its IC certificate.
    pub async fn attestation_key(&self) -> Result<VerifiedAttestationKey, ClientError> {
        self.inner.attestation_key().await
    }

    /// Fetches scheme public keys and checks the Falcon attestation.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_client_pins_attestation_key_by_default() {
        let client = TeevmClient::mainnet(identity_ed25519([7u8; 32])).unwrap();
        assert_eq!(
            client.attestation_policy(),
            &AttestationPolicy::Pinned(vec![AttestationKey::pinned()])
        );
        let opted_in = client.with_ic_certificate_attestation();
        assert_eq!(opted_in.attestation_policy(), &AttestationPolicy::IcCertificate);
    }

    #[cfg(feature = "test-overrides")]
    #[test]
    fn custom_client_pins_supplied_attestation_key() {
        let pin = AttestationKey::mainnet();
        let client = TeevmClient::custom(
            "http://127.0.0.1:8000",
            Principal::from_slice(&[1]),
            Principal::from_slice(&[2]),
            RootKey::mainnet(),
            pin.clone(),
            identity_ed25519([8u8; 32]),
        )
        .unwrap();
        assert_eq!(client.attestation_policy(), &AttestationPolicy::Pinned(vec![pin]));
    }
}
