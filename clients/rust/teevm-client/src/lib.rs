use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core::convert::Infallible;

use candid::Principal;
use ic_agent::identity::{BasicIdentity, Secp256k1Identity};
use ic_agent::{Agent, Identity};
use k256::SecretKey;
use rand_core::{TryCryptoRng, TryRng};
use teevm_core::{Client, Clock, Transport, TransportError};
use zeroize::Zeroize;

pub use teevm_core::{
    ArgumentError, AttestationKeyResponse, AttestationKeyResult, BuiltDeploy, CERTIFICATE_MAX_AGE, ClientError,
    Error as CanisterError, MAINNET_ROOT_KEY, ModuleMetadata, Nonce, Prices, RootKey, RunInput, STDOUT_LIMIT,
    SignatureScheme, SigningNonce, VerificationFailure, VerifiedAttestationKey, VerifiedPublicKeys, VerifiedRun, Vk,
    attestation_key_hash, immutable, module_hash, signed_message, updatable_first, updatable_replace, updatable_vk,
    verify_attestation_key, verify_public_keys, verify_stdout,
};

pub const MAINNET_URL: &str = "https://ic0.app";
pub const MAINNET_TEEVM: &str = "tacke-5iaaa-aaaay-aae4q-cai";
pub const MAINNET_LEDGER: &str = "thdmq-qqaaa-aaaay-aae4a-cai";

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("PEM is not an Ed25519 private key")]
    Pem(String),
    #[error("secp256k1 private key is invalid")]
    Secp256k1,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_time_ns(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    }
}

/// Ed25519 PKCS#8 PEM, the same encoding `dfx` writes.
pub fn identity_from_pem(pem: &[u8]) -> Result<Arc<dyn Identity>, IdentityError> {
    BasicIdentity::from_pem(pem)
        .map(|identity| Arc::new(identity) as Arc<dyn Identity>)
        .map_err(|error| IdentityError::Pem(error.to_string()))
}

/// Ed25519 seed, RFC 8032.
pub fn identity_ed25519(mut secret: [u8; 32]) -> Arc<dyn Identity> {
    let identity = BasicIdentity::from_raw_key(&secret);
    secret.zeroize();
    Arc::new(identity)
}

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

pub struct TeevmClient<C: Clock = SystemClock> {
    inner: Client<AgentTransport, C>,
}

impl TeevmClient<SystemClock> {
    /// Mainnet canister ids, `https://ic0.app`, and the mainnet IC root key.
    pub fn mainnet(identity: Arc<dyn Identity>) -> Result<Self, ClientError> {
        Self::custom(
            MAINNET_URL,
            principal(MAINNET_TEEVM),
            principal(MAINNET_LEDGER),
            RootKey::mainnet(),
            identity,
        )
    }

    pub fn custom(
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
}

impl<C: Clock> TeevmClient<C> {
    pub fn with_clock<C2: Clock>(self, clock: C2) -> TeevmClient<C2> {
        TeevmClient {
            inner: self.inner.map_clock(clock),
        }
    }

    pub fn caller(&self) -> Principal {
        self.inner.caller()
    }

    pub async fn query(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.inner.query_raw(canister, method, args).await
    }

    pub async fn update(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.inner.update_raw(canister, method, args).await
    }

    pub async fn prices(&self) -> Result<Prices, ClientError> {
        self.inner.prices().await
    }

    pub async fn ledger_balance(&self) -> Result<i64, ClientError> {
        self.inner.ledger_balance().await
    }

    pub async fn module_metadata(&self, vk: &Vk) -> Result<ModuleMetadata, ClientError> {
        self.inner.module_metadata(vk).await
    }

    pub async fn attestation_key(&self) -> Result<VerifiedAttestationKey, ClientError> {
        self.inner.attestation_key().await
    }

    pub async fn public_keys(
        &self,
        vk: &Vk,
        signing_nonce: &SigningNonce,
        schemes: &std::collections::BTreeSet<SignatureScheme>,
    ) -> Result<VerifiedPublicKeys, ClientError> {
        self.inner.public_keys(vk, signing_nonce, schemes).await
    }

    pub async fn prepare(&self, vk: &Vk, nonce: &Nonce) -> Result<Vec<u8>, ClientError> {
        self.inner.prepare(vk, nonce).await
    }

    pub async fn deploy(&self, built: &BuiltDeploy) -> Result<Vk, ClientError> {
        self.inner.deploy(built).await
    }

    pub async fn run(&self, input: &RunInput) -> Result<VerifiedRun, ClientError> {
        let mut probe = [0u8; 1];
        getrandom::fill(&mut probe).map_err(|error| ClientError::Transport(error.to_string()))?;
        probe.zeroize();
        self.inner.run(input, &mut OsRng).await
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
