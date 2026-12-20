use std::collections::{BTreeMap, BTreeSet};

use candid::Principal;
use teevm_core::{AttestationKey, Nonce, Prices, RootKey, RunOptions, SignatureScheme, SigningNonce, Vk};

use crate::error::Error;
use crate::ic::IcHttp;
use crate::identity::Identity;
#[cfg(feature = "test-overrides")]
use crate::offline::root_key;
use crate::rng::OsRng;
use crate::transport::WasiTransport;

/// Mainnet HTTP endpoint.
pub const MAINNET_URL: &str = "https://ic0.app";
/// Mainnet teeVM canister id.
pub const MAINNET_TEEVM: &str = teevm_core::MAINNET_TEEVM;
/// Mainnet credit-ledger canister id.
pub const MAINNET_LEDGER: &str = "thdmq-qqaaa-aaaay-aae4a-cai";

/// Session configuration for PocketIC. Production sessions use [`Session::mainnet`].
#[cfg(feature = "test-overrides")]
#[derive(Clone)]
pub struct Config {
    /// IC HTTP URL.
    pub url: String,
    /// teeVM canister id.
    pub canister_id: String,
    /// Credit ledger canister id.
    pub ledger_id: String,
    /// Caller identity.
    pub identity: Identity,
    /// DER root key.
    pub root_key: Vec<u8>,
    /// Verified 1793-byte Falcon-1024 attestation key pinned by the test harness.
    pub attestation_key: Vec<u8>,
}

/// Attested scheme public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeys {
    /// Keys by scheme.
    pub keys: BTreeMap<SignatureScheme, Vec<u8>>,
    /// Falcon attestation.
    pub attestation: Vec<u8>,
}

/// Verified run output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutput {
    /// Stdout.
    pub committed: Vec<u8>,
    /// Signatures over stdout.
    pub signatures: BTreeMap<SignatureScheme, Vec<u8>>,
    /// Attested public keys.
    pub public_keys: BTreeMap<SignatureScheme, Vec<u8>>,
    /// Falcon attestation of the public keys.
    pub attestation: Vec<u8>,
}

/// One open client session.
pub struct Session {
    client: teevm_core::Client<WasiTransport>,
}

impl Session {
    /// Opens a mainnet session pinned to [`AttestationKey::pinned`].
    ///
    /// `public_keys` and `run` verify directly against the pinned key without calling
    /// `attestation_key()` at runtime, rejecting any unexpected key swap.
    pub fn mainnet(identity: Identity) -> Result<Self, Error> {
        Self::connect(
            MAINNET_URL.to_string(),
            MAINNET_TEEVM,
            MAINNET_LEDGER,
            identity,
            RootKey::mainnet(),
            AttestationKey::pinned(),
        )
    }

    /// Opens a session for PocketIC or another network pinned to `config.attestation_key`.
    ///
    /// Custom and PocketIC sessions verify `public_keys` directly against the
    /// verified attestation key pinned during setup without calling `attestation_key()`
    /// at runtime.
    #[cfg(feature = "test-overrides")]
    pub fn open(config: Config) -> Result<Self, Error> {
        let root_key = root_key(&config.root_key)?;
        let attestation_key = AttestationKey::from_bytes(config.attestation_key)?;
        Self::connect(
            config.url,
            &config.canister_id,
            &config.ledger_id,
            config.identity,
            root_key,
            attestation_key,
        )
    }

    /// Verifies `public_keys` directly against `keys`.
    pub fn with_pinned_attestation_keys(mut self, keys: Vec<AttestationKey>) -> Self {
        self.set_pinned_attestation_keys(keys);
        self
    }

    /// Replaces the session's pinned attestation keys in place.
    pub fn set_pinned_attestation_keys(&mut self, keys: Vec<AttestationKey>) {
        self.client.set_pinned_attestation_keys(keys);
    }

    fn connect(
        url: String,
        canister_id: &str,
        ledger_id: &str,
        identity: Identity,
        root_key: RootKey,
        attestation_key: AttestationKey,
    ) -> Result<Self, Error> {
        let canister = Principal::from_text(canister_id).map_err(|error| Error::new(error.to_string()))?;
        let ledger = Principal::from_text(ledger_id).map_err(|error| Error::new(error.to_string()))?;
        let http = IcHttp::new(url, identity, root_key);
        let client = teevm_core::Client::new(WasiTransport::new(http), canister, ledger)
            .with_pinned_attestation_key(attestation_key);
        Ok(Self { client })
    }

    /// Caller principal text.
    pub fn caller(&self) -> String {
        self.client.caller().to_text()
    }

    /// Fetches and verifies scheme public keys.
    pub async fn public_keys(
        &self,
        vk: &[u8],
        signing_nonce: &[u8],
        schemes: &[SignatureScheme],
    ) -> Result<PublicKeys, Error> {
        let vk = Vk::parse(vk)?;
        let signing_nonce = if signing_nonce.is_empty() {
            SigningNonce::zeros()
        } else {
            SigningNonce::parse(signing_nonce)?
        };
        let schemes = scheme_set(schemes)?;
        let verified = self.client.public_keys(vk, signing_nonce, &schemes).await?;
        Ok(PublicKeys {
            keys: verified.keys().clone(),
            attestation: verified.attestation().to_vec(),
        })
    }

    /// Reads prices.
    pub async fn prices(&self) -> Result<Prices, Error> {
        Ok(self.client.prices().await?)
    }

    /// Caller's ledger balance in microcents.
    pub async fn ledger_balance(&self) -> Result<i64, Error> {
        Ok(self.client.ledger_balance().await?)
    }

    /// Prepares a run and returns the HPKE public key.
    pub async fn prepare(&self, vk: &[u8], nonce: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.client.prepare(Vk::parse(vk)?, Nonce::parse(nonce)?).await?)
    }

    /// Deploys an immutable module and returns the VK.
    pub async fn deploy(&self, wasm: &[u8], gzip: bool) -> Result<Vec<u8>, Error> {
        let vk = if gzip {
            self.client.deploy_gzip(wasm).await?
        } else {
            self.client.deploy(wasm).await?
        };
        Ok(vk.as_bytes().to_vec())
    }

    /// Seals input, runs the guest, and verifies stdout signatures.
    pub async fn run(&self, vk: &[u8], plaintext: &[u8], options: RunOptions) -> Result<RunOutput, Error> {
        let verified = self.client.run_with(vk, plaintext, options, &mut OsRng).await?;
        Ok(RunOutput {
            committed: verified.committed().to_vec(),
            signatures: verified.signatures().clone(),
            public_keys: verified.public_keys().clone(),
            attestation: verified.attestation().to_vec(),
        })
    }
}

fn scheme_set(schemes: &[SignatureScheme]) -> Result<BTreeSet<SignatureScheme>, Error> {
    if schemes.is_empty() {
        return Ok(SignatureScheme::default_set());
    }
    Ok(schemes.iter().copied().collect())
}
