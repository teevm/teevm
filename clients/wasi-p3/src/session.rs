use std::collections::{BTreeMap, BTreeSet};

use candid::Principal;
use teevm_core::{BuiltDeploy, FnDsaSignature, Nonce, Prices, RootKey, RunOptions, SignatureScheme, SigningNonce, Vk};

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
/// Mainnet remote signer canister id.
pub const MAINNET_SIGNER: &str = teevm_core::MAINNET_SIGNER;

/// Session configuration for PocketIC or a custom canister. Production sessions use [`Session::mainnet`].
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
    /// Opens a mainnet session verified against this build's compile-time
    /// [`teevm_core::PINNED_ATTESTATION_KEY`].
    pub fn mainnet(identity: Identity) -> Result<Self, Error> {
        Self::connect(
            MAINNET_URL.to_string(),
            MAINNET_TEEVM,
            MAINNET_LEDGER,
            identity,
            RootKey::mainnet(),
        )
    }

    /// Opens a session for PocketIC or another network.
    ///
    /// Attestation verification uses this build's compile-time
    /// [`teevm_core::PINNED_ATTESTATION_KEY`] (set via `TEEVM_ATTESTATION_KEY`
    /// when building with `test-overrides`).
    #[cfg(feature = "test-overrides")]
    pub fn open(config: Config) -> Result<Self, Error> {
        let root_key = root_key(&config.root_key)?;
        Self::connect(
            config.url,
            &config.canister_id,
            &config.ledger_id,
            config.identity,
            root_key,
        )
    }

    fn connect(
        url: String,
        canister_id: &str,
        ledger_id: &str,
        identity: Identity,
        root_key: RootKey,
    ) -> Result<Self, Error> {
        let canister = Principal::from_text(canister_id).map_err(|error| Error::new(error.to_string()))?;
        let ledger = Principal::from_text(ledger_id).map_err(|error| Error::new(error.to_string()))?;
        let http = IcHttp::new(url, identity, root_key);
        let client = teevm_core::Client::new(WasiTransport::new(http), canister, ledger);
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

/// Remote signer session configuration for PocketIC or a custom canister.
#[cfg(feature = "test-overrides")]
#[derive(Clone)]
pub struct SignerConfig {
    /// IC HTTP URL.
    pub url: String,
    /// Remote signer canister id.
    pub signer_id: String,
    /// Caller identity.
    pub identity: Identity,
    /// DER root key.
    pub root_key: Vec<u8>,
}

/// One open remote signer client session.
pub struct SignerSession {
    client: teevm_core::SignerClient<WasiTransport>,
}

impl SignerSession {
    /// Opens a mainnet remote signer session (`7rqb7-fqaaa-aaaay-aafsa-cai`).
    pub fn mainnet(identity: Identity) -> Result<Self, Error> {
        Self::connect(MAINNET_URL.to_string(), MAINNET_SIGNER, identity, RootKey::mainnet())
    }

    /// Opens a remote signer session for PocketIC or another network.
    #[cfg(feature = "test-overrides")]
    pub fn open(config: SignerConfig) -> Result<Self, Error> {
        let root_key = root_key(&config.root_key)?;
        Self::connect(config.url, &config.signer_id, config.identity, root_key)
    }

    fn connect(url: String, signer_id: &str, identity: Identity, root_key: RootKey) -> Result<Self, Error> {
        let signer = Principal::from_text(signer_id).map_err(|error| Error::new(error.to_string()))?;
        let http = IcHttp::new(url, identity, root_key);
        let client = teevm_core::SignerClient::new(WasiTransport::new(http), signer);
        Ok(Self { client })
    }

    /// Caller principal text.
    pub fn caller(&self) -> String {
        self.client.caller().to_text()
    }

    /// Fetches the 1793-byte Falcon-1024 verifying key for `(caller, identifier)`.
    pub async fn fn_dsa_public_key(&self, identifier: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.client.fn_dsa_public_key(identifier).await?)
    }

    /// Signs a 32-byte `digest` under `(caller, identifier)` with Falcon-1024.
    pub async fn sign_fn_dsa(&self, identifier: &[u8], digest: &[u8; 32]) -> Result<FnDsaSignature, Error> {
        Ok(self.client.sign_fn_dsa(identifier, digest).await?)
    }

    /// Validates `wasm`, signs its updatable deploy message in one paid call, and returns a verified [`BuiltDeploy`].
    pub async fn sign_updatable_deploy(
        &self,
        wasm: &[u8],
        identifier: &[u8],
        version: u32,
        previous_hash: Option<[u8; 32]>,
    ) -> Result<BuiltDeploy, Error> {
        Ok(self
            .client
            .sign_updatable_deploy(wasm, identifier, version, previous_hash)
            .await?)
    }
}
