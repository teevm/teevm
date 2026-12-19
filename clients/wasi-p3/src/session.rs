use std::collections::{BTreeMap, BTreeSet};

use candid::{Principal, encode_args};
use serde_bytes::ByteBuf;
use teevm_core::{
    CERTIFICATE_MAX_AGE, Client, Nonce, Prices, RootKey, RunRequest, RunResult, STDOUT_LIMIT, SignatureScheme,
    SigningNonce, Vk, ecdsa_prehash_is_zero, immutable, verify_attestation_key, verify_stdout,
};

use crate::clock::unix_time_ns;
use crate::error::Error;
use crate::ic::IcHttp;
use crate::identity::Identity;
use crate::offline::root_key;
use crate::rng::OsRng;
use crate::transport::{WasiClock, WasiTransport};

/// Maximum bytes accepted in one `deploy_chunk` call.
pub const DEPLOY_CHUNK: usize = 64 * 1024;

/// Session configuration.
#[derive(Clone)]
pub struct Config {
    /// IC HTTP URL.
    pub url: String,
    /// teeVM canister id.
    pub canister_id: String,
    /// Caller identity.
    pub identity: Identity,
    /// DER root key. Empty selects the mainnet root key.
    pub root_key: Vec<u8>,
}

/// Attestation key and the certificate that bound it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationKey {
    /// Falcon public key.
    pub public_key: Vec<u8>,
    /// IC certificate.
    pub certificate: Vec<u8>,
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
    client: Client<WasiTransport, WasiClock>,
    canister: Principal,
    root_key: RootKey,
    upload: Option<Upload>,
}

struct Upload {
    expected: usize,
    gzip: bool,
    bytes: Vec<u8>,
}

impl Session {
    /// Opens a session.
    pub fn open(config: Config) -> Result<Self, Error> {
        let canister = Principal::from_text(&config.canister_id).map_err(|error| Error::new(error.to_string()))?;
        let root_key = root_key(&config.root_key)?;
        let http = IcHttp::new(config.url, config.identity, root_key.clone());
        let client = Client::new(
            WasiTransport::new(http),
            WasiClock,
            canister,
            Principal::management_canister(),
            root_key.clone(),
        );
        Ok(Self {
            client,
            canister,
            root_key,
            upload: None,
        })
    }

    /// Caller principal text.
    pub fn caller(&self) -> String {
        self.client.caller().to_text()
    }

    /// Fetches the attestation key and verifies that same reply's certificate.
    pub async fn attestation_key(&self) -> Result<AttestationKey, Error> {
        let bytes = self
            .client
            .query_raw(
                self.canister,
                "attestation_key",
                &encode_args(()).map_err(|_| Error::new("candid encode failed"))?,
            )
            .await?;
        let (result,): (teevm_core::AttestationKeyResult,) =
            candid::decode_args(&bytes).map_err(|_| Error::new("candid decode failed"))?;
        let response = result.map_err(|error| Error::new(error.to_string()))?;
        let verified = verify_attestation_key(
            response.public_key.as_slice(),
            response.certificate.as_slice(),
            &self.canister,
            &self.root_key,
            unix_time_ns(),
            CERTIFICATE_MAX_AGE,
        )?;
        Ok(AttestationKey {
            public_key: verified.public_key().to_vec(),
            certificate: response.certificate.into_vec(),
        })
    }

    /// Fetches and verifies scheme public keys.
    pub async fn public_keys(
        &self,
        vk: &[u8],
        signing_nonce: &[u8],
        schemes: &[SignatureScheme],
    ) -> Result<PublicKeys, Error> {
        let vk = Vk::parse(vk)?;
        let signing_nonce = SigningNonce::parse(signing_nonce)?;
        let schemes = scheme_set(schemes)?;
        let verified = self.client.public_keys(&vk, &signing_nonce, &schemes).await?;
        Ok(PublicKeys {
            keys: verified.keys().clone(),
            attestation: verified.attestation().to_vec(),
        })
    }

    /// Reads prices.
    pub async fn prices(&self) -> Result<Prices, Error> {
        Ok(self.client.prices().await?)
    }

    /// Prepares a run and returns the HPKE public key.
    pub async fn prepare(&self, vk: &[u8], nonce: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.client.prepare(&Vk::parse(vk)?, &Nonce::parse(nonce)?).await?)
    }

    /// Starts an immutable deploy upload.
    pub fn deploy_begin(&mut self, wasm_len: u32, gzip: bool) -> Result<(), Error> {
        let expected = usize::try_from(wasm_len).map_err(|_| Error::new("wasm length overflow"))?;
        if expected == 0 || expected > teevm_core::MAX_WASM_BYTES {
            return Err(Error::new("wasm length is out of range"));
        }
        self.upload = Some(Upload {
            expected,
            gzip,
            bytes: Vec::with_capacity(expected),
        });
        Ok(())
    }

    /// Appends one deploy chunk.
    pub fn deploy_chunk(&mut self, chunk: &[u8]) -> Result<(), Error> {
        let upload = self
            .upload
            .as_mut()
            .ok_or_else(|| Error::new("deploy upload is not open"))?;
        if chunk.len() > DEPLOY_CHUNK {
            return Err(Error::new("deploy chunk is too large"));
        }
        if upload.bytes.len().saturating_add(chunk.len()) > upload.expected {
            return Err(Error::new("deploy chunk exceeds the declared length"));
        }
        upload.bytes.extend_from_slice(chunk);
        Ok(())
    }

    /// Finishes the upload and deploys the module.
    pub async fn deploy_finish(&mut self) -> Result<Vec<u8>, Error> {
        let upload = self
            .upload
            .take()
            .ok_or_else(|| Error::new("deploy upload is not open"))?;
        if upload.bytes.len() != upload.expected {
            return Err(Error::new(format!(
                "deploy upload is incomplete: got {}, expected {}",
                upload.bytes.len(),
                upload.expected
            )));
        }
        let built = immutable(&upload.bytes, upload.gzip)?;
        Ok(self.client.deploy(&built).await?.as_bytes().to_vec())
    }

    /// Seals input, runs the guest, and verifies stdout signatures.
    pub async fn run(
        &self,
        vk: &[u8],
        nonce: &[u8],
        signing_nonce: &[u8],
        plaintext: &[u8],
        schemes: &[SignatureScheme],
        expected_stdout: Option<&[u8]>,
    ) -> Result<RunOutput, Error> {
        let vk = Vk::parse(vk)?;
        let nonce = Nonce::parse(nonce)?;
        let signing_nonce = SigningNonce::parse(signing_nonce)?;
        let schemes = scheme_set(schemes)?;
        check_run(&schemes, expected_stdout)?;
        let keys = self.client.public_keys(&vk, &signing_nonce, &schemes).await?;
        let encryption_key = self.client.prepare(&vk, &nonce).await?;
        let encrypted = teevm_core::seal(
            &encryption_key,
            &vk,
            &nonce,
            &self.client.caller(),
            plaintext,
            &mut OsRng,
        )?;
        let request = RunRequest {
            vk: ByteBuf::from(vk.as_bytes().to_vec()),
            nonce: ByteBuf::from(nonce.as_bytes().to_vec()),
            encrypted_input: ByteBuf::from(encrypted),
            schemes: schemes.clone(),
            signing_nonce: ByteBuf::from(signing_nonce.as_bytes().to_vec()),
            committed: expected_stdout.map(|bytes| ByteBuf::from(bytes.to_vec())),
        };
        let bytes = self
            .client
            .update_raw(
                self.canister,
                "run",
                &encode_args((request,)).map_err(|_| Error::new("candid encode failed"))?,
            )
            .await?;
        let (result,): (RunResult,) = candid::decode_args(&bytes).map_err(|_| Error::new("candid decode failed"))?;
        let response = result.map_err(|error| Error::new(error.to_string()))?;
        if let Some(expected) = expected_stdout
            && response.committed.as_slice() != expected
        {
            return Err(Error::new("stdout did not match the expected bytes"));
        }
        let mut signatures = BTreeMap::new();
        for scheme in &schemes {
            let signature = response
                .signatures
                .get(scheme)
                .ok_or_else(|| Error::new(format!("{scheme} signature missing")))?;
            let public_key = keys
                .keys()
                .get(scheme)
                .ok_or_else(|| Error::new(format!("{scheme} public key missing")))?;
            if !verify_stdout(*scheme, public_key, response.committed.as_slice(), signature) {
                return Err(Error::new(format!("{scheme} signature did not verify")));
            }
            signatures.insert(*scheme, signature.to_vec());
        }
        Ok(RunOutput {
            committed: response.committed.into_vec(),
            signatures,
            public_keys: keys.keys().clone(),
            attestation: keys.attestation().to_vec(),
        })
    }
}

fn check_run(schemes: &BTreeSet<SignatureScheme>, expected_stdout: Option<&[u8]>) -> Result<(), Error> {
    if let Some(expected) = expected_stdout
        && expected.len() > STDOUT_LIMIT
    {
        return Err(Error::new(format!(
            "expected stdout is {} bytes; the limit is {STDOUT_LIMIT}",
            expected.len()
        )));
    }
    if schemes.contains(&SignatureScheme::Ecdsa_Secp256k1) {
        let Some(expected) = expected_stdout else {
            return Err(Error::new("ecdsa-secp256k1 requires expected stdout"));
        };
        if expected.len() != 32 {
            return Err(Error::new("ecdsa expected stdout must be 32 bytes"));
        }
        if ecdsa_prehash_is_zero(expected) {
            return Err(Error::new("ecdsa expected stdout must not be zero"));
        }
    }
    Ok(())
}

fn scheme_set(schemes: &[SignatureScheme]) -> Result<BTreeSet<SignatureScheme>, Error> {
    if schemes.is_empty() {
        return Err(Error::new("schemes must not be empty"));
    }
    Ok(schemes.iter().copied().collect())
}
