use std::collections::BTreeMap;
use std::sync::Mutex;

use teevm_core::{AttestationKey, Nonce, RunOptions, SignatureScheme, SigningNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::identity::Identity;
#[cfg(feature = "test-overrides")]
use crate::session::Config;
use crate::session::Session;

#[cfg(feature = "test-overrides")]
wit_bindgen::generate!({
    path: "wit-test",
    world: "client",
});

#[cfg(not(feature = "test-overrides"))]
wit_bindgen::generate!({
    path: "wit",
    world: "client",
});

use exports::teevm::client::api::Guest;
use teevm::client::types;

export!(Component);

static SESSION: Mutex<Option<Session>> = Mutex::new(None);

/// Component guest implementation.
pub struct Component;

impl Guest for Component {
    #[cfg(not(feature = "test-overrides"))]
    fn open(identity: types::Identity) -> Result<String, String> {
        let session = Session::mainnet(convert_identity(identity)?).map_err(|error| error.to_string())?;
        let caller = session.caller();
        *SESSION.lock().expect("session lock") = Some(session);
        Ok(caller)
    }

    #[cfg(feature = "test-overrides")]
    fn open(config: types::Config) -> Result<String, String> {
        let session = Session::open(convert_config(config)?).map_err(|error| error.to_string())?;
        let caller = session.caller();
        *SESSION.lock().expect("session lock") = Some(session);
        Ok(caller)
    }

    fn set_pinned_attestation_keys(keys: Vec<Vec<u8>>) -> Result<(), String> {
        let parsed = keys
            .into_iter()
            .map(AttestationKey::from_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let mut session = take_session()?;
        session.set_pinned_attestation_keys(parsed);
        put_session(session);
        Ok(())
    }

    fn use_ic_certificate_attestation() -> Result<(), String> {
        let mut session = take_session()?;
        session.use_ic_certificate_attestation();
        put_session(session);
        Ok(())
    }

    fn pinned_attestation_key() -> Vec<u8> {
        crate::pinned_attestation_key().to_vec()
    }

    async fn attestation_key() -> Result<types::AttestationKeyResult, String> {
        let session = take_session()?;
        let result = session.attestation_key().await.map_err(|error| error.to_string());
        put_session(session);
        let key = result?;
        Ok(types::AttestationKeyResult {
            public_key: key.public_key,
            certificate: key.certificate,
        })
    }

    async fn public_keys(
        vk: Vec<u8>,
        signing_nonce: Vec<u8>,
        schemes: Vec<types::SignatureScheme>,
    ) -> Result<types::PublicKeysResult, String> {
        let schemes = schemes.into_iter().map(convert_scheme).collect::<Vec<_>>();
        let session = take_session()?;
        let result = session
            .public_keys(&vk, &signing_nonce, &schemes)
            .await
            .map_err(|error| error.to_string());
        put_session(session);
        let keys = result?;
        Ok(types::PublicKeysResult {
            keys: scheme_bytes(&keys.keys),
            attestation: keys.attestation,
        })
    }

    async fn prices() -> Result<types::PricesResult, String> {
        let session = take_session()?;
        let result = session.prices().await.map_err(|error| error.to_string());
        put_session(session);
        let prices = result?;
        Ok(types::PricesResult {
            deploy_base: prices.deploy_base,
            deploy_per_byte: prices.deploy_per_byte,
            prepare: prices.prepare,
            public_key: prices.public_key,
            run_base: prices.run_base,
            run_instruction_numerator: prices.run_instruction_numerator,
            run_instruction_denominator: prices.run_instruction_denominator,
        })
    }

    async fn ledger_balance() -> Result<i64, String> {
        let session = take_session()?;
        let result = session.ledger_balance().await.map_err(|error| error.to_string());
        put_session(session);
        result
    }

    async fn prepare(vk: Vec<u8>, nonce: Vec<u8>) -> Result<Vec<u8>, String> {
        let session = take_session()?;
        let result = session.prepare(&vk, &nonce).await.map_err(|error| error.to_string());
        put_session(session);
        result
    }

    async fn deploy(wasm: Vec<u8>, gzip: bool) -> Result<Vec<u8>, String> {
        let session = take_session()?;
        let result = session.deploy(&wasm, gzip).await.map_err(|error| error.to_string());
        put_session(session);
        result
    }

    async fn run(
        vk: Vec<u8>,
        plaintext: Vec<u8>,
        options: Option<types::RunOptions>,
    ) -> Result<types::RunOutput, String> {
        let plaintext = Zeroizing::new(plaintext);
        let options = convert_run_options(options)?;
        let session = take_session()?;
        let result = session
            .run(&vk, &plaintext, options)
            .await
            .map_err(|error| error.to_string());
        put_session(session);
        let output = result?;
        Ok(types::RunOutput {
            committed: output.committed,
            signatures: scheme_bytes(&output.signatures),
            public_keys: scheme_bytes(&output.public_keys),
            attestation: output.attestation,
        })
    }

    fn verify_attestation_key(request: types::VerifyAttestationRequest) -> Result<Vec<u8>, String> {
        crate::verify_attestation(
            &request.public_key,
            &request.certificate,
            &request.canister_id,
            &request.root_key,
            request.now_ns,
        )
        .map_err(|error| error.to_string())
    }

    fn verify_public_keys(request: types::VerifyPublicKeysRequest) -> Result<(), String> {
        crate::verify_keys(
            &request.attestation_key,
            &request.vk,
            &request.signing_nonce,
            &request.canister_id,
            &scheme_map(&request.keys)?,
            &request.attestation,
        )
        .map_err(|error| error.to_string())
    }

    fn verify_run(request: types::VerifyRunRequest) -> Result<(), String> {
        crate::verify_output(
            &request.committed,
            &scheme_map(&request.signatures)?,
            &scheme_map(&request.public_keys)?,
        )
        .map_err(|error| error.to_string())
    }

    fn verify_proof(request: types::VerifyProofRequest) -> Result<(), String> {
        crate::verify_proof(&crate::ProofRequest {
            attestation_key: &request.attestation_key,
            certificate: &request.certificate,
            canister_id: &request.canister_id,
            root_key: &request.root_key,
            now_ns: request.now_ns,
            vk: &request.vk,
            signing_nonce: &request.signing_nonce,
            public_keys: &scheme_map(&request.public_keys)?,
            attestation: &request.attestation,
            committed: &request.committed,
            signatures: &scheme_map(&request.signatures)?,
        })
        .map(drop)
        .map_err(|error| error.to_string())
    }

    fn verify_pinned_proof(request: types::VerifyPinnedProofRequest) -> Result<(), String> {
        let key_slices: Option<Vec<&[u8]>> = request
            .attestation_keys
            .as_ref()
            .map(|keys| keys.iter().map(Vec::as_slice).collect());
        crate::verify_pinned_proof(&crate::PinnedProofRequest {
            canister_id: request.canister_id.as_deref(),
            attestation_keys: key_slices.as_deref(),
            vk: &request.vk,
            signing_nonce: &request.signing_nonce,
            public_keys: &scheme_map(&request.public_keys)?,
            attestation: &request.attestation,
            committed: &request.committed,
            signatures: &scheme_map(&request.signatures)?,
        })
        .map(drop)
        .map_err(|error| error.to_string())
    }
}

fn take_session() -> Result<Session, String> {
    SESSION
        .lock()
        .expect("session lock")
        .take()
        .ok_or_else(|| "session is not open".to_string())
}

fn put_session(session: Session) {
    *SESSION.lock().expect("session lock") = Some(session);
}

fn convert_identity(identity: types::Identity) -> Result<Identity, String> {
    match identity {
        types::Identity::Anonymous => Ok(Identity::anonymous()),
        types::Identity::Ed25519(mut seed) => Ok(Identity::ed25519(seed32(&mut seed, "ed25519")?)),
        types::Identity::Secp256k1(mut secret) => {
            Identity::secp256k1(seed32(&mut secret, "secp256k1")?).map_err(|error| error.to_string())
        }
    }
}

#[cfg(feature = "test-overrides")]
fn convert_config(config: types::Config) -> Result<Config, String> {
    Ok(Config {
        url: config.url,
        canister_id: config.canister_id,
        ledger_id: config.ledger_id,
        identity: convert_identity(config.identity)?,
        root_key: config.root_key,
        attestation_key: config.attestation_key,
    })
}

fn convert_run_options(options: Option<types::RunOptions>) -> Result<RunOptions, String> {
    let Some(options) = options else {
        return Ok(RunOptions::default());
    };
    let nonce = match options.nonce {
        Some(bytes) => Some(Nonce::parse(&bytes).map_err(|error| error.to_string())?),
        None => None,
    };
    let signing_nonce = match options.signing_nonce {
        Some(bytes) if bytes.is_empty() => None,
        Some(bytes) => Some(SigningNonce::parse(&bytes).map_err(|error| error.to_string())?),
        None => None,
    };
    let schemes = match options.schemes {
        Some(list) if list.is_empty() => None,
        Some(list) => Some(list.into_iter().map(convert_scheme).collect()),
        None => None,
    };
    Ok(RunOptions {
        nonce,
        signing_nonce,
        schemes,
        expected_stdout: options.expected_stdout,
    })
}

fn seed32(bytes: &mut Vec<u8>, name: &str) -> Result<[u8; 32], String> {
    let result = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{name} key must be 32 bytes"));
    bytes.zeroize();
    result
}

fn convert_scheme(scheme: types::SignatureScheme) -> SignatureScheme {
    match scheme {
        types::SignatureScheme::EcdsaSecp256k1 => SignatureScheme::Ecdsa_Secp256k1,
        types::SignatureScheme::SchnorrSecp256k1 => SignatureScheme::Schnorr_Secp256k1,
        types::SignatureScheme::Ed25519 => SignatureScheme::Ed25519,
        types::SignatureScheme::FnDsa1024V040 => SignatureScheme::Fn_Dsa_1024_V0_4_0,
    }
}

fn scheme_bytes(map: &BTreeMap<SignatureScheme, Vec<u8>>) -> Vec<types::SchemeBytes> {
    map.iter()
        .map(|(scheme, bytes)| types::SchemeBytes {
            scheme: match scheme {
                SignatureScheme::Ecdsa_Secp256k1 => types::SignatureScheme::EcdsaSecp256k1,
                SignatureScheme::Schnorr_Secp256k1 => types::SignatureScheme::SchnorrSecp256k1,
                SignatureScheme::Ed25519 => types::SignatureScheme::Ed25519,
                SignatureScheme::Fn_Dsa_1024_V0_4_0 => types::SignatureScheme::FnDsa1024V040,
            },
            bytes: bytes.clone(),
        })
        .collect()
}

fn scheme_map(items: &[types::SchemeBytes]) -> Result<BTreeMap<SignatureScheme, Vec<u8>>, String> {
    let mut map = BTreeMap::new();
    for item in items {
        if map.insert(convert_scheme(item.scheme), item.bytes.clone()).is_some() {
            return Err("duplicate scheme".to_string());
        }
    }
    Ok(map)
}
