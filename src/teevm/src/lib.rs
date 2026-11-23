//! teeVM canister: deploys WASI guest programs, runs them on private input, and signs their
//! stdout under a key bound to the exact Wasm module.

pub mod api;
pub mod envelope;
mod guest;
mod secrets;
pub mod signing;
mod store;
mod vetkd;

use std::{cell::RefCell, rc::Rc, time::Duration};

// getrandom backend that always fails: replicated execution must never read OS randomness.
#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

use ic_cdk::{init, post_upgrade, update};
use serde_bytes::ByteBuf;

use crate::{
    api::{
        DeployRequest, DeployResult, Error, InitArgs, PrepareError, PrepareRequest, PrepareResponse, PrepareResult,
        RunRequest, RunResponse, RunResult, SignatureAlgorithm,
    },
    guest::{GuestError, GuestInput},
    secrets::DecryptionKey,
    store::{Config, DeployedModule, ModuleV0, SealedSigningKey, SigningKeys, Vk},
};

/// The module VK: BLAKE3 of the Wasm bytes.
pub fn module_hash(wasm: &[u8]) -> Vk {
    *blake3::hash(wasm).as_bytes()
}

enum DecryptionKeyState {
    Missing,
    Fetching,
    Ready(Rc<DecryptionKey>),
}

thread_local! {
    static DECRYPTION_KEY: RefCell<DecryptionKeyState> = const { RefCell::new(DecryptionKeyState::Missing) };
}

/// Resets an interrupted fetch so a later call can retry.
struct FetchGuard;

impl Drop for FetchGuard {
    fn drop(&mut self) {
        DECRYPTION_KEY.with_borrow_mut(|state| {
            if matches!(state, DecryptionKeyState::Fetching) {
                *state = DecryptionKeyState::Missing;
            }
        });
    }
}

async fn decryption_key() -> Result<Rc<DecryptionKey>, Error> {
    let ready = DECRYPTION_KEY.with_borrow_mut(|state| match state {
        DecryptionKeyState::Ready(key) => Some(Ok(key.clone())),
        DecryptionKeyState::Fetching => Some(Err(Error::NotReady)),
        DecryptionKeyState::Missing => {
            *state = DecryptionKeyState::Fetching;
            None
        }
    });
    if let Some(ready) = ready {
        return ready;
    }

    let _guard = FetchGuard;
    let key_name = store::config().vetkd_key_name;
    let vetkey = vetkd::derive_vetkey(&key_name, vetkd::DECRYPTION_KEY_CONTEXT, vetkd::DECRYPTION_KEY_INPUT)
        .await
        .map_err(Error::KeyDerivationFailed)?;
    let key = Rc::new(DecryptionKey::from_vetkey(&vetkey));
    DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Ready(key.clone()));
    Ok(key)
}

/// Fetches the decryption key right after install or upgrade; calls before it lands retry it.
fn schedule_decryption_key_fetch() {
    ic_cdk_timers::set_timer(Duration::ZERO, async {
        match decryption_key().await {
            // `NotReady`: a call that arrived first is already fetching it.
            Ok(_) | Err(Error::NotReady) => {}
            Err(error) => ic_cdk::println!("teevm: fetching the decryption key failed: {error:?}"),
        }
    });
}

#[init]
fn init(args: InitArgs) {
    if args.vetkd_key_name.is_empty() {
        ic_cdk::trap("vetkd_key_name must not be empty");
    }
    store::set_config(Config {
        vetkd_key_name: args.vetkd_key_name,
    });
    schedule_decryption_key_fetch();
}

#[post_upgrade]
fn post_upgrade(args: Option<InitArgs>) {
    let config = store::config();
    if let Some(args) = args
        && args.vetkd_key_name != config.vetkd_key_name
    {
        ic_cdk::trap(format!(
            "vetkd_key_name is fixed at install (`{}`); changing it would orphan every sealed signing key",
            config.vetkd_key_name
        ));
    }
    schedule_decryption_key_fetch();
}

fn parse_bytes32(field: &str, bytes: &ByteBuf) -> Result<[u8; 32], Error> {
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidArgument(format!("{field} must be 32 bytes, got {}", bytes.len())))
}

#[update]
fn deploy(request: DeployRequest) -> DeployResult {
    let wasm = request.wasm_module.into_vec();
    guest::validate(&wasm).map_err(Error::InvalidModule)?;
    let vk = module_hash(&wasm);
    store::insert_module_if_absent(
        vk,
        DeployedModule::V0(ModuleV0 {
            wasm,
            signing_keys: SigningKeys::default(),
        }),
    );
    Ok(ByteBuf::from(vk.to_vec()))
}

#[update]
async fn prepare(request: PrepareRequest) -> PrepareResult {
    let without_key = |error| PrepareError {
        error,
        encryption_key: None,
    };
    let vk = parse_bytes32("vk", &request.vk).map_err(without_key)?;
    let nonce = parse_bytes32("nonce", &request.nonce).map_err(without_key)?;
    let key = decryption_key().await.map_err(without_key)?;

    let encryption_key = ByteBuf::from(key.input_encryption_key(&vk, &nonce));
    if store::contains_module(&vk) {
        Ok(PrepareResponse { encryption_key })
    } else {
        Err(PrepareError {
            error: Error::ModuleNotFound,
            encryption_key: Some(encryption_key),
        })
    }
}

#[update]
async fn run(request: RunRequest) -> RunResult {
    let vk = parse_bytes32("vk", &request.vk)?;
    let nonce = parse_bytes32("nonce", &request.nonce)?;
    let expected_output = request
        .public_input
        .as_deref()
        .map(hex::decode)
        .transpose()
        .map_err(|_| Error::InvalidArgument("public_input must be hex".to_string()))?;
    let key = decryption_key().await?;

    let DeployedModule::V0(module) = store::get_module(&vk).ok_or(Error::ModuleNotFound)?;
    let private_input = key
        .open_input(&vk, &nonce, &request.encrypted_input)
        .ok_or(Error::DecryptionFailed)?;
    let random_seed = key.guest_random_seed(&vk, &nonce, &private_input, request.public_input.as_deref());
    let committed = guest::run(
        &module.wasm,
        GuestInput {
            stdin: private_input.to_vec(),
            argument: request.public_input,
            random_seed,
            now_ns: ic_cdk::api::time(),
        },
    )
    .map_err(|error| match error {
        GuestError::OutputTooLarge => Error::OutputTooLarge,
        GuestError::Invalid(reason) => Error::InvalidModule(reason),
        GuestError::Exit(code) => Error::GuestFailed(format!("exited with status {code}")),
        GuestError::OutOfFuel => Error::GuestFailed("ran out of fuel".to_string()),
        GuestError::Trap(reason) => Error::GuestFailed(reason),
    })?;
    if expected_output.is_some_and(|expected| expected != committed) {
        return Err(Error::PublicInputMismatch);
    }

    let algorithm = request.algorithm;
    let (public_key, secret_key) = match module.signing_keys.get(algorithm) {
        Some(stored) => {
            let path = signing::derivation_path(&vk, algorithm);
            let secret = key.unseal(&path, &stored.sealed_secret).ok_or_else(|| {
                Error::KeyDerivationFailed(format!("stored {} key does not unseal", algorithm.path_segment()))
            })?;
            (stored.public_key.clone(), secret)
        }
        None => derive_signing_key(&key, &vk, algorithm).await?,
    };
    let signature = signing::sign(algorithm, &secret_key, &committed).map_err(Error::KeyDerivationFailed)?;

    Ok(RunResponse {
        committed: ByteBuf::from(committed),
        signature: ByteBuf::from(signature),
        public_key: ByteBuf::from(public_key),
    })
}

/// Derives the module's key for `algorithm` from its vetKey and persists it sealed.
async fn derive_signing_key(
    key: &DecryptionKey,
    vk: &Vk,
    algorithm: SignatureAlgorithm,
) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>), Error> {
    let path = signing::derivation_path(vk, algorithm);
    let key_name = store::config().vetkd_key_name;
    let vetkey = vetkd::derive_vetkey(&key_name, vetkd::SIGNING_KEY_CONTEXT, path.as_bytes())
        .await
        .map_err(Error::KeyDerivationFailed)?;
    let pair = signing::derive(algorithm, &signing::seed_from_vetkey(&vetkey));
    store::insert_signing_key_if_absent(
        vk,
        algorithm,
        SealedSigningKey {
            public_key: pair.public_key.clone(),
            sealed_secret: key.seal(&path, &pair.secret_key),
        },
    );
    Ok((pair.public_key, pair.secret_key))
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_hash_is_blake3() {
        assert_eq!(
            hex::encode(module_hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(module_hash(b"\0asm"), *blake3::hash(b"\0asm").as_bytes());
    }

    #[test]
    fn candid_interface_matches_did_file() {
        use candid_parser::utils::{CandidSource, service_equal};

        let committed = include_str!("../teevm.did");
        service_equal(CandidSource::Text(committed), CandidSource::Text(&__export_service()))
            .expect("teevm.did is out of date; regenerate it with candid-extractor");
    }
}
