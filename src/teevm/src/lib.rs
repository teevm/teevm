//! teeVM canister: deploys WASI guest programs, runs them on private input, and signs their
//! stdout under keys bound to the exact Wasm module.

pub mod api;
mod billing;
pub mod envelope;
mod guest;
mod secrets;
pub mod signing;
mod store;
mod vetkd;

pub use guest::GUEST_FUEL;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};

// getrandom backend that always fails: replicated execution must never read OS randomness.
#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

use ic_cdk::{init, post_upgrade, query, update};
use serde_bytes::ByteBuf;
use zeroize::Zeroizing;

use crate::{
    api::{
        DeployRequest, DeployResponse, DeployResult, Error, InitArgs, PRICES, PrepareError, PrepareRequest,
        PrepareResponse, PrepareResult, Prices, PublicKey, PublicKeyRequest, PublicKeyResult, RunRequest, RunResponse,
        RunResult, SignatureAlgorithm,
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
    /// Set while an upgrade is still filling signing-key slots an older canister left empty or
    /// sealed under an earlier at-rest key.
    static SIGNING_KEYS_PENDING: Cell<bool> = const { Cell::new(false) };
    static SIGNING_KEY_BACKFILL_SCHEDULED: Cell<bool> = const { Cell::new(false) };
    static BACKFILL_FAILURES: Cell<u32> = const { Cell::new(0) };
}

/// One module per timer callback. Its stable record includes the Wasm bytes, so scanning many
/// complete modules in one message can hit the instruction limit before a later empty slot.
const BACKFILL_BATCH: usize = 1;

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
    // vetKD cannot be called from here. The timer fills slots an older canister left empty and
    // reseals keys the current at-rest key cannot open. It starts at the first module, because a
    // pass the previous build left unfinished checked keys by that build's rules.
    store::set_backfill_cursor(None);
    SIGNING_KEYS_PENDING.with(|pending| pending.set(true));
    schedule_signing_key_backfill(Duration::ZERO);
}

fn parse_bytes32(field: &str, bytes: &ByteBuf) -> Result<[u8; 32], Error> {
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidArgument(format!("{field} must be 32 bytes, got {}", bytes.len())))
}

// A run is debited after its guest burned its fuel, so every possible run charge must be one the
// ledger takes.
const _: () = assert!(PRICES.run(GUEST_FUEL) <= i64::MAX as u128);

#[query]
fn prices() -> Prices {
    PRICES
}

#[update]
async fn deploy(request: DeployRequest) -> DeployResult {
    let caller = billing::paying_caller().await?;
    let wasm = request.wasm_module.into_vec();
    // The decryption key is fetched for free. Validation is the work the price pays for, so an
    // invalid module stays charged, and a module that validates is charged this once.
    let decryption_key = decryption_key().await?;
    billing::charge(caller, PRICES.deploy(wasm.len())).await?;
    guest::validate(&wasm).map_err(Error::InvalidModule)?;
    let vk = module_hash(&wasm);
    if let Some(response) = stored_deploy_response(&vk) {
        return Ok(response);
    }
    let mut signing_keys = stored_signing_keys(&vk).unwrap_or_default();
    for algorithm in SignatureAlgorithm::ALL {
        if signing_keys.get(algorithm).is_some() {
            continue;
        }
        signing_keys.insert_if_absent(
            algorithm,
            derive_sealed_signing_key(&decryption_key, &vk, algorithm).await?,
        );
    }

    let inserted = store::insert_module_if_absent(
        vk,
        DeployedModule::V0(ModuleV0 {
            wasm,
            signing_keys: signing_keys.clone(),
        }),
    );
    // A module deployed before its keys existed keeps its Wasm. Fill only the empty slots.
    if !inserted {
        for algorithm in SignatureAlgorithm::ALL {
            if let Some(key) = signing_keys.get(algorithm).cloned() {
                store::insert_signing_key_if_absent(&vk, algorithm, key);
            }
        }
    }

    stored_deploy_response(&vk).ok_or_else(|| Error::KeyDerivationFailed("signing keys were not stored".to_string()))
}

#[update]
async fn public_key(request: PublicKeyRequest) -> PublicKeyResult {
    let caller = billing::paying_caller().await?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let stored = stored_signing_keys(&vk).ok_or(Error::ModuleNotFound)?;
    let public_key = ByteBuf::from(require_signing_key(&stored, request.algorithm)?.public_key.clone());

    billing::charge(caller, PRICES.public_key.into()).await?;
    Ok(public_key)
}

#[update]
async fn prepare(request: PrepareRequest) -> PrepareResult {
    let without_key = |error| PrepareError {
        error,
        encryption_key: None,
    };
    let caller = billing::paying_caller().await.map_err(without_key)?;
    let vk = parse_bytes32("vk", &request.vk).map_err(without_key)?;
    let nonce = parse_bytes32("nonce", &request.nonce).map_err(without_key)?;
    let key = decryption_key().await.map_err(without_key)?;

    billing::charge(caller, PRICES.prepare.into())
        .await
        .map_err(without_key)?;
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

/// The IC response limit. A run's stdout is capped at [`guest::STDOUT_LIMIT`], and the signatures
/// have to fit in what remains.
const RESPONSE_LIMIT: usize = 2 * 1024 * 1024;
/// Candid framing around the stdout blob and the signature vector, with slack for the reply envelope.
const RESPONSE_ENVELOPE: usize = 1024;
/// Longest LEB128 length prefix Candid uses for a blob or a vector.
const CANDID_LEN_PREFIX: usize = 5;

#[update]
async fn run(request: RunRequest) -> RunResult {
    // An algorithm this build does not define fails while the argument is decoded, before this
    // function runs, so the guest does not start and the caller is not charged.
    let caller = billing::paying_caller().await?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let nonce = parse_bytes32("nonce", &request.nonce)?;
    let expected_output = request
        .public_input
        .as_deref()
        .map(hex::decode)
        .transpose()
        .map_err(|_| Error::InvalidArgument("public_input must be hex".to_string()))?;
    if !signatures_fit(&request.algorithms) {
        return Err(Error::InvalidArgument(
            "signatures do not fit in the response".to_string(),
        ));
    }
    let key = decryption_key().await?;

    let DeployedModule::V0(module) = store::get_module(&vk).ok_or(Error::ModuleNotFound)?;
    let signing_keys = open_requested_keys(&key, &vk, &module.signing_keys, &request.algorithms)?;
    let private_input = key
        .open_input(&vk, &nonce, &request.encrypted_input)
        .ok_or(Error::DecryptionFailed)?;
    let random_seed = key.guest_random_seed(&vk, &private_input, request.public_input.as_deref());

    let admitted = billing::admit_run(caller).await?;
    let ran = match guest::run(
        &module.wasm,
        GuestInput {
            stdin: private_input.to_vec(),
            argument: request.public_input,
            random_seed,
        },
    ) {
        Ok(ran) => ran,
        Err(error) => {
            admitted.release().await?;
            return Err(Error::InvalidModule(error));
        }
    };
    admitted.debit(PRICES.run(ran.fuel_used)).await?;
    let committed = ran.stdout.map_err(|error| match error {
        GuestError::OutputTooLarge => Error::OutputTooLarge,
        GuestError::Exit(code) => Error::GuestFailed(format!("exited with status {code}")),
        GuestError::OutOfFuel => Error::GuestFailed("ran out of fuel".to_string()),
        GuestError::Trap(reason) => Error::GuestFailed(reason),
    })?;
    if expected_output.is_some_and(|expected| expected != committed) {
        return Err(Error::PublicInputMismatch);
    }

    // Sign after the debit. Each distinct algorithm is signed once, and every later entry copies
    // those bytes, so a repeated algorithm cannot hash the output again and run past the
    // instruction limit after the caller has been charged.
    let signatures = signatures_in_request_order(&request.algorithms, |algorithm| {
        let secret = signing_keys[algorithm_slot(algorithm)].as_ref().ok_or_else(|| {
            Error::KeyDerivationFailed(format!("no {} signing key was opened", algorithm.path_segment()))
        })?;
        signing::sign(algorithm, secret, &committed).map_err(Error::KeyDerivationFailed)
    })?;

    Ok(RunResponse {
        committed: ByteBuf::from(committed),
        signatures,
    })
}

/// One signature per request entry. A repeated algorithm copies the signature already produced for
/// that key, which matches signing it again because signing is deterministic.
fn signatures_in_request_order(
    algorithms: &[SignatureAlgorithm],
    mut sign_algorithm: impl FnMut(SignatureAlgorithm) -> Result<Vec<u8>, Error>,
) -> Result<Vec<ByteBuf>, Error> {
    let mut signed: [Option<Vec<u8>>; SignatureAlgorithm::ALL.len()] = Default::default();
    let mut signatures = Vec::with_capacity(algorithms.len());
    for algorithm in algorithms.iter().copied() {
        let slot = algorithm_slot(algorithm);
        let signature = if let Some(signature) = &signed[slot] {
            signature.clone()
        } else {
            let signature = sign_algorithm(algorithm)?;
            signed[slot] = Some(signature.clone());
            signature
        };
        signatures.push(ByteBuf::from(signature));
    }
    Ok(signatures)
}

/// Whether `algorithms` can be returned with a committed output of [`guest::STDOUT_LIMIT`] bytes.
fn signatures_fit(algorithms: &[SignatureAlgorithm]) -> bool {
    let mut total = guest::STDOUT_LIMIT.saturating_add(RESPONSE_ENVELOPE);
    for algorithm in algorithms {
        total = total.saturating_add(signing::signature_len(*algorithm).saturating_add(CANDID_LEN_PREFIX));
    }
    total = total.saturating_add(CANDID_LEN_PREFIX);
    total <= RESPONSE_LIMIT
}

/// Unseals each distinct requested key before the guest starts. A missing or unreadable key fails
/// here, so the guest does not start and the caller is not charged.
fn open_requested_keys(
    key: &DecryptionKey,
    vk: &Vk,
    keys: &SigningKeys,
    algorithms: &[SignatureAlgorithm],
) -> Result<[Option<Zeroizing<Vec<u8>>>; SignatureAlgorithm::ALL.len()], Error> {
    let mut opened: [Option<Zeroizing<Vec<u8>>>; SignatureAlgorithm::ALL.len()] = Default::default();
    for algorithm in algorithms.iter().copied() {
        let slot = algorithm_slot(algorithm);
        if opened[slot].is_none() {
            opened[slot] = Some(unseal_signing_key(key, vk, keys, algorithm)?);
        }
    }
    Ok(opened)
}

fn algorithm_slot(algorithm: SignatureAlgorithm) -> usize {
    match algorithm {
        SignatureAlgorithm::Ecdsa_Secp256k1 => 0,
        SignatureAlgorithm::Schnorr_Secp256k1 => 1,
        SignatureAlgorithm::Ed25519 => 2,
        SignatureAlgorithm::Falcon_1024 => 3,
    }
}

fn unseal_signing_key(
    key: &DecryptionKey,
    vk: &Vk,
    keys: &SigningKeys,
    algorithm: SignatureAlgorithm,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let stored = require_signing_key(keys, algorithm)?;
    let path = signing::derivation_path(vk, algorithm);
    key.unseal(&path, &stored.sealed_secret).ok_or_else(|| {
        if signing_keys_pending() {
            Error::NotReady
        } else {
            Error::KeyDerivationFailed(format!("stored {} key does not unseal", algorithm.path_segment()))
        }
    })
}

fn missing_signing_key(algorithm: SignatureAlgorithm) -> Error {
    Error::KeyDerivationFailed(format!("no {} signing key is stored", algorithm.path_segment()))
}

fn signing_keys_pending() -> bool {
    SIGNING_KEYS_PENDING.with(Cell::get)
}

fn require_signing_key(keys: &SigningKeys, algorithm: SignatureAlgorithm) -> Result<&SealedSigningKey, Error> {
    match keys.get(algorithm) {
        Some(key) => Ok(key),
        None if signing_keys_pending() => Err(Error::NotReady),
        None => Err(missing_signing_key(algorithm)),
    }
}

/// Delay after `failures` unsuccessful attempts: 1s, 2s, 4s, … capped at 64s.
fn backfill_retry_delay(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(6);
    Duration::from_secs(1).saturating_mul(1_u32 << shift)
}

/// Derives signing keys that are missing or do not unseal for the next batch of modules.
///
/// `post_upgrade` only schedules this. A second timer does not start while one is queued.
/// The stable cursor is written before the next batch is scheduled, so a later batch continues
/// after the modules this one finished.
fn schedule_signing_key_backfill(delay: Duration) {
    let start = SIGNING_KEY_BACKFILL_SCHEDULED.with(|scheduled| {
        if scheduled.get() {
            false
        } else {
            scheduled.set(true);
            true
        }
    });
    if !start {
        return;
    }
    ic_cdk_timers::set_timer(delay, async {
        let result = fill_missing_signing_key_batch().await;
        SIGNING_KEY_BACKFILL_SCHEDULED.with(|scheduled| scheduled.set(false));
        match result {
            Ok(more) => {
                BACKFILL_FAILURES.with(|failures| failures.set(0));
                if more {
                    schedule_signing_key_backfill(Duration::ZERO);
                } else {
                    SIGNING_KEYS_PENDING.with(|pending| pending.set(false));
                }
            }
            Err(error) => {
                if !matches!(error, Error::NotReady) {
                    ic_cdk::println!("teevm: filling signing keys failed: {error:?}");
                }
                let delay = BACKFILL_FAILURES.with(|failures| {
                    let next = failures.get().saturating_add(1);
                    failures.set(next);
                    backfill_retry_delay(next)
                });
                schedule_signing_key_backfill(delay);
            }
        }
    });
}

/// Fills empty slots and reseals keys that do not unseal in at most [`BACKFILL_BATCH`] modules,
/// and records the last one examined. Returns whether another batch remains.
async fn fill_missing_signing_key_batch() -> Result<bool, Error> {
    let decryption_key = decryption_key().await?;
    let vks = store::module_vks_after(store::backfill_cursor(), BACKFILL_BATCH);
    if vks.is_empty() {
        store::set_backfill_cursor(None);
        return Ok(false);
    }

    for vk in vks {
        if let Some(keys) = stored_signing_keys(&vk) {
            for algorithm in SignatureAlgorithm::ALL {
                let opens = keys.get(algorithm).is_some_and(|stored| {
                    decryption_key
                        .unseal(&signing::derivation_path(&vk, algorithm), &stored.sealed_secret)
                        .is_some()
                });
                if opens {
                    continue;
                }
                let sealed = derive_sealed_signing_key(&decryption_key, &vk, algorithm).await?;
                store::insert_or_reseal_signing_key(&vk, algorithm, sealed);
            }
        }
        store::set_backfill_cursor(Some(vk));
    }

    let more = store::module_vks_after(store::backfill_cursor(), 1).len() == 1;
    if !more {
        store::set_backfill_cursor(None);
    }
    Ok(more)
}

fn stored_signing_keys(vk: &Vk) -> Option<SigningKeys> {
    let DeployedModule::V0(module) = store::get_module(vk)?;
    Some(module.signing_keys)
}

fn stored_deploy_response(vk: &Vk) -> Option<DeployResponse> {
    let keys = stored_signing_keys(vk)?;
    let public_keys = SignatureAlgorithm::ALL
        .into_iter()
        .map(|algorithm| {
            let stored = keys.get(algorithm)?;
            Some(PublicKey {
                algorithm,
                public_key: ByteBuf::from(stored.public_key.clone()),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(DeployResponse {
        vk: ByteBuf::from(vk.to_vec()),
        public_keys,
    })
}

/// Derives the module's key for `algorithm` from its vetKey. The caller stores it.
async fn derive_sealed_signing_key(
    key: &DecryptionKey,
    vk: &Vk,
    algorithm: SignatureAlgorithm,
) -> Result<SealedSigningKey, Error> {
    let path = signing::derivation_path(vk, algorithm);
    let key_name = store::config().vetkd_key_name;
    let vetkey = vetkd::derive_vetkey(&key_name, vetkd::SIGNING_KEY_CONTEXT, path.as_bytes())
        .await
        .map_err(Error::KeyDerivationFailed)?;
    let pair = signing::derive(algorithm, &signing::seed_from_vetkey(&vetkey));
    Ok(SealedSigningKey {
        public_key: pair.public_key,
        sealed_secret: key.seal(&path, &pair.secret_key),
    })
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Error, RunResponse, RunResult, SignatureAlgorithm};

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

    #[test]
    fn run_takes_algorithms_and_returns_signatures() {
        let service = __export_service();
        let request = candid_type_body(&service, "RunRequest");
        let response = candid_type_body(&service, "RunResponse");
        assert!(request.contains("algorithms : vec SignatureAlgorithm"), "{request}");
        assert!(!request.contains("algorithm :"), "{request}");
        assert!(response.contains("signatures : vec blob"), "{response}");
        assert!(response.contains("committed"), "{response}");
        assert!(!response.contains("public_key"), "{response}");
        assert!(!response.contains("signature :"), "{response}");
    }

    fn candid_type_body<'a>(service: &'a str, name: &str) -> &'a str {
        let start = service
            .find(&format!("type {name}"))
            .unwrap_or_else(|| panic!("{name}"));
        let body = &service[start..];
        let end = body.find("};").unwrap_or_else(|| panic!("end of {name}"));
        &body[..end]
    }

    #[test]
    fn a_repeated_algorithm_is_signed_once_and_copied_in_order() {
        let algorithms = vec![SignatureAlgorithm::Ecdsa_Secp256k1; 15_181];
        let mut calls = 0;
        let signatures = super::signatures_in_request_order(&algorithms, |_| -> Result<Vec<u8>, Error> {
            calls += 1;
            Ok(b"ecdsa-signature".to_vec())
        })
        .unwrap();
        assert_eq!(calls, 1, "a repeated algorithm is signed once");
        assert_eq!(signatures.len(), algorithms.len());
        assert!(
            signatures
                .iter()
                .all(|signature| signature.as_slice() == b"ecdsa-signature")
        );

        let mixed = [
            SignatureAlgorithm::Falcon_1024,
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Schnorr_Secp256k1,
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Ecdsa_Secp256k1,
        ];
        let mut calls = [0; SignatureAlgorithm::ALL.len()];
        let signatures = super::signatures_in_request_order(&mixed, |algorithm| -> Result<Vec<u8>, Error> {
            calls[super::algorithm_slot(algorithm)] += 1;
            Ok(vec![super::algorithm_slot(algorithm) as u8])
        })
        .unwrap();
        assert_eq!(calls, [1, 1, 1, 1], "each distinct algorithm is signed once");
        assert_eq!(
            signatures.iter().map(|signature| signature[0]).collect::<Vec<_>>(),
            mixed.map(|algorithm| super::algorithm_slot(algorithm) as u8)
        );
    }

    #[test]
    fn a_copied_signature_matches_signing_that_algorithm_again() {
        let seed = [0x5a; 32];
        let message = b"committed stdout";
        let mut secrets: [Option<_>; SignatureAlgorithm::ALL.len()] = Default::default();
        for algorithm in SignatureAlgorithm::ALL {
            secrets[super::algorithm_slot(algorithm)] = Some(signing::derive(algorithm, &seed).secret_key);
        }
        let algorithms = [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Schnorr_Secp256k1,
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Ecdsa_Secp256k1,
            SignatureAlgorithm::Falcon_1024,
            SignatureAlgorithm::Ecdsa_Secp256k1,
        ];
        let signatures = super::signatures_in_request_order(&algorithms, |algorithm| {
            let secret = secrets[super::algorithm_slot(algorithm)].as_ref().unwrap();
            signing::sign(algorithm, secret, message).map_err(Error::KeyDerivationFailed)
        })
        .unwrap();
        for (algorithm, signature) in algorithms.into_iter().zip(&signatures) {
            let secret = secrets[super::algorithm_slot(algorithm)].as_ref().unwrap();
            let fresh = signing::sign(algorithm, secret, message).unwrap();
            assert_eq!(signature.as_slice(), fresh.as_slice(), "{algorithm:?}");
        }
    }

    #[test]
    fn algorithm_slots_cover_every_algorithm_once() {
        let mut seen = [false; SignatureAlgorithm::ALL.len()];
        for algorithm in SignatureAlgorithm::ALL {
            let slot = super::algorithm_slot(algorithm);
            assert!(slot < seen.len() && !seen[slot], "{algorithm:?} slot {slot}");
            seen[slot] = true;
        }
    }

    #[test]
    fn signature_lists_that_fit_beside_a_full_stdout_are_the_ones_a_response_can_carry() {
        use candid::encode_one;

        assert!(super::signatures_fit(&[]));
        assert!(super::signatures_fit(&SignatureAlgorithm::ALL));
        assert!(super::signatures_fit(&[
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Ed25519
        ]));

        for algorithm in SignatureAlgorithm::ALL {
            let count = largest_fitting(algorithm);
            assert!(count >= 1, "{algorithm:?}");
            let fitting = encode_one(sample_response(algorithm, count)).expect("encode");
            assert!(
                fitting.len() <= super::RESPONSE_LIMIT,
                "{algorithm:?} x {count} encoded to {} bytes",
                fitting.len()
            );
        }
        assert!(largest_fitting(SignatureAlgorithm::Ed25519) > largest_fitting(SignatureAlgorithm::Falcon_1024));
        assert!(!super::signatures_fit(&vec![
            SignatureAlgorithm::Falcon_1024;
            largest_fitting(
                SignatureAlgorithm::Falcon_1024
            ) + 1
        ]));
    }

    fn largest_fitting(algorithm: SignatureAlgorithm) -> usize {
        let mut low: usize = 0;
        let mut high: usize = 100_000;
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if super::signatures_fit(&vec![algorithm; mid]) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    fn sample_response(algorithm: SignatureAlgorithm, count: usize) -> RunResult {
        let signature = serde_bytes::ByteBuf::from(vec![0u8; signing::signature_len(algorithm)]);
        Ok(RunResponse {
            committed: serde_bytes::ByteBuf::from(vec![0u8; crate::guest::STDOUT_LIMIT]),
            signatures: vec![signature; count],
        })
    }

    #[test]
    fn backfill_retry_delay_doubles_and_caps() {
        use std::time::Duration;

        assert_eq!(super::backfill_retry_delay(1), Duration::from_secs(1));
        assert_eq!(super::backfill_retry_delay(2), Duration::from_secs(2));
        assert_eq!(super::backfill_retry_delay(3), Duration::from_secs(4));
        assert_eq!(super::backfill_retry_delay(7), Duration::from_secs(64));
        assert_eq!(super::backfill_retry_delay(20), Duration::from_secs(64));
    }
}
