//! teeVM canister: deploys WASI guest programs, runs them on private input, and signs their
//! stdout under keys bound to the exact Wasm module.

pub mod api;
mod billing;
pub mod envelope;
mod guest;
pub mod hedge;
mod secrets;
pub mod signing;
mod store;
mod vetkd;

use std::{
    cell::{Cell, RefCell},
    future::Future,
    io::Read,
    rc::Rc,
    time::Duration,
};

// getrandom backend that always fails: replicated execution must never read OS randomness.
#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

// p384's basepoint table is a lazy static. Its lock needs a critical-section
// implementation, and this target has none. A canister runs one message at a time.
#[cfg(target_family = "wasm")]
mod p384_critical_section {
    use critical_section::RawRestoreState;

    struct CanisterCriticalSection;

    critical_section::set_impl!(CanisterCriticalSection);

    unsafe impl critical_section::Impl for CanisterCriticalSection {
        unsafe fn acquire() -> RawRestoreState {}

        unsafe fn release(_restore_state: RawRestoreState) {}
    }
}

use candid::Principal;
use flate2::bufread::MultiGzDecoder;
use ic_cdk::{init, post_upgrade, query, update};
use ic_cdk_management_canister::raw_rand;
use serde_bytes::ByteBuf;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    api::{
        DeployRequest, DeployResponse, DeployResult, Error, HedgeState, HedgeStatus, HedgeStatusResult, InitArgs,
        MAX_RUN_INSTRUCTIONS, PRICES, PrepareError, PrepareRequest, PrepareResponse, PrepareResult, Prices,
        ProvisionResult, ProvisioningKeyResult, PublicKey, PublicKeyRequest, PublicKeyResult, RunRequest, RunResponse,
        RunResult, SignatureScheme,
    },
    guest::GuestInput,
    hedge::{EphemeralProvisioningKey, OpenProvisionError},
    secrets::{DecryptionKey, RawDecryptionKey},
    store::{Config, DeployedModule, HedgeRecord, ModuleV0, SealedSigningKey, SigningKeys, Vk},
};

/// The module VK: BLAKE3 of the raw Wasm bytes.
pub fn module_hash(wasm: &[u8]) -> Vk {
    *blake3::hash(wasm).as_bytes()
}

/// Gzip magic header (RFC 1952). Valid Wasm begins with `\0asm`, so this never collides.
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Maximum decompressed Wasm module size accepted by `deploy` (10 MiB).
///
/// Aligns with the IC single-message Wasm limit: allows gzipped WASI modules larger than the 2 MiB
/// ingress limit while bounding heap allocation and instruction cost against gzip bombs.
pub const MAX_DECOMPRESSED_WASM_BYTES: usize = 10 * 1024 * 1024;

/// Returns raw Wasm bytes, streaming-decompressing RFC 1952 gzip input up to `limit` bytes.
fn decode_wasm_module(bytes: Vec<u8>, limit: usize) -> Result<Vec<u8>, String> {
    if !bytes.starts_with(&GZIP_MAGIC) {
        return Ok(bytes);
    }
    let mut decoder = MultiGzDecoder::new(bytes.as_slice());
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|error| format!("invalid gzipped Wasm: {error}"))?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > limit {
            return Err(format!("decompressed Wasm exceeds {limit} bytes"));
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

enum DecryptionKeyState {
    Missing,
    Fetching,
    /// `DK₀`, held until S is set.
    Raw(RawDecryptionKey),
    Ready(Rc<DecryptionKey>),
}

enum ProvisioningKeyState {
    Missing,
    Generating,
    Ready(Box<EphemeralProvisioningKey>),
}

thread_local! {
    static DECRYPTION_KEY: RefCell<DecryptionKeyState> = const { RefCell::new(DecryptionKeyState::Missing) };
    /// Heap only: the key pair is never written to stable memory.
    static PROVISIONING_KEY: RefCell<ProvisioningKeyState> = const { RefCell::new(ProvisioningKeyState::Missing) };
    /// Set while an upgrade is still filling signing-key slots an older canister left empty or
    /// sealed under an earlier at-rest key.
    static SIGNING_KEYS_PENDING: Cell<bool> = const { Cell::new(false) };
    static SIGNING_KEY_BACKFILL_SCHEDULED: Cell<bool> = const { Cell::new(false) };
    static BACKFILL_FAILURES: Cell<u32> = const { Cell::new(0) };
    /// Counts `unseal_signing_key` calls so a test can see that a failed guest never unseals.
    #[cfg(test)]
    static UNSEAL_COUNT: Cell<u32> = const { Cell::new(0) };
}

#[cfg(test)]
fn note_unseal() {
    UNSEAL_COUNT.with(|count| count.set(count.get().saturating_add(1)));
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

/// Resets an interrupted provisioning-key draw so a later call can retry.
struct GenerateGuard;

impl Drop for GenerateGuard {
    fn drop(&mut self) {
        PROVISIONING_KEY.with_borrow_mut(|state| {
            if matches!(state, ProvisioningKeyState::Generating) {
                *state = ProvisioningKeyState::Missing;
            }
        });
    }
}

fn hedge_already_set_error() -> Error {
    Error::InvalidArgument("hedge secret already set".to_string())
}

/// What a call that derives, serves, or opens keys needs: `DK'` and S.
struct ReadyKeys {
    decryption_key: Rc<DecryptionKey>,
    hedge_secret: Zeroizing<[u8; 32]>,
}

/// `DK'` and S. Returns `NotReady` before any charge until both `DK₀` and S are held.
async fn ready_keys() -> Result<ReadyKeys, Error> {
    let hedge_secret = match &store::hedge_record() {
        HedgeRecord::Provisioned(secret) => Zeroizing::new(*secret),
        HedgeRecord::Unset => return Err(Error::NotReady),
    };
    if claim_decryption_key_fetch() {
        fetch_decryption_key().await?;
    }
    let decryption_key = hedge_decryption_key(&hedge_secret).ok_or(Error::NotReady)?;
    Ok(ReadyKeys {
        decryption_key,
        hedge_secret,
    })
}

/// `DK'` once `DK₀` is fetched. The first call mixes in S and drops `DK₀`.
fn hedge_decryption_key(secret: &[u8; 32]) -> Option<Rc<DecryptionKey>> {
    DECRYPTION_KEY.with_borrow_mut(|state| match state {
        DecryptionKeyState::Ready(key) => Some(key.clone()),
        DecryptionKeyState::Raw(raw) => {
            let key = Rc::new(raw.hedge(secret));
            *state = DecryptionKeyState::Ready(key.clone());
            Some(key)
        }
        DecryptionKeyState::Missing | DecryptionKeyState::Fetching => None,
    })
}

/// Marks `DK₀` as fetching unless it is held or a fetch is already running.
fn claim_decryption_key_fetch() -> bool {
    DECRYPTION_KEY.with_borrow_mut(|state| {
        let missing = matches!(state, DecryptionKeyState::Missing);
        if missing {
            *state = DecryptionKeyState::Fetching;
        }
        missing
    })
}

/// Fetches `DK₀` after [`claim_decryption_key_fetch`].
async fn fetch_decryption_key() -> Result<(), Error> {
    let _guard = FetchGuard;
    let key_name = store::config().vetkd_key_name;
    let vetkey = vetkd::derive_vetkey(&key_name, vetkd::DECRYPTION_KEY_CONTEXT, vetkd::DECRYPTION_KEY_INPUT)
        .await
        .map_err(Error::KeyDerivationFailed)?;
    let raw = RawDecryptionKey::from_vetkey(&vetkey);
    let next = match &store::hedge_record() {
        HedgeRecord::Provisioned(secret) => DecryptionKeyState::Ready(Rc::new(raw.hedge(secret))),
        HedgeRecord::Unset => DecryptionKeyState::Raw(raw),
    };
    DECRYPTION_KEY.with_borrow_mut(|state| *state = next);
    Ok(())
}

/// Fetches `DK₀` right after install or upgrade; calls before it lands retry it.
fn schedule_decryption_key_fetch() {
    ic_cdk_timers::set_timer(Duration::ZERO, async {
        if claim_decryption_key_fetch()
            && let Err(error) = fetch_decryption_key().await
        {
            ic_cdk::println!("teevm: fetching the decryption key failed: {error:?}");
        }
    });
}

/// Draws the provisioning key pair right after install, or after an upgrade while S is unset.
fn schedule_provisioning_key_fetch() {
    ic_cdk_timers::set_timer(Duration::ZERO, async {
        if !matches!(store::hedge_record(), HedgeRecord::Unset) {
            return;
        }
        match provisioning_public_key().await {
            // `NotReady`: a call that arrived first is already drawing it.
            Ok(_) | Err(Error::NotReady) => {}
            Err(error) => ic_cdk::println!("teevm: drawing the provisioning key failed: {error:?}"),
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
    schedule_provisioning_key_fetch();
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
    restart_signing_key_backfill();
    match store::hedge_record() {
        HedgeRecord::Unset => {
            // `provision` starts the backfill once S is set.
            schedule_provisioning_key_fetch();
        }
        HedgeRecord::Provisioned(_) => {
            schedule_signing_key_backfill(Duration::ZERO);
        }
    }
}

/// vetKD cannot be called from `post_upgrade`. The backfill timer fills slots an older canister
/// left empty and reseals keys the current at-rest key cannot open. It starts at the first module,
/// because a pass the previous build left unfinished checked keys by that build's rules.
fn restart_signing_key_backfill() {
    store::set_backfill_cursor(None);
    SIGNING_KEYS_PENDING.with(|pending| pending.set(true));
}

/// The hedge methods are the operator's: controllers only, never the anonymous principal.
fn require_controller(action: &str) -> Result<(), Error> {
    let caller = ic_cdk::api::msg_caller();
    if caller == Principal::anonymous() || !ic_cdk::api::is_controller(&caller) {
        return Err(Error::Unauthorized(format!("only a controller can {action}")));
    }
    Ok(())
}

/// The key to seal S to. Controller-only and uncharged. The client verifies the certificate on
/// this update's reply before it seals S.
#[update]
async fn provisioning_key() -> ProvisioningKeyResult {
    require_controller("read the provisioning key")?;
    provisioning_public_key().await.map(ByteBuf::from)
}

async fn provisioning_public_key() -> Result<Vec<u8>, Error> {
    let held = PROVISIONING_KEY.with_borrow_mut(|state| match state {
        ProvisioningKeyState::Ready(key) => Some(Ok(key.public_key().to_vec())),
        ProvisioningKeyState::Generating => Some(Err(Error::NotReady)),
        ProvisioningKeyState::Missing => {
            *state = ProvisioningKeyState::Generating;
            None
        }
    });
    match held {
        Some(held) => held,
        None => generate_provisioning_key().await,
    }
}

/// Draws the provisioning key pair from `raw_rand` after its state was set to `Generating`.
async fn generate_provisioning_key() -> Result<Vec<u8>, Error> {
    let _guard = GenerateGuard;
    let seed = Zeroizing::new(
        raw_rand()
            .await
            .map_err(|error| Error::KeyDerivationFailed(format!("raw_rand: {error}")))?,
    );
    let seed: &[u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| Error::KeyDerivationFailed(format!("raw_rand returned {} bytes", seed.len())))?;
    let key = Box::new(EphemeralProvisioningKey::from_seed(seed));
    let public_key = key.public_key().to_vec();
    PROVISIONING_KEY.with_borrow_mut(|state| *state = ProvisioningKeyState::Ready(key));
    Ok(public_key)
}

/// Sets S from `sealed`, S sealed to the provisioning key for this canister. Controller-only and
/// uncharged. S is write-once: provisioning the same S again returns `Ok` with the check value,
/// and a different S is refused.
#[update]
fn provision(sealed: ByteBuf) -> ProvisionResult {
    require_controller("provision the hedge secret")?;
    accept_hedge_secret(ic_cdk::api::canister_self().as_slice(), &sealed)
}

fn accept_hedge_secret(canister_id: &[u8], sealed: &[u8]) -> ProvisionResult {
    if sealed.len() != hedge::PROVISION_CIPHERTEXT_LEN {
        return Err(wrong_sealed_length(sealed.len()));
    }
    let secret = PROVISIONING_KEY.with_borrow(|state| match state {
        ProvisioningKeyState::Ready(key) => key.open(canister_id, sealed).map_err(|error| match error {
            OpenProvisionError::WrongLength { got } => wrong_sealed_length(got),
            OpenProvisionError::DecryptionFailed => Error::DecryptionFailed,
        }),
        ProvisioningKeyState::Missing | ProvisioningKeyState::Generating => Err(Error::NotReady),
    })?;

    match &store::hedge_record() {
        HedgeRecord::Provisioned(stored) => {
            if bool::from(secret.ct_eq(stored)) {
                PROVISIONING_KEY.with_borrow_mut(|state| *state = ProvisioningKeyState::Missing);
                Ok(ready_hedge_status(stored))
            } else {
                Err(hedge_already_set_error())
            }
        }
        HedgeRecord::Unset => {
            store::set_hedge_secret(*secret);
            PROVISIONING_KEY.with_borrow_mut(|state| *state = ProvisioningKeyState::Missing);
            hedge_decryption_key(&secret);
            if signing_keys_pending() {
                BACKFILL_FAILURES.with(|failures| failures.set(0));
                schedule_signing_key_backfill(Duration::ZERO);
            }
            Ok(ready_hedge_status(&secret))
        }
    }
}

fn wrong_sealed_length(got: usize) -> Error {
    Error::InvalidArgument(format!(
        "the sealed hedge secret must be {} bytes, got {got}",
        hedge::PROVISION_CIPHERTEXT_LEN
    ))
}

fn ready_hedge_status(secret: &[u8; 32]) -> HedgeStatus {
    HedgeStatus {
        state: HedgeState::Ready,
        check_value: Some(ByteBuf::from(hedge::check_value(secret).to_vec())),
    }
}

/// Controller-only and uncharged.
#[update]
fn hedge_status() -> HedgeStatusResult {
    require_controller("read the hedge status")?;
    current_hedge_status()
}

fn current_hedge_status() -> HedgeStatusResult {
    match &store::hedge_record() {
        HedgeRecord::Provisioned(secret) => Ok(ready_hedge_status(secret)),
        HedgeRecord::Unset => {
            let drawn = PROVISIONING_KEY.with_borrow(|state| matches!(state, ProvisioningKeyState::Ready(_)));
            Ok(HedgeStatus {
                state: if drawn {
                    HedgeState::AwaitingSecret
                } else {
                    HedgeState::WaitingForProvisioningKey
                },
                check_value: None,
            })
        }
    }
}

fn parse_bytes32(field: &str, bytes: &ByteBuf) -> Result<[u8; 32], Error> {
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidArgument(format!("{field} must be 32 bytes, got {}", bytes.len())))
}

#[query]
fn prices() -> Prices {
    PRICES
}

#[update]
async fn deploy(request: DeployRequest) -> DeployResult {
    let caller = billing::caller()?;
    let bytes = request.wasm_module.into_vec();
    // The decryption key is fetched for free. Decompression and validation are the work the price
    // pays for, so an invalid module or bad gzip stays charged, and a valid module pays the exact
    // raw-byte deploy price once.
    let keys = ready_keys().await?;
    let wasm = if bytes.starts_with(&GZIP_MAGIC) {
        billing::charge(caller, PRICES.deploy_base).await?;
        let wasm = decode_wasm_module(bytes, MAX_DECOMPRESSED_WASM_BYTES).map_err(Error::InvalidModule)?;
        let byte_fee = PRICES.deploy(wasm.len()).saturating_sub(PRICES.deploy_base);
        if byte_fee > 0 {
            billing::charge(caller, byte_fee).await?;
        }
        wasm
    } else {
        billing::charge(caller, PRICES.deploy(bytes.len())).await?;
        bytes
    };
    guest::validate(&wasm).map_err(Error::InvalidModule)?;
    let vk = module_hash(&wasm);
    if let Some(response) = stored_deploy_response(&vk) {
        return Ok(response);
    }
    let mut signing_keys = stored_signing_keys(&vk).unwrap_or_default();
    for scheme in SignatureScheme::ALL {
        if signing_keys.get(scheme).is_some() {
            continue;
        }
        signing_keys.insert_if_absent(scheme, derive_sealed_signing_key(&keys, &vk, scheme).await?);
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
        for scheme in SignatureScheme::ALL {
            if let Some(key) = signing_keys.get(scheme).cloned() {
                store::insert_signing_key_if_absent(&vk, scheme, key);
            }
        }
    }

    stored_deploy_response(&vk).ok_or_else(|| Error::KeyDerivationFailed("signing keys were not stored".to_string()))
}

#[update]
async fn public_keys(request: PublicKeyRequest) -> PublicKeyResult {
    // A scheme this build does not define fails while the argument is decoded, before this
    // function runs, so no signing key is read and the caller is not charged.
    let caller = billing::caller()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    schemes_argument(&request.schemes)?;
    // Stored keys are served only once S is set.
    ready_keys().await?;
    let stored = stored_signing_keys(&vk).ok_or(Error::ModuleNotFound)?;
    let public_keys = public_keys_in_request_order(&stored, &request.schemes)?;

    billing::charge(caller, PRICES.public_key).await?;
    Ok(public_keys)
}

#[update]
async fn prepare(request: PrepareRequest) -> PrepareResult {
    let without_key = |error| PrepareError {
        error,
        encryption_key: None,
    };
    let caller = billing::caller().map_err(without_key)?;
    let vk = parse_bytes32("vk", &request.vk).map_err(without_key)?;
    let nonce = parse_bytes32("nonce", &request.nonce).map_err(without_key)?;
    let key = ready_keys().await.map_err(without_key)?.decryption_key;

    billing::charge(caller, PRICES.prepare).await.map_err(without_key)?;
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
    // A scheme this build does not define fails while the argument is decoded, before this
    // function runs, so the guest does not start and the caller is not charged.
    let caller = billing::caller()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let nonce = parse_bytes32("nonce", &request.nonce)?;
    schemes_argument(&request.schemes)?;
    if !signatures_fit(&request.schemes) {
        return Err(Error::InvalidArgument(
            "signatures do not fit in the response".to_string(),
        ));
    }
    let key = ready_keys().await?.decryption_key;

    let DeployedModule::V0(module) = store::get_module(&vk).ok_or(Error::ModuleNotFound)?;
    require_requested_keys(&module.signing_keys, &request.schemes)?;

    let Some(cap) = PRICES.reservation(MAX_RUN_INSTRUCTIONS) else {
        return Err(Error::BillingFailed(
            "the run price does not fit in a 64-bit balance".to_string(),
        ));
    };
    billing::charge(caller, cap).await?;
    let Some(private_input) = key.open_input(&vk, &nonce, caller.as_slice(), &request.encrypted_input) else {
        refund_unused(caller, cap).await;
        return Err(Error::DecryptionFailed);
    };
    let random_seed = key.guest_random_seed(&vk, &private_input);
    ic_cdk::println!("run loading");
    sealed_sign::finish_run(
        &key,
        &vk,
        &module.wasm,
        &module.signing_keys,
        &request.schemes,
        GuestInput {
            stdin: private_input,
            random_seed,
        },
        |ran| async move {
            refund_unused(caller, cap).await;
            Ok(ran)
        },
    )
    .await
}

async fn refund_unused(caller: Principal, cap: u64) {
    // Counter 0: instructions since this message execution started, which is the charge reply. It
    // resets at that await, so this covers the decrypt, the load, and the guest, not earlier
    // executions. Read before signing. A failure before this point never gets here, so there is no
    // credit and the reservation stands.
    let instructions = ic_cdk::api::performance_counter(ic_cdk::api::PerformanceCounterType::InstructionCounter);
    ic_cdk::println!("run instructions {instructions}");
    let refund = cap.saturating_sub(PRICES.run(instructions));
    if refund > 0
        && let Err(error) = billing::credit_unused(caller, refund).await
    {
        ic_cdk::println!("teevm: crediting the account failed: {error:?}");
    }
}

/// Guest commit, and the only path that unseals signing keys.
///
/// [`Committed`] is private. Nothing outside this module can construct it, and
/// [`unseal_signing_key`] requires one, so an unseal written into `run` before the guest does not
/// compile. The constructor runs only after `guest::run` returns and the output checks pass.
/// `require_requested_keys` stays in `run`, before the charge, and is not called again here.
mod sealed_sign {
    use super::{
        ByteBuf, DecryptionKey, Error, Future, GuestInput, RunResponse, SignatureScheme, SigningKeys, Vk, guest,
        require_signing_key, scheme_slot, signatures_in_request_order, signing, signing_keys_pending,
    };
    use zeroize::Zeroizing;

    /// Stdout the guest committed, after it passes the output checks for the requested schemes.
    struct Committed {
        stdout: Vec<u8>,
    }

    impl Committed {
        /// Fails when the guest trapped, exited non-zero, wrote too much, or produced an output
        /// whose length ECDSA rejects. Does not unseal.
        fn from_ran(ran: guest::Ran, schemes: &[SignatureScheme]) -> Result<Self, Error> {
            let stdout = ran.stdout.map_err(|error| match error {
                guest::GuestError::OutputTooLarge => Error::OutputTooLarge,
                guest::GuestError::Exit(code) => Error::GuestFailed(format!("exited with status {code}")),
                guest::GuestError::Trap(reason) => Error::GuestFailed(reason),
            })?;
            if schemes.contains(&SignatureScheme::Ecdsa_Secp256k1) && stdout.len() != signing::ECDSA_MESSAGE_LEN {
                return Err(Error::InvalidOutput(format!(
                    "ecdsa-secp256k1 requires a {}-byte output, got {}",
                    signing::ECDSA_MESSAGE_LEN,
                    stdout.len()
                )));
            }
            Ok(Self { stdout })
        }
    }

    /// Runs the guest, lets `between` run (the credit await), then unseals.
    ///
    /// A trap, a non-zero exit, oversized output, or a wrong-length ECDSA output returns with the
    /// keys still sealed. Opened secrets are dropped, and zeroized, before the response is built.
    pub(super) async fn finish_run<F, Fut>(
        key: &DecryptionKey,
        vk: &Vk,
        wasm: &[u8],
        keys: &SigningKeys,
        schemes: &[SignatureScheme],
        input: GuestInput,
        between: F,
    ) -> Result<RunResponse, Error>
    where
        F: FnOnce(guest::Ran) -> Fut,
        Fut: Future<Output = Result<guest::Ran, Error>>,
    {
        #[cfg(test)]
        let sealed = super::UNSEAL_COUNT.with(std::cell::Cell::get);
        let ran = guest::run(wasm, input).map_err(Error::InvalidModule)?;
        #[cfg(test)]
        assert_eq!(
            super::UNSEAL_COUNT.with(std::cell::Cell::get),
            sealed,
            "signing keys stay sealed while the guest runs"
        );
        let ran = between(ran).await?;
        sign(key, vk, keys, schemes, Committed::from_ran(ran, schemes)?)
    }

    fn sign(
        key: &DecryptionKey,
        vk: &Vk,
        keys: &SigningKeys,
        schemes: &[SignatureScheme],
        committed: Committed,
    ) -> Result<RunResponse, Error> {
        let signatures = {
            let signing_keys = open_requested_keys(key, vk, keys, schemes, &committed)?;
            signatures_in_request_order(schemes, |scheme| {
                let secret = signing_keys[scheme_slot(scheme)].as_ref().ok_or_else(|| {
                    Error::KeyDerivationFailed(format!("no {} signing key was opened", scheme.path_segment()))
                })?;
                signing::sign(scheme, secret, &committed.stdout).map_err(|error| match error {
                    signing::SignError::InvalidOutput(reason) => Error::InvalidOutput(reason),
                    signing::SignError::SigningFailed(reason) => Error::KeyDerivationFailed(reason),
                })
            })?
        };

        Ok(RunResponse {
            committed: ByteBuf::from(committed.stdout),
            signatures,
        })
    }

    /// Unseals each requested key. `committed` is the proof the guest already committed.
    fn open_requested_keys(
        key: &DecryptionKey,
        vk: &Vk,
        keys: &SigningKeys,
        schemes: &[SignatureScheme],
        committed: &Committed,
    ) -> Result<[Option<Zeroizing<Vec<u8>>>; SignatureScheme::ALL.len()], Error> {
        let mut opened: [Option<Zeroizing<Vec<u8>>>; SignatureScheme::ALL.len()] = Default::default();
        for scheme in schemes.iter().copied() {
            let slot = scheme_slot(scheme);
            if opened[slot].is_none() {
                opened[slot] = Some(unseal_signing_key(key, vk, keys, scheme, committed)?);
            }
        }
        Ok(opened)
    }

    fn unseal_signing_key(
        key: &DecryptionKey,
        vk: &Vk,
        keys: &SigningKeys,
        scheme: SignatureScheme,
        _committed: &Committed,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        #[cfg(test)]
        super::note_unseal();
        let stored = require_signing_key(keys, scheme)?;
        let path = signing::derivation_path(vk, scheme);
        key.unseal(&path, &stored.sealed_secret).ok_or_else(|| {
            if signing_keys_pending() {
                Error::NotReady
            } else {
                Error::KeyDerivationFailed(format!("stored {} key does not unseal", scheme.path_segment()))
            }
        })
    }
}

/// One signature per requested scheme, in request order. The caller has already rejected an empty
/// list and a repeat.
fn signatures_in_request_order(
    schemes: &[SignatureScheme],
    mut sign_scheme: impl FnMut(SignatureScheme) -> Result<Vec<u8>, Error>,
) -> Result<Vec<ByteBuf>, Error> {
    let mut signatures = Vec::with_capacity(schemes.len());
    for scheme in schemes.iter().copied() {
        signatures.push(ByteBuf::from(sign_scheme(scheme)?));
    }
    Ok(signatures)
}

/// One public key per requested scheme, in request order. The caller has already rejected an empty
/// list and a repeat.
fn public_keys_in_request_order(keys: &SigningKeys, schemes: &[SignatureScheme]) -> Result<Vec<ByteBuf>, Error> {
    let mut public_keys = Vec::with_capacity(schemes.len());
    for scheme in schemes.iter().copied() {
        let stored = require_signing_key(keys, scheme)?;
        public_keys.push(ByteBuf::from(stored.public_key.clone()));
    }
    Ok(public_keys)
}

/// `InvalidArgument` when `schemes` is empty or names one scheme twice.
///
/// An empty list is `schemes must name at least one`. A repeat uses that scheme's derivation-path
/// segment, such as `ed25519` (`scheme ed25519 is repeated`). Callers check this before they read
/// a signing key or start the guest, so neither failure does that work or is charged.
fn schemes_argument(schemes: &[SignatureScheme]) -> Result<(), Error> {
    if schemes.is_empty() {
        return Err(Error::InvalidArgument("schemes must name at least one".to_string()));
    }
    match repeated_scheme(schemes) {
        Some(scheme) => Err(Error::InvalidArgument(format!(
            "scheme {} is repeated",
            scheme.path_segment()
        ))),
        None => Ok(()),
    }
}

/// The first scheme named more than once. An empty list and a list of distinct schemes
/// return `None`. [`schemes_argument`] rejects an empty list before it calls this.
fn repeated_scheme(schemes: &[SignatureScheme]) -> Option<SignatureScheme> {
    let mut seen = [false; SignatureScheme::ALL.len()];
    for scheme in schemes.iter().copied() {
        let slot = scheme_slot(scheme);
        if seen[slot] {
            return Some(scheme);
        }
        seen[slot] = true;
    }
    None
}

/// Whether `schemes` can be returned with a committed output of [`guest::STDOUT_LIMIT`] bytes.
fn signatures_fit(schemes: &[SignatureScheme]) -> bool {
    let mut total = guest::STDOUT_LIMIT.saturating_add(RESPONSE_ENVELOPE);
    for scheme in schemes {
        total = total.saturating_add(signing::signature_len(*scheme).saturating_add(CANDID_LEN_PREFIX));
    }
    total = total.saturating_add(CANDID_LEN_PREFIX);
    total <= RESPONSE_LIMIT
}

/// Rejects a requested scheme whose slot is empty. Does not unseal the secret.
fn require_requested_keys(keys: &SigningKeys, schemes: &[SignatureScheme]) -> Result<(), Error> {
    for scheme in schemes.iter().copied() {
        require_signing_key(keys, scheme)?;
    }
    Ok(())
}

fn scheme_slot(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => 0,
        SignatureScheme::Schnorr_Secp256k1 => 1,
        SignatureScheme::Ed25519 => 2,
        SignatureScheme::Falcon_1024 => 3,
    }
}

fn missing_signing_key(scheme: SignatureScheme) -> Error {
    Error::KeyDerivationFailed(format!("no {} signing key is stored", scheme.path_segment()))
}

fn signing_keys_pending() -> bool {
    SIGNING_KEYS_PENDING.with(Cell::get)
}

fn require_signing_key(keys: &SigningKeys, scheme: SignatureScheme) -> Result<&SealedSigningKey, Error> {
    match keys.get(scheme) {
        Some(key) => Ok(key),
        None if signing_keys_pending() => Err(Error::NotReady),
        None => Err(missing_signing_key(scheme)),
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
    let keys = ready_keys().await?;
    let vks = store::module_vks_after(store::backfill_cursor(), BACKFILL_BATCH);
    if vks.is_empty() {
        store::set_backfill_cursor(None);
        return Ok(false);
    }

    for vk in vks {
        if let Some(stored_keys) = stored_signing_keys(&vk) {
            for scheme in SignatureScheme::ALL {
                let opens = stored_keys.get(scheme).is_some_and(|stored| {
                    keys.decryption_key
                        .unseal(&signing::derivation_path(&vk, scheme), &stored.sealed_secret)
                        .is_some()
                });
                if opens {
                    continue;
                }
                let sealed = derive_sealed_signing_key(&keys, &vk, scheme).await?;
                store::insert_or_reseal_signing_key(&vk, scheme, sealed);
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
    let public_keys = SignatureScheme::ALL
        .into_iter()
        .map(|scheme| {
            let stored = keys.get(scheme)?;
            Some(PublicKey {
                scheme,
                public_key: ByteBuf::from(stored.public_key.clone()),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(DeployResponse {
        vk: ByteBuf::from(vk.to_vec()),
        public_keys,
    })
}

/// Derives the module's key for `scheme` from its vetKey and S. The caller stores it.
async fn derive_sealed_signing_key(
    keys: &ReadyKeys,
    vk: &Vk,
    scheme: SignatureScheme,
) -> Result<SealedSigningKey, Error> {
    let path = signing::derivation_path(vk, scheme);
    let key_name = store::config().vetkd_key_name;
    let vetkey = vetkd::derive_vetkey(&key_name, vetkd::SIGNING_KEY_CONTEXT, path.as_bytes())
        .await
        .map_err(Error::KeyDerivationFailed)?;
    let pair = signing::derive(scheme, &signing::seed_from_vetkey(&vetkey, &keys.hedge_secret));
    Ok(SealedSigningKey {
        public_key: pair.public_key,
        sealed_secret: keys.decryption_key.seal(&path, &pair.secret_key),
    })
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io::Write};

    use flate2::{Compression, GzBuilder, write::GzEncoder};
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;
    use crate::api::{Error, RunResponse, RunResult, SignatureScheme};

    /// `finish_run`'s between-hook is ready immediately in this test. No IC await.
    fn ready<T>(fut: impl std::future::Future<Output = T>) -> T {
        use std::task::{Context, Poll, Waker};

        let waker = Waker::noop();
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("finish_run waited"),
        }
    }

    #[test]
    fn a_failed_guest_does_not_unseal_signing_keys() {
        let key = secrets::DecryptionKey::from_bytes([9; 32]);
        let vk = [4; 32];
        let scheme = SignatureScheme::Ed25519;
        let pair = signing::derive(scheme, &[5; 32]);
        let path = signing::derivation_path(&vk, scheme);
        let mut stored = store::SigningKeys::default();
        stored.insert_if_absent(
            scheme,
            store::SealedSigningKey {
                public_key: pair.public_key.clone(),
                sealed_secret: key.seal(&path, &pair.secret_key),
            },
        );
        let schemes = [scheme];
        let trap =
            wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start") unreachable))"#).unwrap();
        let exit = wat::parse_str(
            r#"(module
                (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                (memory (export "memory") 1)
                (func (export "_start") (call $exit (i32.const 3))))"#,
        )
        .unwrap();
        let ok = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start")))"#).unwrap();
        let writes = guest::STDOUT_LIMIT / 1024 + 1;
        let flood = wat::parse_str(format!(
            r#"(module
                (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (local $i i32)
                    (loop
                        (i32.store (i32.const 0) (i32.const 64))
                        (i32.store (i32.const 4) (i32.const 1024))
                        (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                        (local.set $i (i32.add (local.get $i) (i32.const 1)))
                        (br_if 0 (i32.lt_u (local.get $i) (i32.const {writes}))))
                    (call $exit (i32.const 0))))"#
        ))
        .unwrap();
        let drive = |wasm: &[u8]| {
            ready(super::sealed_sign::finish_run(
                &key,
                &vk,
                wasm,
                &stored,
                &schemes,
                guest::GuestInput {
                    stdin: Zeroizing::new(Vec::new()),
                    random_seed: [0; 32],
                },
                |ran| async move { Ok(ran) },
            ))
        };

        super::UNSEAL_COUNT.with(|count| count.set(0));
        let trapped = drive(&trap);
        assert!(matches!(trapped, Err(Error::GuestFailed(_))), "{trapped:?}");
        let exited = drive(&exit);
        assert_eq!(exited, Err(Error::GuestFailed("exited with status 3".to_string())));
        let too_big = drive(&flood);
        assert_eq!(too_big, Err(Error::OutputTooLarge));
        assert_eq!(
            super::UNSEAL_COUNT.with(Cell::get),
            0,
            "a guest that does not commit never unseals"
        );

        let response = drive(&ok).unwrap();
        assert_eq!(response.committed.as_slice(), b"");
        assert_eq!(super::UNSEAL_COUNT.with(Cell::get), 1);
        assert!(signing::verify(
            scheme,
            &pair.public_key,
            &response.committed,
            &response.signatures[0]
        ));
    }

    #[test]
    fn ecdsa_length_rule_rejects_before_unseal_and_allows_other_schemes() {
        let key = secrets::DecryptionKey::from_bytes([9; 32]);
        let vk = [4; 32];
        let mut stored = store::SigningKeys::default();
        let mut public_keys: [Vec<u8>; SignatureScheme::ALL.len()] = Default::default();
        for scheme in SignatureScheme::ALL {
            let pair = signing::derive(scheme, &[5; 32]);
            let path = signing::derivation_path(&vk, scheme);
            public_keys[super::scheme_slot(scheme)] = pair.public_key.clone();
            stored.insert_if_absent(
                scheme,
                store::SealedSigningKey {
                    public_key: pair.public_key,
                    sealed_secret: key.seal(&path, &pair.secret_key),
                },
            );
        }

        let cat = wat::parse_str(
            r#"(module
                (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (local $n i32)
                    (loop $copy
                        (i32.store (i32.const 0) (i32.const 64))
                        (i32.store (i32.const 4) (i32.const 1024))
                        (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
                        (local.set $n (i32.load (i32.const 8)))
                        (if (local.get $n)
                            (then
                                (i32.store (i32.const 4) (local.get $n))
                                (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                                (br $copy))))))"#,
        )
        .unwrap();

        let drive = |payload: &[u8], schemes: &[SignatureScheme]| {
            ready(super::sealed_sign::finish_run(
                &key,
                &vk,
                &cat,
                &stored,
                schemes,
                guest::GuestInput {
                    stdin: Zeroizing::new(payload.to_vec()),
                    random_seed: [0; 32],
                },
                |ran| async move { Ok(ran) },
            ))
        };

        let bad_payloads: [&[u8]; 3] = [&[], &[0xaa; 31], &[0xaa; 33]];
        super::UNSEAL_COUNT.with(|count| count.set(0));
        for payload in bad_payloads {
            // ECDSA alone fails before unseal.
            assert!(
                matches!(
                    drive(payload, &[SignatureScheme::Ecdsa_Secp256k1]),
                    Err(Error::InvalidOutput(_))
                ),
                "payload len {}",
                payload.len()
            );
            // Mixed list containing ECDSA fails as a whole before unseal.
            assert!(
                matches!(
                    drive(
                        payload,
                        &[
                            SignatureScheme::Ed25519,
                            SignatureScheme::Schnorr_Secp256k1,
                            SignatureScheme::Ecdsa_Secp256k1,
                            SignatureScheme::Falcon_1024,
                        ]
                    ),
                    Err(Error::InvalidOutput(_))
                ),
                "mixed payload len {}",
                payload.len()
            );
        }
        assert_eq!(
            super::UNSEAL_COUNT.with(Cell::get),
            0,
            "wrong-length ECDSA outputs must never unseal any key"
        );

        // Non-ECDSA schemes sign those exact payloads.
        for payload in bad_payloads {
            for scheme in [
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Ed25519,
                SignatureScheme::Falcon_1024,
            ] {
                let response = drive(payload, &[scheme]).unwrap();
                assert_eq!(response.committed.as_slice(), payload);
                assert!(signing::verify(
                    scheme,
                    &public_keys[super::scheme_slot(scheme)],
                    payload,
                    &response.signatures[0]
                ));
            }
        }

        // Valid 32-byte output succeeds for ECDSA alone and for a mixed list including ECDSA.
        super::UNSEAL_COUNT.with(|count| count.set(0));
        let valid = [0x33u8; 32];
        let single = drive(&valid, &[SignatureScheme::Ecdsa_Secp256k1]).unwrap();
        assert_eq!(single.committed.as_slice(), valid.as_slice());
        assert_eq!(super::UNSEAL_COUNT.with(Cell::get), 1);
        assert!(signing::verify(
            SignatureScheme::Ecdsa_Secp256k1,
            &public_keys[super::scheme_slot(SignatureScheme::Ecdsa_Secp256k1)],
            &valid,
            &single.signatures[0]
        ));

        let mixed = drive(&valid, &SignatureScheme::ALL).unwrap();
        assert_eq!(mixed.committed.as_slice(), valid.as_slice());
        assert_eq!(
            super::UNSEAL_COUNT.with(Cell::get),
            1 + SignatureScheme::ALL.len() as u32
        );
        for (scheme, sig) in SignatureScheme::ALL.into_iter().zip(&mixed.signatures) {
            assert!(signing::verify(
                scheme,
                &public_keys[super::scheme_slot(scheme)],
                &valid,
                sig
            ));
        }
    }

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
    fn run_takes_schemes_and_returns_signatures() {
        let service = __export_service();
        let request = candid_type_body(&service, "RunRequest");
        let response = candid_type_body(&service, "RunResponse");
        assert!(request.contains("schemes : vec SignatureScheme"), "{request}");
        assert!(!request.contains("scheme :"), "{request}");
        assert!(!request.contains("public_input"), "{request}");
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
    fn a_repeated_scheme_is_the_first_one_named_again() {
        assert_eq!(super::repeated_scheme(&[]), None);
        assert_eq!(super::repeated_scheme(&SignatureScheme::ALL), None);
        assert_eq!(
            super::repeated_scheme(&[
                SignatureScheme::Falcon_1024,
                SignatureScheme::Ed25519,
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Ed25519,
            ]),
            Some(SignatureScheme::Ed25519)
        );
    }

    #[test]
    fn an_empty_scheme_list_is_rejected_and_a_repeat_names_its_path() {
        assert_eq!(
            super::schemes_argument(&[]),
            Err(Error::InvalidArgument("schemes must name at least one".to_string()))
        );
        assert_eq!(super::schemes_argument(&SignatureScheme::ALL), Ok(()));
        assert_eq!(super::schemes_argument(&[SignatureScheme::Ed25519]), Ok(()));
        assert_eq!(
            super::schemes_argument(&[
                SignatureScheme::Falcon_1024,
                SignatureScheme::Ed25519,
                SignatureScheme::Ed25519,
            ]),
            Err(Error::InvalidArgument("scheme ed25519 is repeated".to_string()))
        );
    }

    #[test]
    fn public_keys_follow_the_requested_schemes() {
        let mut stored = super::store::SigningKeys::default();
        for (index, scheme) in SignatureScheme::ALL.into_iter().enumerate() {
            stored.insert_if_absent(
                scheme,
                super::store::SealedSigningKey {
                    public_key: vec![index as u8; 4],
                    sealed_secret: vec![0xff],
                },
            );
        }
        let schemes = [
            SignatureScheme::Ed25519,
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ecdsa_Secp256k1,
            SignatureScheme::Falcon_1024,
        ];
        let public_keys = super::public_keys_in_request_order(&stored, &schemes).unwrap();
        assert_eq!(public_keys.len(), schemes.len());
        for (scheme, key) in schemes.into_iter().zip(&public_keys) {
            assert_eq!(
                key.as_slice(),
                stored.get(scheme).unwrap().public_key.as_slice(),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn public_keys_takes_schemes_and_returns_keys() {
        let service = __export_service();
        let request = candid_type_body(&service, "PublicKeyRequest");
        assert!(request.contains("schemes : vec SignatureScheme"), "{request}");
        assert!(!request.contains("scheme :"), "{request}");
        let method = service
            .lines()
            .find(|line| line.contains("public_keys : (PublicKeyRequest) ->"))
            .unwrap_or_else(|| panic!("{service}"));
        let result_name = method
            .rsplit("-> (")
            .next()
            .and_then(|rest| rest.split(')').next())
            .unwrap_or_else(|| panic!("{method}"));
        let result = candid_type_body(&service, result_name);
        assert!(result.contains("Ok : vec blob"), "{result}");
        assert!(
            service.lines().all(|line| !line.contains("public_key : (")),
            "{service}"
        );
    }

    #[test]
    fn signatures_follow_the_requested_schemes() {
        let seed = [0x5a; 32];
        let message = [0x42u8; 32];
        let mut secrets: [Option<_>; SignatureScheme::ALL.len()] = Default::default();
        for scheme in SignatureScheme::ALL {
            secrets[super::scheme_slot(scheme)] = Some(signing::derive(scheme, &seed).secret_key);
        }
        let schemes = [
            SignatureScheme::Ed25519,
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ecdsa_Secp256k1,
            SignatureScheme::Falcon_1024,
        ];
        let signatures = super::signatures_in_request_order(&schemes, |scheme| {
            let secret = secrets[super::scheme_slot(scheme)].as_ref().unwrap();
            signing::sign(scheme, secret, &message).map_err(|error| Error::KeyDerivationFailed(error.to_string()))
        })
        .unwrap();
        assert_eq!(signatures.len(), schemes.len());
        for (scheme, signature) in schemes.into_iter().zip(&signatures) {
            let secret = secrets[super::scheme_slot(scheme)].as_ref().unwrap();
            let fresh = signing::sign(scheme, secret, &message).unwrap();
            assert_eq!(signature.as_slice(), fresh.as_slice(), "{scheme:?}");
        }
    }

    #[test]
    fn scheme_slots_cover_every_scheme_once() {
        let mut seen = [false; SignatureScheme::ALL.len()];
        for scheme in SignatureScheme::ALL {
            let slot = super::scheme_slot(scheme);
            assert!(slot < seen.len() && !seen[slot], "{scheme:?} slot {slot}");
            seen[slot] = true;
        }
    }

    #[test]
    fn signature_lists_that_fit_beside_a_full_stdout_are_the_ones_a_response_can_carry() {
        use candid::encode_one;

        assert!(super::signatures_fit(&[]));
        assert!(super::signatures_fit(&SignatureScheme::ALL));
        assert!(super::signatures_fit(&[
            SignatureScheme::Ed25519,
            SignatureScheme::Ed25519
        ]));

        for scheme in SignatureScheme::ALL {
            let count = largest_fitting(scheme);
            assert!(count >= 1, "{scheme:?}");
            let fitting = encode_one(sample_response(scheme, count)).expect("encode");
            assert!(
                fitting.len() <= super::RESPONSE_LIMIT,
                "{scheme:?} x {count} encoded to {} bytes",
                fitting.len()
            );
        }
        assert!(largest_fitting(SignatureScheme::Ed25519) > largest_fitting(SignatureScheme::Falcon_1024));
        assert!(!super::signatures_fit(&vec![
            SignatureScheme::Falcon_1024;
            largest_fitting(
                SignatureScheme::Falcon_1024
            ) + 1
        ]));
    }

    fn largest_fitting(scheme: SignatureScheme) -> usize {
        let mut low: usize = 0;
        let mut high: usize = 100_000;
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if super::signatures_fit(&vec![scheme; mid]) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    fn sample_response(scheme: SignatureScheme, count: usize) -> RunResult {
        let signature = serde_bytes::ByteBuf::from(vec![0u8; signing::signature_len(scheme)]);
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

    const S: [u8; 32] = [0x11; 32];
    const CANISTER_ID: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];

    fn raw_key() -> RawDecryptionKey {
        RawDecryptionKey::from_bytes([1; 32])
    }

    /// What a key seals a fixed secret to: equal outputs mean equal keys.
    fn seal_probe(key: &DecryptionKey) -> Vec<u8> {
        key.seal("v0/aa/ed25519", b"probe")
    }

    fn seal_secret(public_key: &[u8], canister_id: &[u8], secret: &[u8], rng_seed: u8) -> Vec<u8> {
        let mut rng = ChaCha20Rng::from_seed([rng_seed; 32]);
        hedge::seal_provision(public_key, canister_id, secret, &mut rng).unwrap()
    }

    fn unset_status(state: HedgeState) -> HedgeStatusResult {
        Ok(HedgeStatus {
            state,
            check_value: None,
        })
    }

    #[test]
    fn keys_are_ready_only_with_both_the_vetkd_key_and_s() {
        assert_eq!(ready(ready_keys()).err(), Some(Error::NotReady), "neither");

        DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Raw(raw_key()));
        assert_eq!(ready(ready_keys()).err(), Some(Error::NotReady), "DK0 without S");

        store::set_hedge_secret(S);
        DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Fetching);
        assert_eq!(
            ready(ready_keys()).err(),
            Some(Error::NotReady),
            "S while DK0 is fetching"
        );

        DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Raw(raw_key()));
        let keys = ready(ready_keys()).unwrap();
        assert_eq!(*keys.hedge_secret, S);
        assert_eq!(seal_probe(&keys.decryption_key), seal_probe(&raw_key().hedge(&S)));
        assert_ne!(
            seal_probe(&keys.decryption_key),
            seal_probe(&DecryptionKey::from_bytes([1; 32]))
        );
        assert!(
            DECRYPTION_KEY.with_borrow(|state| matches!(state, DecryptionKeyState::Ready(_))),
            "DK0 is dropped once S is mixed in"
        );
        assert!(Rc::ptr_eq(
            &ready(ready_keys()).unwrap().decryption_key,
            &keys.decryption_key
        ));
    }

    #[test]
    fn provision_sets_s_once_and_hedges_the_fetched_key() {
        PROVISIONING_KEY.with_borrow_mut(|state| *state = ProvisioningKeyState::Generating);
        assert_eq!(ready(provisioning_public_key()), Err(Error::NotReady));
        assert_eq!(
            current_hedge_status(),
            unset_status(HedgeState::WaitingForProvisioningKey)
        );
        assert_eq!(
            accept_hedge_secret(&CANISTER_ID, &[0; hedge::PROVISION_CIPHERTEXT_LEN]),
            Err(Error::NotReady)
        );
        assert_eq!(
            accept_hedge_secret(&CANISTER_ID, &[0; 1712]),
            Err(Error::InvalidArgument(
                "the sealed hedge secret must be 1713 bytes, got 1712".to_string()
            ))
        );

        let key = Box::new(hedge::EphemeralProvisioningKey::from_seed(&[0x21; 32]));
        let public_key = key.public_key().to_vec();
        PROVISIONING_KEY.with_borrow_mut(|state| *state = ProvisioningKeyState::Ready(key));
        DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Raw(raw_key()));
        assert_eq!(current_hedge_status(), unset_status(HedgeState::AwaitingSecret));
        assert_eq!(ready(provisioning_public_key()), Ok(public_key.clone()));

        let sealed = seal_secret(&public_key, &CANISTER_ID, &S, 0x33);
        let mut tampered = sealed.clone();
        tampered[hedge::PROVISION_CIPHERTEXT_LEN - 1] ^= 1;
        for (bytes, error) in [
            (tampered, Error::DecryptionFailed),
            (
                seal_secret(&public_key, &CANISTER_ID[..9], &S, 0x33),
                Error::DecryptionFailed,
            ),
            (
                seal_secret(&public_key, &CANISTER_ID, &S[..31], 0x33),
                wrong_sealed_length(1712),
            ),
        ] {
            assert_eq!(accept_hedge_secret(&CANISTER_ID, &bytes), Err(error));
            assert_eq!(store::hedge_record(), HedgeRecord::Unset);
            assert_eq!(current_hedge_status(), unset_status(HedgeState::AwaitingSecret));
        }

        assert_eq!(accept_hedge_secret(&CANISTER_ID, &sealed), Ok(ready_hedge_status(&S)));
        assert_eq!(store::hedge_record(), HedgeRecord::Provisioned(S));
        assert!(
            PROVISIONING_KEY.with_borrow(|state| matches!(state, ProvisioningKeyState::Missing)),
            "the provisioning key pair is dropped"
        );
        let hedged = DECRYPTION_KEY.with_borrow(|state| match state {
            DecryptionKeyState::Ready(key) => seal_probe(key),
            _ => panic!("the fetched DK0 is hedged when S lands"),
        });
        assert_eq!(hedged, seal_probe(&raw_key().hedge(&S)));
        assert_eq!(current_hedge_status(), Ok(ready_hedge_status(&S)));
        assert_eq!(
            accept_hedge_secret(&CANISTER_ID, &sealed),
            Err(Error::NotReady),
            "after S is set, provision waits for a freshly drawn provisioning key"
        );

        let next_key = Box::new(hedge::EphemeralProvisioningKey::from_seed(&[0x22; 32]));
        let next_public_key = next_key.public_key().to_vec();
        assert_ne!(next_public_key, public_key);
        PROVISIONING_KEY.with_borrow_mut(|state| *state = ProvisioningKeyState::Ready(next_key));
        assert_eq!(ready(provisioning_public_key()), Ok(next_public_key.clone()));
        assert_eq!(
            accept_hedge_secret(&CANISTER_ID, &sealed),
            Err(Error::DecryptionFailed),
            "ciphertext sealed to the dropped key does not open"
        );
        assert_eq!(
            accept_hedge_secret(&CANISTER_ID, &seal_secret(&next_public_key, &CANISTER_ID, &S, 0x34)),
            Ok(ready_hedge_status(&S)),
            "the same S sealed fresh to a new key returns Ok with the check value"
        );
        assert!(
            PROVISIONING_KEY.with_borrow(|state| matches!(state, ProvisioningKeyState::Missing)),
            "the key pair that opened S is dropped when provision succeeds"
        );
        let mismatch_key = Box::new(hedge::EphemeralProvisioningKey::from_seed(&[0x23; 32]));
        let mismatch_public_key = mismatch_key.public_key().to_vec();
        PROVISIONING_KEY.with_borrow_mut(|state| *state = ProvisioningKeyState::Ready(mismatch_key));
        assert_eq!(
            accept_hedge_secret(
                &CANISTER_ID,
                &seal_secret(&mismatch_public_key, &CANISTER_ID, &[0x12; 32], 0x35)
            ),
            Err(hedge_already_set_error())
        );
        assert_eq!(store::hedge_record(), HedgeRecord::Provisioned(S));
    }

    #[test]
    fn hedge_methods_are_updates_with_typed_results() {
        let service = __export_service();
        let method = |name: &str| {
            service
                .lines()
                .find(|line| line.trim_start().starts_with(&format!("{name} : (")))
                .unwrap_or_else(|| panic!("{name}: {service}"))
        };
        let result = |line: &str| {
            let name = line
                .rsplit("-> (")
                .next()
                .and_then(|rest| rest.split(')').next())
                .unwrap_or_else(|| panic!("{line}"));
            candid_type_body(&service, name)
        };

        for (name, argument, ok) in [
            ("provisioning_key", "()", "Ok : blob"),
            ("provision", "(blob)", "Ok : HedgeStatus"),
            ("hedge_status", "()", "Ok : HedgeStatus"),
        ] {
            let line = method(name);
            assert!(line.contains(&format!("{name} : {argument} -> (")), "{line}");
            assert!(!line.contains("query"), "{line}");
            let body = result(line);
            assert!(body.contains(ok) && body.contains("Err : Error"), "{body}");
        }

        let status = candid_type_body(&service, "HedgeStatus");
        assert!(status.contains("state : HedgeState"), "{status}");
        assert!(status.contains("check_value : opt blob"), "{status}");
        let state = candid_type_body(&service, "HedgeState");
        for label in ["WaitingForProvisioningKey", "AwaitingSecret", "Ready"] {
            assert!(state.contains(label), "{state}");
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn decode_wasm_module_passes_raw_bytes_unchanged() {
        let raw = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start")))"#).unwrap();
        assert_eq!(decode_wasm_module(raw.clone(), MAX_DECOMPRESSED_WASM_BYTES), Ok(raw));
        assert_eq!(decode_wasm_module(Vec::new(), MAX_DECOMPRESSED_WASM_BYTES), Ok(vec![]));
        assert_eq!(
            decode_wasm_module(vec![0x1f], MAX_DECOMPRESSED_WASM_BYTES),
            Ok(vec![0x1f])
        );
        assert_eq!(
            decode_wasm_module(b"not wasm".to_vec(), MAX_DECOMPRESSED_WASM_BYTES),
            Ok(b"not wasm".to_vec())
        );
    }

    #[test]
    fn decode_wasm_module_decompresses_single_and_multi_member_gzip() {
        let raw = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start")))"#).unwrap();
        let single = gzip(&raw);
        assert!(single.starts_with(&GZIP_MAGIC));
        let decoded = decode_wasm_module(single, MAX_DECOMPRESSED_WASM_BYTES).unwrap();
        assert_eq!(decoded, raw);
        assert_eq!(module_hash(&decoded), module_hash(&raw));

        let mid = raw.len() / 2;
        let mut multi = gzip(&raw[..mid]);
        multi.extend_from_slice(&gzip(&raw[mid..]));
        assert_eq!(decode_wasm_module(multi, MAX_DECOMPRESSED_WASM_BYTES), Ok(raw.clone()));

        let mut with_header = GzBuilder::new()
            .filename("guest.wasm")
            .comment("wasi command")
            .extra(vec![1, 2, 3, 4])
            .write(Vec::new(), Compression::best());
        with_header.write_all(&raw).unwrap();
        let with_header = with_header.finish().unwrap();
        assert_eq!(decode_wasm_module(with_header, MAX_DECOMPRESSED_WASM_BYTES), Ok(raw));

        assert_eq!(decode_wasm_module(gzip(b""), MAX_DECOMPRESSED_WASM_BYTES), Ok(vec![]));
    }

    #[test]
    fn decode_wasm_module_rejects_corrupt_truncated_and_trailing_bytes() {
        let raw = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start")))"#).unwrap();
        let valid = gzip(&raw);

        let mut bad_crc = valid.clone();
        let len = bad_crc.len();
        bad_crc[len - 8] ^= 0xff;

        let mut bad_isize = valid.clone();
        bad_isize[len - 1] ^= 0x01;

        let mut bad_body = valid.clone();
        bad_body[12] ^= 0xff;

        let mut trailing_byte = valid.clone();
        trailing_byte.push(0x00);

        let mut trailing_text = valid.clone();
        trailing_text.extend_from_slice(b"trailing non-gzip bytes");

        let mut trailing_truncated_member = valid.clone();
        trailing_truncated_member.extend_from_slice(&GZIP_MAGIC);

        for (label, input) in [
            ("magic only", GZIP_MAGIC.to_vec()),
            ("bad method", vec![0x1f, 0x8b, 0x00, 0, 0, 0, 0, 0, 0, 0]),
            ("truncated header", valid[..6].to_vec()),
            ("truncated body", valid[..valid.len() - 10].to_vec()),
            ("truncated trailer", valid[..valid.len() - 1].to_vec()),
            ("bad crc32", bad_crc),
            ("bad isize", bad_isize),
            ("corrupt deflate body", bad_body),
            ("trailing byte", trailing_byte),
            ("trailing text", trailing_text),
            ("trailing truncated member", trailing_truncated_member),
        ] {
            let err = decode_wasm_module(input, MAX_DECOMPRESSED_WASM_BYTES).unwrap_err();
            assert!(err.starts_with("invalid gzipped Wasm:"), "{label}: {err}");
        }
    }

    #[test]
    fn decode_wasm_module_enforces_decompressed_size_limit() {
        let limit = 64 * 1024;
        let exact = vec![0x5a; limit];
        assert_eq!(decode_wasm_module(gzip(&exact), limit), Ok(exact.clone()));

        let over = vec![0x5a; limit + 1];
        let err = decode_wasm_module(gzip(&over), limit).unwrap_err();
        assert_eq!(err, format!("decompressed Wasm exceeds {limit} bytes"));

        let mut exact_with_trailing = gzip(&exact);
        exact_with_trailing.push(0xaa);
        assert!(decode_wasm_module(exact_with_trailing, limit).is_err());

        let mut exact_bad_crc = gzip(&exact);
        let idx = exact_bad_crc.len() - 8;
        exact_bad_crc[idx] ^= 1;
        assert!(decode_wasm_module(exact_bad_crc, limit).is_err());

        let mut exact_plus_empty = gzip(&exact);
        exact_plus_empty.extend_from_slice(&gzip(b""));
        assert_eq!(decode_wasm_module(exact_plus_empty, limit), Ok(exact.clone()));

        let mut exact_plus_one = gzip(&exact);
        exact_plus_one.extend_from_slice(&gzip(b"x"));
        assert_eq!(
            decode_wasm_module(exact_plus_one, limit),
            Err(format!("decompressed Wasm exceeds {limit} bytes"))
        );

        let chunk = gzip(&vec![0u8; 1024 * 1024]);
        let mut bomb = Vec::new();
        for _ in 0..16 {
            bomb.extend_from_slice(&chunk);
        }
        assert!(bomb.len() < 64 * 1024, "compressed bomb is tiny ({} bytes)", bomb.len());
        assert_eq!(
            decode_wasm_module(bomb, MAX_DECOMPRESSED_WASM_BYTES),
            Err(format!("decompressed Wasm exceeds {MAX_DECOMPRESSED_WASM_BYTES} bytes"))
        );
    }
}
