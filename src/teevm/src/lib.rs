//! teeVM canister: deploys WASI guest programs, runs them on private input, and signs their
//! stdout under keys bound to the module VK.

pub mod api;
mod billing;
pub mod envelope;
mod guest;
mod program_canister;
pub use teevm_hedge as hedge;
pub mod program;
mod secrets;
pub mod signing;
mod store;
mod vetkd;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    io::Read,
    rc::Rc,
    time::Duration,
};

#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

/// Single-threaded critical-section implementation required by `p384`'s lazy basepoint table on
/// wasm32.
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
use ic_cdk::call::{CallRejected, RejectCode};
use ic_cdk::{init, post_upgrade, query, update};
use ic_cdk_management_canister::raw_rand;
use lzma_rust2::XzReader;
use serde_bytes::ByteBuf;
use zeroize::Zeroizing;

use crate::{
    api::{
        AttestationKeyResponse, AttestationKeyResult, DeployRequest, DeployResponse, DeployResult, Error,
        HedgeStatusResult, InitArgs, MAX_RUN_INSTRUCTIONS, ModuleMetadata, ModuleMetadataRequest, ModuleMetadataResult,
        PrepareError, PrepareRequest, PrepareResponse, PrepareResult, Prices, ProvisionResult, ProvisioningKeyResult,
        PublicKeyRequest, PublicKeyResponse, PublicKeyResult, RunRequest, RunResponse, RunResult, SetPricesResult,
        SignatureScheme, Signed,
    },
    secrets::{DecryptionKey, RawDecryptionKey},
    store::{Config, DeployedModule, ModuleV0, SealedAttestationKey, UpdatableModule, Vk},
};

/// The module VK: BLAKE3 of the raw Wasm bytes.
pub fn module_hash(wasm: &[u8]) -> Vk {
    *blake3::hash(wasm).as_bytes()
}

/// Transforms a WASI preview 1 guest module with exported memory so host-side Wasmtime tests can
/// run it through the exact program-canister shim without PocketIC.
#[doc(hidden)]
#[cfg(not(target_family = "wasm"))]
pub fn transform_guest_for_host(wasm: &[u8], caller: &[u8]) -> Result<Vec<u8>, String> {
    guest::validate(wasm)?;
    guest::transform_guest_for_host(wasm, caller)
}

/// Gzip magic header (RFC 1952). Valid Wasm begins with `\0asm`, so this never collides.
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// XZ magic header (`\xfd7zXZ\0`). Valid Wasm begins with `\0asm`, so this never collides.
const XZ_MAGIC: [u8; 6] = [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];

/// Maximum decompressed Wasm module size accepted by `deploy` (10 MiB).
///
/// Aligns with the IC single-message Wasm limit: allows compressed WASI modules larger than the
/// 2 MiB ingress limit while bounding heap allocation and instruction cost against bombs.
pub const MAX_DECOMPRESSED_WASM_BYTES: usize = 10 * 1024 * 1024;

/// Maximum per-block LZMA2 decoder memory budget for XZ decompression (16 MiB).
///
/// Supports `xz -6` (8 MiB dictionary) while rejecting oversized dictionary headers before
/// allocation.
pub const MAX_XZ_MEMORY_KIB: u32 = 16 * 1024;

fn read_bounded_wasm<R: Read>(mut decoder: R, limit: usize, error_prefix: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|error| format!("{error_prefix}: {error}"))?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > limit {
            return Err(format!("decompressed Wasm exceeds {limit} bytes"));
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Returns raw Wasm bytes, streaming-decompressing RFC 1952 gzip or XZ input up to `limit` bytes.
fn decode_wasm_module(bytes: Vec<u8>, limit: usize) -> Result<Vec<u8>, String> {
    if bytes.starts_with(&GZIP_MAGIC) {
        read_bounded_wasm(MultiGzDecoder::new(bytes.as_slice()), limit, "invalid gzipped Wasm")
    } else if bytes.starts_with(&XZ_MAGIC) {
        read_bounded_wasm(
            XzReader::new_mem_limit(bytes.as_slice(), true, MAX_XZ_MEMORY_KIB),
            limit,
            "invalid xz-compressed Wasm",
        )
    } else {
        Ok(bytes)
    }
}

enum DecryptionKeyState {
    Missing,
    Fetching,
    /// `DK₀` (and `AS₀` until the attestation key is stored), held until S is set.
    Raw {
        decryption_key: RawDecryptionKey,
        attestation_seed: Option<Zeroizing<[u8; 32]>>,
    },
    /// `DK'`. `AS'` is never kept here: it is hedged, expanded into the Falcon-1024 attestation
    /// key pair, sealed under `DK'`, stored in stable memory, and dropped in the same step.
    Ready(Rc<DecryptionKey>),
}

thread_local! {
    static DECRYPTION_KEY: RefCell<DecryptionKeyState> = const { RefCell::new(DecryptionKeyState::Missing) };
    static DECRYPTION_KEY_FETCH_SCHEDULED: Cell<bool> = const { Cell::new(false) };
    static DECRYPTION_KEY_FETCH_FAILURES: Cell<u32> = const { Cell::new(0) };
    /// Earliest IC timestamp (ns) when a retry may start after a failed decryption-key vetKD fetch.
    static DECRYPTION_KEY_NEXT_FETCH_AT_NS: Cell<u64> = const { Cell::new(0) };
    /// Synthetic clock for native unit tests where `ic0::time` is unavailable.
    #[cfg(not(target_family = "wasm"))]
    static TEST_TIME_NS: Cell<u64> = const { Cell::new(0) };
    /// Synthetic `certified_data` commitment for native unit tests where `ic0::certified_data_set`
    /// and `ic0::data_certificate_*` are unavailable.
    #[cfg(not(target_family = "wasm"))]
    static TEST_CERTIFIED_DATA: RefCell<Option<[u8; 32]>> = const { RefCell::new(None) };
    /// Counts signing-seed unseals so a test can see that a failed guest never unseals it.
    #[cfg(test)]
    static UNSEAL_COUNT: Cell<u32> = const { Cell::new(0) };
}

fn current_time_ns() -> u64 {
    #[cfg(target_family = "wasm")]
    {
        ic_cdk::api::time()
    }
    #[cfg(not(target_family = "wasm"))]
    {
        TEST_TIME_NS.with(Cell::get)
    }
}

fn certify_attestation_key(public_key: &[u8]) {
    let commitment = signing::certified_attestation_key_hash(public_key);
    #[cfg(target_family = "wasm")]
    ic_cdk::api::certified_data_set(commitment);
    #[cfg(not(target_family = "wasm"))]
    TEST_CERTIFIED_DATA.with_borrow_mut(|slot| *slot = Some(commitment));
}

fn current_data_certificate() -> Option<Vec<u8>> {
    #[cfg(target_family = "wasm")]
    {
        ic_cdk::api::data_certificate()
    }
    #[cfg(not(target_family = "wasm"))]
    {
        TEST_CERTIFIED_DATA.with_borrow(|slot| slot.map(|bytes| bytes.to_vec()))
    }
}

#[cfg(test)]
fn note_unseal() {
    UNSEAL_COUNT.with(|count| count.set(count.get().saturating_add(1)));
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

/// What a call that derives or opens keys needs: `DK'`.
struct ReadyKeys {
    decryption_key: Rc<DecryptionKey>,
}

/// `DK'` when both `DK₀` and S are already held. Never calls vetKD, `raw_rand`, or
/// `vetkd_public_key`.
fn held_decryption_key() -> Result<Rc<DecryptionKey>, Error> {
    let hedge = hedge::canister::load(&store::HedgeSlot).ok_or(Error::NotReady)?;
    hedge_decryption_key(hedge.as_bytes()).ok_or(Error::NotReady)
}

fn require_decryption_key() -> Result<(), Error> {
    held_decryption_key().map(|_| ())
}

/// `DK'`. Returns `NotReady` before any charge until both `DK₀` and S are held.
/// Used by `deploy` and `prepare`; `public_keys` and `run` use [`held_decryption_key`] instead,
/// and `attestation_key` is a query over certified data that never fetches vetKD.
async fn ready_keys() -> Result<ReadyKeys, Error> {
    if !hedge::canister::is_ready(&store::HedgeSlot) {
        return Err(Error::NotReady);
    }
    if claim_decryption_key_fetch(current_time_ns())
        && let Err(error) = fetch_decryption_key().await
    {
        schedule_decryption_key_fetch_after_failure(current_time_ns());
        return Err(error);
    }
    let decryption_key = held_decryption_key()?;
    Ok(ReadyKeys { decryption_key })
}

/// Hedges `AS₀` with S into `AS'`, derives the canister-wide Falcon-1024 attestation key pair,
/// seals the secret key under `DK'`, stores the pair in stable memory, certifies its public key
/// in IC `certified_data`, and drops `AS'` and the secret key immediately.
fn derive_and_store_attestation_key(decryption_key: &DecryptionKey, raw_attestation_seed: &[u8; 32], hedge: &[u8; 32]) {
    if let Some(stored) = store::attestation_key() {
        certify_attestation_key(&stored.public_key);
        return;
    }
    let seed = signing::hedge_seed(raw_attestation_seed, hedge);
    let pair = signing::derive(SignatureScheme::Fn_Dsa_1024_V0_4_0, &seed);
    let sealed_secret_key = decryption_key.seal(signing::ATTESTATION_KEY_PATH, &pair.secret_key);
    let stored = store::set_attestation_key_if_absent(SealedAttestationKey {
        public_key: pair.public_key,
        sealed_secret_key,
    });
    certify_attestation_key(&stored.public_key);
}

/// `DK'` once `DK₀` is fetched. The first call mixes in S, generates/seals/stores the canister
/// attestation key if not yet stored, and drops `DK₀`, `AS₀`, and `AS'` immediately.
fn hedge_decryption_key(secret: &[u8; 32]) -> Option<Rc<DecryptionKey>> {
    DECRYPTION_KEY.with_borrow_mut(|state| match state {
        DecryptionKeyState::Ready(decryption_key) => Some(decryption_key.clone()),
        DecryptionKeyState::Raw {
            decryption_key: raw,
            attestation_seed,
        } => {
            let key = Rc::new(raw.hedge(secret));
            if let Some(raw_seed) = attestation_seed.take() {
                derive_and_store_attestation_key(&key, &raw_seed, secret);
            }
            *state = DecryptionKeyState::Ready(key.clone());
            Some(key)
        }
        DecryptionKeyState::Missing | DecryptionKeyState::Fetching => None,
    })
}

/// Marks `DK₀` as fetching unless it is held, a fetch is already running, or a previous failure's
/// backoff cooldown has not elapsed yet.
fn claim_decryption_key_fetch(now_ns: u64) -> bool {
    if now_ns < DECRYPTION_KEY_NEXT_FETCH_AT_NS.with(Cell::get) {
        return false;
    }
    DECRYPTION_KEY.with_borrow_mut(|state| {
        let missing = matches!(state, DecryptionKeyState::Missing);
        if missing {
            *state = DecryptionKeyState::Fetching;
        }
        missing
    })
}

/// Fetches the single canister-wide vetKey (`teevm:decryption-key`, `v0`) after
/// [`claim_decryption_key_fetch`], deriving `DK₀` and (when no attestation key is stored yet)
/// `AS₀` from that same vetKey. When S is already provisioned, hedges `AS₀`, generates/seals/stores
/// the attestation key, and drops `AS'` immediately.
async fn fetch_decryption_key() -> Result<(), Error> {
    let _guard = FetchGuard;
    let key_name = store::config().vetkd_key_name;
    let vetkey = vetkd::derive_vetkey(&key_name, vetkd::DECRYPTION_KEY_CONTEXT, vetkd::DECRYPTION_KEY_INPUT)
        .await
        .map_err(Error::KeyDerivationFailed)?;
    let raw = RawDecryptionKey::from_vetkey(&vetkey);
    let raw_attestation_seed = store::attestation_key()
        .is_none()
        .then(|| signing::raw_attestation_seed_from_vetkey(&vetkey));
    let next = match hedge::canister::load(&store::HedgeSlot) {
        Some(secret) => {
            let key = Rc::new(raw.hedge(secret.as_bytes()));
            if let Some(raw_seed) = raw_attestation_seed {
                derive_and_store_attestation_key(&key, &raw_seed, secret.as_bytes());
            }
            DecryptionKeyState::Ready(key)
        }
        None => DecryptionKeyState::Raw {
            decryption_key: raw,
            attestation_seed: raw_attestation_seed,
        },
    };
    DECRYPTION_KEY.with_borrow_mut(|state| *state = next);
    DECRYPTION_KEY_FETCH_FAILURES.with(|failures| failures.set(0));
    DECRYPTION_KEY_NEXT_FETCH_AT_NS.with(|next_at| next_at.set(0));
    Ok(())
}

/// Delay after `failures` unsuccessful fetch attempts: 1s, 2s, 4s, … capped at 64s.
fn retry_delay(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(6);
    Duration::from_secs(1).saturating_mul(1_u32 << shift)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecryptionKeyTimerStep {
    FetchNow,
    WaitForInFlight,
    WaitForBackoff(Duration),
    AlreadyHeld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecryptionKeyTimerOutcome {
    Fetched,
    Failed,
    InFlight,
    Backoff(Duration),
    AlreadyHeld,
}

fn decryption_key_held() -> bool {
    DECRYPTION_KEY.with_borrow(|state| matches!(state, DecryptionKeyState::Raw { .. } | DecryptionKeyState::Ready(_)))
}

fn record_decryption_key_fetch_failure(now_ns: u64) -> Duration {
    let delay = DECRYPTION_KEY_FETCH_FAILURES.with(|failures| {
        let next = failures.get().saturating_add(1);
        failures.set(next);
        retry_delay(next)
    });
    let delay_ns = u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX);
    DECRYPTION_KEY_NEXT_FETCH_AT_NS.with(|next_at| next_at.set(now_ns.saturating_add(delay_ns)));
    delay
}

fn reserve_decryption_key_fetch_timer() -> bool {
    if decryption_key_held() {
        return false;
    }
    DECRYPTION_KEY_FETCH_SCHEDULED.with(|scheduled| {
        if scheduled.get() {
            false
        } else {
            scheduled.set(true);
            true
        }
    })
}

fn begin_decryption_key_timer_step(now_ns: u64) -> DecryptionKeyTimerStep {
    let next_at = DECRYPTION_KEY_NEXT_FETCH_AT_NS.with(Cell::get);
    DECRYPTION_KEY.with_borrow_mut(|state| match state {
        DecryptionKeyState::Missing => {
            if now_ns < next_at {
                DecryptionKeyTimerStep::WaitForBackoff(Duration::from_nanos(next_at - now_ns))
            } else {
                *state = DecryptionKeyState::Fetching;
                DecryptionKeyTimerStep::FetchNow
            }
        }
        DecryptionKeyState::Fetching => DecryptionKeyTimerStep::WaitForInFlight,
        DecryptionKeyState::Raw { .. } | DecryptionKeyState::Ready(_) => DecryptionKeyTimerStep::AlreadyHeld,
    })
}

fn complete_decryption_key_timer_step(outcome: DecryptionKeyTimerOutcome, now_ns: u64) -> Option<Duration> {
    DECRYPTION_KEY_FETCH_SCHEDULED.with(|scheduled| scheduled.set(false));
    match outcome {
        DecryptionKeyTimerOutcome::Fetched | DecryptionKeyTimerOutcome::AlreadyHeld => {
            DECRYPTION_KEY_FETCH_FAILURES.with(|failures| failures.set(0));
            DECRYPTION_KEY_NEXT_FETCH_AT_NS.with(|next_at| next_at.set(0));
            None
        }
        DecryptionKeyTimerOutcome::Failed => Some(record_decryption_key_fetch_failure(now_ns)),
        DecryptionKeyTimerOutcome::InFlight => {
            let failures = DECRYPTION_KEY_FETCH_FAILURES.with(Cell::get);
            Some(retry_delay(failures.max(1)))
        }
        DecryptionKeyTimerOutcome::Backoff(remaining) => Some(remaining),
    }
}

fn decryption_key_retry_after_ingress_failure(now_ns: u64) -> Option<Duration> {
    if decryption_key_held() {
        return None;
    }
    let delay = record_decryption_key_fetch_failure(now_ns);
    if DECRYPTION_KEY_FETCH_SCHEDULED.with(Cell::get) {
        return None;
    }
    Some(delay)
}

fn schedule_decryption_key_fetch_after_failure(now_ns: u64) {
    if let Some(delay) = decryption_key_retry_after_ingress_failure(now_ns) {
        schedule_decryption_key_fetch(delay);
    }
}

/// Fetches `DK₀` right after install or upgrade, retrying on failure with backoff.
fn schedule_decryption_key_fetch(delay: Duration) {
    if !reserve_decryption_key_fetch_timer() {
        return;
    }
    ic_cdk_timers::set_timer(delay, async {
        let outcome = match begin_decryption_key_timer_step(current_time_ns()) {
            DecryptionKeyTimerStep::FetchNow => match fetch_decryption_key().await {
                Ok(()) => DecryptionKeyTimerOutcome::Fetched,
                Err(error) => {
                    ic_cdk::println!("teevm: fetching the decryption key failed: {error:?}");
                    DecryptionKeyTimerOutcome::Failed
                }
            },
            DecryptionKeyTimerStep::WaitForInFlight => DecryptionKeyTimerOutcome::InFlight,
            DecryptionKeyTimerStep::WaitForBackoff(remaining) => DecryptionKeyTimerOutcome::Backoff(remaining),
            DecryptionKeyTimerStep::AlreadyHeld => DecryptionKeyTimerOutcome::AlreadyHeld,
        };
        if let Some(next_delay) = complete_decryption_key_timer_step(outcome, current_time_ns()) {
            schedule_decryption_key_fetch(next_delay);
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
        stable_format_version: store::STABLE_FORMAT_VERSION,
    });
    schedule_decryption_key_fetch(Duration::ZERO);
}

fn validate_upgrade_config(config: &Config, args: Option<&InitArgs>) -> Result<(), String> {
    if config.stable_format_version != store::STABLE_FORMAT_VERSION {
        return Err(format!(
            "incompatible stable-memory format version {} (expected {}); reinstall instead",
            config.stable_format_version,
            store::STABLE_FORMAT_VERSION
        ));
    }
    if let Some(args) = args
        && args.vetkd_key_name != config.vetkd_key_name
    {
        return Err(format!(
            "vetkd_key_name is fixed at install (`{}`); changing it would orphan every sealed signing seed",
            config.vetkd_key_name
        ));
    }
    Ok(())
}

#[post_upgrade]
fn post_upgrade(args: Option<InitArgs>) {
    let config = store::config();
    if let Err(reason) = validate_upgrade_config(&config, args.as_ref()) {
        ic_cdk::trap(reason);
    }
    if let Some(stored) = store::attestation_key() {
        certify_attestation_key(&stored.public_key);
    }
    schedule_decryption_key_fetch(Duration::ZERO);
}

/// Derives the module's hedged signing seed `SS'` once via vetKD and seals it under `DK'`.
async fn derive_sealed_signing_seed(decryption_key: &DecryptionKey, vk: &Vk) -> Result<Vec<u8>, Error> {
    let path = signing::seed_path(vk);
    let key_name = store::config().vetkd_key_name;
    ic_cdk::println!("signing seed vetKD");
    let vetkey = vetkd::derive_vetkey(&key_name, vetkd::SIGNING_KEY_CONTEXT, path.as_bytes())
        .await
        .map_err(Error::KeyDerivationFailed)?;
    let hedge = hedge::canister::load(&store::HedgeSlot).ok_or(Error::NotReady)?;
    let seed = signing::seed_from_vetkey(&vetkey, hedge.as_bytes());
    Ok(decryption_key.seal(&path, &*seed))
}

/// Returns the canister-wide Falcon-1024 (`fn-dsa-1024-v0-4-0`) attestation verifying key and its
/// IC state-tree certificate as an uncharged query. Returns `NotReady` until `S` is provisioned
/// and the attestation key is stored.
#[query]
fn attestation_key() -> AttestationKeyResult {
    if !hedge::canister::is_ready(&store::HedgeSlot) {
        return Err(Error::NotReady);
    }
    let stored = store::attestation_key().ok_or(Error::NotReady)?;
    let certificate = current_data_certificate()
        .ok_or_else(|| Error::InvalidArgument("attestation_key must be called as a query".to_string()))?;
    Ok(AttestationKeyResponse {
        public_key: ByteBuf::from(stored.public_key),
        certificate: ByteBuf::from(certificate),
    })
}

fn map_hedge_error(action: &str, error: hedge::canister::HedgeError) -> Error {
    match error {
        hedge::canister::HedgeError::NotReady => Error::NotReady,
        hedge::canister::HedgeError::Unauthorized => Error::Unauthorized(format!("only a controller can {action}")),
        hedge::canister::HedgeError::DecryptionFailed => Error::DecryptionFailed,
        hedge::canister::HedgeError::InvalidArgument(message) => Error::InvalidArgument(message),
    }
}

fn map_provisioning_key_error(error: hedge::canister::HedgeError) -> Error {
    match error {
        hedge::canister::HedgeError::InvalidArgument(message) => Error::KeyDerivationFailed(message),
        other => map_hedge_error("read the provisioning key", other),
    }
}

fn hedge_if_provisioned() {
    if let Some(secret) = hedge::canister::load(&store::HedgeSlot) {
        hedge_decryption_key(secret.as_bytes());
    }
}

/// The key to seal S to. Controller-only and uncharged. The client verifies the certificate on
/// this update's reply before it seals S.
#[update]
async fn provisioning_key() -> ProvisioningKeyResult {
    hedge::canister::provisioning_key()
        .await
        .map(ByteBuf::from)
        .map_err(map_provisioning_key_error)
}

/// Sets S from `sealed`, S sealed to the provisioning key for this canister. Controller-only and
/// uncharged. S is write-once: provisioning the same S again returns `Ok` with the check value,
/// and a different S is refused.
#[update]
fn provision(sealed: ByteBuf) -> ProvisionResult {
    let status = hedge::canister::provision(&store::HedgeSlot, &sealed)
        .map_err(|error| map_hedge_error("provision the hedge secret", error))?;
    hedge_if_provisioned();
    Ok(status)
}

/// Controller-only and uncharged.
#[update]
fn hedge_status() -> HedgeStatusResult {
    hedge::canister::hedge_status(&store::HedgeSlot).map_err(|error| map_hedge_error("read the hedge status", error))
}

fn parse_bytes32(field: &str, bytes: &ByteBuf) -> Result<[u8; 32], Error> {
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidArgument(format!("{field} must be 32 bytes, got {}", bytes.len())))
}

#[query]
fn prices() -> Prices {
    store::prices()
}

/// Updates the active prices persisted in stable memory. Controller-only and uncharged.
#[update]
fn set_prices(prices: Prices) -> SetPricesResult {
    if !ic_cdk::api::is_controller(&ic_cdk::api::msg_caller()) {
        return Err(Error::Unauthorized("only a controller can set prices".to_string()));
    }
    if let Err(message) = prices.validate(MAX_DECOMPRESSED_WASM_BYTES) {
        return Err(Error::InvalidArgument(message.to_string()));
    }
    store::set_prices(prices);
    Ok(prices)
}

#[update]
async fn deploy(request: DeployRequest) -> DeployResult {
    let caller = billing::caller()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let prices = store::prices();
    match request.signed {
        None => deploy_immutable(caller, prices, vk, request.wasm_module.into_vec()).await,
        Some(signed) => deploy_signed(caller, prices, vk, request.wasm_module.into_vec(), signed).await,
    }
}

/// Deploys an immutable module: charges and decompresses `bytes`, validates WASI compliance,
/// checks `vk == BLAKE3(wasm)`, and derives and seals `SS'` once via vetKD if `vk` is new.
async fn deploy_immutable(caller: Principal, prices: Prices, vk: Vk, bytes: Vec<u8>) -> DeployResult {
    if matches!(store::get_module(&vk), Some(DeployedModule::Updatable(_))) {
        return Err(signed_required());
    }
    let keys = ready_keys().await?;
    let (wasm, charge) = charge_wasm_bytes(caller, prices, bytes).await?;
    charge.finish(deploy_immutable_charged(vk, wasm, keys).await).await
}

async fn deploy_immutable_charged(vk: Vk, wasm: Vec<u8>, keys: ReadyKeys) -> Result<DeployResponse, Settle> {
    #[cfg(target_family = "wasm")]
    let before_prepare = execution_instructions();
    guest::validate(&wasm).map_err(Error::InvalidModule)?;
    if module_hash(&wasm) != vk {
        return Err(Settle::Bill(Error::InvalidArgument(
            "vk does not match the wasm".to_string(),
        )));
    }
    let prepared = program_canister::prepare(&wasm)?;
    #[cfg(target_family = "wasm")]
    ic_cdk::println!(
        "deploy prepare instructions {}",
        execution_instructions().saturating_sub(before_prepare)
    );
    let response = DeployResponse {
        vk: ByteBuf::from(vk.to_vec()),
    };
    if store::contains_module(&vk) {
        return keep_immutable(vk, &wasm, &prepared, response).await;
    }
    let sealed_signing_seed = derive_sealed_signing_seed(&keys.decryption_key, &vk)
        .await
        .map_err(Settle::Unused)?;
    let _guard = program_canister::guard_vk(&vk).await;
    if store::contains_module(&vk) {
        drop(sealed_signing_seed);
        drop(_guard);
        return keep_immutable(vk, &wasm, &prepared, response).await;
    }
    let id = program_canister::install(None, &prepared, program_canister::InstallMode::Keep)
        .await
        .map_err(settle_install)?;
    let stored = store::insert_module_if_absent(
        vk,
        DeployedModule::V0(ModuleV0 {
            wasm: Vec::new(),
            sealed_signing_seed,
            canister: id.as_slice().to_vec(),
        }),
    );
    if !stored && matches!(store::get_module(&vk), Some(DeployedModule::Updatable(_))) {
        return Err(Settle::Bill(signed_required()));
    }
    Ok(response)
}

async fn keep_immutable(
    vk: Vk,
    wasm: &[u8],
    prepared: &program_canister::Prepared,
    response: DeployResponse,
) -> Result<DeployResponse, Settle> {
    let _guard = program_canister::guard_vk(&vk).await;
    match store::get_module(&vk) {
        Some(DeployedModule::Updatable(_)) => Err(Settle::Bill(signed_required())),
        Some(DeployedModule::V0(module)) => {
            let same = if module.canister.is_empty() {
                module.wasm == wasm
            } else {
                module_hash(wasm) == vk
            };
            if !same {
                return Err(Settle::Bill(Error::InvalidArgument(
                    "vk does not match the wasm".to_string(),
                )));
            }
            let id = program_canister::install(
                program_principal(&module.canister),
                prepared,
                program_canister::InstallMode::Keep,
            )
            .await
            .map_err(settle_install)?;
            if module.canister.as_slice() != id.as_slice() {
                let mut module = module;
                module.canister = id.as_slice().to_vec();
                module.wasm.clear();
                if !store::replace_module(&vk, DeployedModule::V0(module)) {
                    return Err(Settle::Bill(Error::ModuleNotFound));
                }
            }
            Ok(response)
        }
        None => Err(Settle::Bill(Error::ModuleNotFound)),
    }
}

async fn deploy_signed(caller: Principal, prices: Prices, vk: Vk, bytes: Vec<u8>, signed: Signed) -> DeployResult {
    let scheme = signed.signature_scheme;
    let public_key = signed.public_key.as_slice();
    program::validate_public_key(scheme, public_key).map_err(Error::InvalidArgument)?;
    let previous_hash = match signed.previous_hash.as_ref() {
        None => None,
        Some(bytes) => Some(parse_bytes32("previous_hash", bytes)?),
    };
    let exact_fields = match store::get_module(&vk) {
        Some(DeployedModule::Updatable(module)) => signed_fields_match(&module, &signed, previous_hash),
        _ => false,
    };
    let updating = if exact_fields {
        true
    } else {
        match store::get_module(&vk) {
            None => {
                if vk != program::updatable_vk(scheme, public_key) {
                    return Err(Error::InvalidArgument("vk does not match the signing key".to_string()));
                }
                require_initial_version(signed.version)?;
                require_previous_hash(previous_hash.as_ref(), None)?;
                false
            }
            Some(DeployedModule::V0(_)) => return Err(signed_forbidden()),
            Some(DeployedModule::Updatable(module)) => {
                reject_stale_update(&module, scheme, public_key, signed.version)?;
                require_previous_hash(previous_hash.as_ref(), Some(&module))?;
                true
            }
        }
    };
    let ready = if updating { None } else { Some(ready_keys().await?) };
    let (wasm, charge) = charge_wasm_bytes(caller, prices, bytes).await?;
    charge
        .finish(deploy_signed_charged(vk, wasm, signed, previous_hash, exact_fields, updating, ready).await)
        .await
}

async fn deploy_signed_charged(
    vk: Vk,
    wasm: Vec<u8>,
    signed: Signed,
    previous_hash: Option<[u8; 32]>,
    exact_fields: bool,
    updating: bool,
    ready: Option<ReadyKeys>,
) -> Result<DeployResponse, Settle> {
    let scheme = signed.signature_scheme;
    let public_key = signed.public_key.as_slice();
    #[cfg(target_family = "wasm")]
    let before_prepare = execution_instructions();
    guest::validate(&wasm).map_err(Error::InvalidModule)?;
    let code_hash = module_hash(&wasm);
    let prepared = program_canister::prepare(&wasm)?;
    #[cfg(target_family = "wasm")]
    ic_cdk::println!(
        "deploy prepare instructions {}",
        execution_instructions().saturating_sub(before_prepare)
    );
    if exact_fields && updatable_wasm_matches(store::get_module(&vk).as_ref(), &wasm) {
        return keep_updatable(vk, &wasm, &signed, previous_hash, &prepared).await;
    }
    if updating {
        let _guard = program_canister::guard_vk(&vk).await;
        if let Some(DeployedModule::Updatable(module)) = store::get_module(&vk)
            && signed_fields_match(&module, &signed, previous_hash)
            && updatable_wasm_matches(Some(&DeployedModule::Updatable(module)), &wasm)
        {
            drop(_guard);
            return keep_updatable(vk, &wasm, &signed, previous_hash, &prepared).await;
        }
        let current = current_updatable(&vk)?;
        reject_stale_update(&current, scheme, public_key, signed.version)?;
        require_previous_hash(previous_hash.as_ref(), Some(&current))?;
        verify_signed(
            scheme,
            public_key,
            signed.version,
            &code_hash,
            previous_hash.as_ref(),
            signed.signature.as_slice(),
        )?;
        let id = program_canister::install(
            program_principal(&current.canister),
            &prepared,
            program_canister::InstallMode::Replace,
        )
        .await
        .map_err(settle_install)?;
        let replaced = store::replace_module(
            &vk,
            DeployedModule::Updatable(UpdatableModule {
                version: signed.version,
                signature_scheme: scheme,
                public_key: signed.public_key.into_vec(),
                signature: signed.signature.into_vec(),
                previous_hash: previous_hash.map(|hash| hash.to_vec()),
                wasm: Vec::new(),
                sealed_signing_seed: current.sealed_signing_seed,
                canister: id.as_slice().to_vec(),
                code_hash: code_hash.to_vec(),
            }),
        );
        if !replaced {
            return Err(Settle::Bill(Error::ModuleNotFound));
        }
    } else {
        let Some(ready) = ready else {
            return Err(Settle::Bill(Error::KeyDerivationFailed(
                "a first updatable deploy holds the decryption key".to_string(),
            )));
        };
        verify_signed(
            scheme,
            public_key,
            signed.version,
            &code_hash,
            previous_hash.as_ref(),
            signed.signature.as_slice(),
        )?;
        let sealed_signing_seed = derive_sealed_signing_seed(&ready.decryption_key, &vk)
            .await
            .map_err(Settle::Unused)?;
        let _guard = program_canister::guard_vk(&vk).await;
        match store::get_module(&vk) {
            None => {}
            Some(DeployedModule::V0(_)) => return Err(Settle::Bill(signed_forbidden())),
            Some(DeployedModule::Updatable(module))
                if signed_fields_match(&module, &signed, previous_hash)
                    && updatable_wasm_matches(Some(&DeployedModule::Updatable(module.clone())), &wasm) =>
            {
                drop(sealed_signing_seed);
                drop(_guard);
                return keep_updatable(vk, &wasm, &signed, previous_hash, &prepared).await;
            }
            Some(DeployedModule::Updatable(_)) => {
                return Err(Settle::Bill(Error::InvalidArgument(
                    "updatable module is already deployed".to_string(),
                )));
            }
        }
        let id = program_canister::install(None, &prepared, program_canister::InstallMode::Keep)
            .await
            .map_err(settle_install)?;
        let stored = store::insert_module_if_absent(
            vk,
            DeployedModule::Updatable(UpdatableModule {
                version: signed.version,
                signature_scheme: scheme,
                public_key: signed.public_key.into_vec(),
                signature: signed.signature.into_vec(),
                previous_hash: previous_hash.map(|hash| hash.to_vec()),
                wasm: Vec::new(),
                sealed_signing_seed,
                canister: id.as_slice().to_vec(),
                code_hash: code_hash.to_vec(),
            }),
        );
        if !stored {
            return match store::get_module(&vk) {
                Some(DeployedModule::V0(_)) => Err(Settle::Bill(signed_forbidden())),
                _ => Err(Settle::Bill(Error::InvalidArgument(
                    "updatable module is already deployed".to_string(),
                ))),
            };
        }
    }
    Ok(DeployResponse {
        vk: ByteBuf::from(vk.to_vec()),
    })
}

fn signed_fields_match(module: &UpdatableModule, signed: &Signed, previous_hash: Option<[u8; 32]>) -> bool {
    module.version == signed.version
        && module.signature_scheme == signed.signature_scheme
        && module.public_key.as_slice() == signed.public_key.as_slice()
        && module.signature.as_slice() == signed.signature.as_slice()
        && match (module.previous_hash.as_deref(), previous_hash) {
            (None, None) => true,
            (Some(stored), Some(requested)) => stored == requested,
            _ => false,
        }
}

fn updatable_wasm_matches(module: Option<&DeployedModule>, wasm: &[u8]) -> bool {
    let Some(DeployedModule::Updatable(module)) = module else {
        return false;
    };
    if module.canister.is_empty() {
        module.wasm == wasm
    } else {
        module.code_hash.as_slice() == module_hash(wasm)
    }
}

async fn keep_updatable(
    vk: Vk,
    wasm: &[u8],
    signed: &Signed,
    previous_hash: Option<[u8; 32]>,
    prepared: &program_canister::Prepared,
) -> Result<DeployResponse, Settle> {
    let _guard = program_canister::guard_vk(&vk).await;
    let Some(DeployedModule::Updatable(module)) = store::get_module(&vk) else {
        return Err(Settle::Bill(Error::ModuleNotFound));
    };
    if !signed_fields_match(&module, signed, previous_hash) {
        return Err(Settle::Bill(Error::InvalidArgument(
            "updatable module is already deployed".to_string(),
        )));
    }
    if !updatable_wasm_matches(Some(&DeployedModule::Updatable(module.clone())), wasm) {
        return Err(Settle::Bill(Error::InvalidArgument(
            "previous wasm hash is required to replace a deployed module".to_string(),
        )));
    }
    let id = program_canister::install(
        program_principal(&module.canister),
        prepared,
        program_canister::InstallMode::Keep,
    )
    .await
    .map_err(settle_install)?;
    if module.canister.as_slice() != id.as_slice() {
        let mut module = module;
        if module.code_hash.is_empty() {
            module.code_hash = module_hash(wasm).to_vec();
        }
        module.canister = id.as_slice().to_vec();
        module.wasm.clear();
        if !store::replace_module(&vk, DeployedModule::Updatable(module)) {
            return Err(Settle::Bill(Error::ModuleNotFound));
        }
    }
    Ok(DeployResponse {
        vk: ByteBuf::from(vk.to_vec()),
    })
}

fn signed_required() -> Error {
    Error::InvalidArgument("signed is required for an updatable module".to_string())
}

fn signed_forbidden() -> Error {
    Error::InvalidArgument("signed is not allowed for an immutable module".to_string())
}

fn frozen_module() -> Error {
    Error::InvalidArgument("updatable module is frozen".to_string())
}

enum Settle {
    Bill(Error),
    Unused(Error),
}

impl From<Error> for Settle {
    fn from(error: Error) -> Self {
        Settle::Bill(error)
    }
}

fn settle_install(error: program_canister::InstallError) -> Settle {
    match error {
        program_canister::InstallError::Module(error) => Settle::Bill(error),
        program_canister::InstallError::Platform(error) => Settle::Unused(error),
    }
}

struct DeployCharge {
    caller: Principal,
    reserved: u64,
}

impl DeployCharge {
    async fn finish(self, outcome: Result<DeployResponse, Settle>) -> DeployResult {
        if self.reserved > 0 {
            match &outcome {
                Err(Settle::Unused(_)) => settle_unused(self.caller, self.reserved).await,
                Ok(_) | Err(Settle::Bill(_)) => settle_spent(self.caller, self.reserved).await,
            }
        }
        match outcome {
            Ok(response) => Ok(response),
            Err(Settle::Bill(error) | Settle::Unused(error)) => Err(error),
        }
    }
}

async fn charge_wasm_bytes(
    caller: Principal,
    prices: Prices,
    bytes: Vec<u8>,
) -> Result<(Vec<u8>, DeployCharge), Error> {
    if prices.deploy_base > 0 {
        billing::charge(caller, prices.deploy_base).await?;
    }
    let wasm = if bytes.starts_with(&GZIP_MAGIC) || bytes.starts_with(&XZ_MAGIC) {
        #[cfg(target_family = "wasm")]
        let before_decode = execution_instructions();
        match decode_wasm_module(bytes, MAX_DECOMPRESSED_WASM_BYTES).map_err(Error::InvalidModule) {
            Ok(wasm) => {
                #[cfg(target_family = "wasm")]
                ic_cdk::println!(
                    "deploy decode instructions {}",
                    execution_instructions().saturating_sub(before_decode)
                );
                wasm
            }
            Err(error) => {
                settle_spent(caller, prices.deploy_base).await;
                return Err(error);
            }
        }
    } else {
        bytes
    };
    let total = prices.deploy(wasm.len());
    let byte_fee = total.saturating_sub(prices.deploy_base);
    if byte_fee > 0
        && let Err(error) = billing::charge(caller, byte_fee).await
    {
        settle_spent(caller, prices.deploy_base).await;
        return Err(error);
    }
    Ok((
        wasm,
        DeployCharge {
            caller,
            reserved: total,
        },
    ))
}

fn require_initial_version(version: u32) -> Result<(), Error> {
    if version >= 1 {
        Ok(())
    } else {
        Err(Error::InvalidArgument(format!(
            "version must be at least 1, got {version}"
        )))
    }
}

fn reject_lower_version(version: u32, current: u32) -> Result<(), Error> {
    if version >= current {
        Ok(())
    } else {
        Err(Error::InvalidArgument(format!(
            "version must not be lower than {current}, got {version}"
        )))
    }
}

fn reject_stale_update(
    module: &UpdatableModule,
    scheme: SignatureScheme,
    public_key: &[u8],
    version: u32,
) -> Result<(), Error> {
    if module.version == program::FROZEN_VERSION {
        return Err(frozen_module());
    }
    if module.signature_scheme != scheme {
        return Err(Error::InvalidArgument(
            "signature scheme does not match the stored scheme".to_string(),
        ));
    }
    if module.public_key.as_slice() != public_key {
        return Err(Error::InvalidArgument(
            "public key does not match the stored key".to_string(),
        ));
    }
    reject_lower_version(version, module.version)
}

fn stored_code_hash(module: &UpdatableModule) -> Result<[u8; 32], Error> {
    if module.canister.is_empty() {
        Ok(module_hash(&module.wasm))
    } else {
        module
            .code_hash
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidModule("a canister-backed module is missing its code hash".to_string()))
    }
}

fn require_previous_hash(previous: Option<&[u8; 32]>, module: Option<&UpdatableModule>) -> Result<(), Error> {
    match (module, previous) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(Error::InvalidArgument(
            "previous wasm hash is not allowed on the first deploy".to_string(),
        )),
        (Some(_), None) => Err(Error::InvalidArgument(
            "previous wasm hash is required to replace a deployed module".to_string(),
        )),
        (Some(module), Some(previous)) => match stored_code_hash(module) {
            Ok(hash) if hash == *previous => Ok(()),
            Ok(_) => Err(Error::InvalidArgument(
                "previous wasm hash does not match the deployed module".to_string(),
            )),
            Err(error) => Err(error),
        },
    }
}

fn verify_signed(
    scheme: SignatureScheme,
    public_key: &[u8],
    version: u32,
    code_hash: &[u8; 32],
    previous_hash: Option<&[u8; 32]>,
    signature: &[u8],
) -> Result<(), Error> {
    let message = program::signed_message(version, code_hash, previous_hash);
    if signing::verify_deploy(scheme, public_key, &message, signature) {
        Ok(())
    } else {
        Err(Error::InvalidArgument("signature did not verify".to_string()))
    }
}

fn current_updatable(vk: &Vk) -> Result<UpdatableModule, Error> {
    match store::get_module(vk) {
        None => Err(Error::ModuleNotFound),
        Some(DeployedModule::V0(_)) => Err(signed_forbidden()),
        Some(DeployedModule::Updatable(module)) => Ok(module),
    }
}

#[query]
fn module_metadata(request: ModuleMetadataRequest) -> ModuleMetadataResult {
    let vk = parse_bytes32("vk", &request.vk)?;
    match store::get_module(&vk).ok_or(Error::ModuleNotFound)? {
        DeployedModule::V0(_) => Ok(ModuleMetadata::Immutable),
        DeployedModule::Updatable(module) => Ok(ModuleMetadata::Updatable {
            version: module.version,
            signature_scheme: module.signature_scheme,
            public_key: ByteBuf::from(module.public_key),
            previous_hash: module.previous_hash.map(ByteBuf::from),
            signature: ByteBuf::from(module.signature),
        }),
    }
}

/// Derives nonce-scoped public keys for a deployed module locally, signs them with the canister
/// attestation key, and settles the reservation to the instructions executed.
#[update]
async fn public_keys(request: PublicKeyRequest) -> PublicKeyResult {
    let caller = billing::caller()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let signing_nonce = parse_bytes32("signing_nonce", &request.signing_nonce)?;
    schemes_argument(&request.schemes)?;
    let key = held_decryption_key()?;
    let sealed_signing_seed = match store::get_module(&vk).ok_or(Error::ModuleNotFound)? {
        DeployedModule::V0(module) => module.sealed_signing_seed,
        DeployedModule::Updatable(module) => module.sealed_signing_seed,
    };

    let prices = store::prices();
    let Some(cap) = prices.public_keys_reservation(MAX_RUN_INSTRUCTIONS) else {
        return Err(Error::BillingFailed(
            "the public_keys price does not fit in a 64-bit balance".to_string(),
        ));
    };
    let attestation_key = store::attestation_key().ok_or(Error::NotReady)?;
    if cap > 0 {
        billing::charge(caller, cap).await?;
    }
    let signing_rand = match consensus_signing_rand().await {
        Ok(tape) => tape,
        Err(error) => {
            settle_reservation(
                caller,
                cap,
                "public_keys",
                |n| prices.public_keys(n),
                PriorInstructions::NONE,
            )
            .await;
            return Err(error);
        }
    };
    let canister_id = ic_cdk::api::canister_self();
    let response = match sealed_sign::public_keys(
        &key,
        &vk,
        &sealed_signing_seed,
        &attestation_key.sealed_secret_key,
        &signing_nonce,
        canister_id.as_slice(),
        &request.schemes,
        &signing_rand,
    ) {
        Ok(response) => response,
        Err(error) => {
            drop(signing_rand);
            settle_spent(caller, cap).await;
            return Err(error);
        }
    };
    drop(signing_rand);
    settle_reservation(
        caller,
        cap,
        "public_keys",
        |n| prices.public_keys(n),
        PriorInstructions::NONE,
    )
    .await;
    Ok(response)
}

/// Returns the HPKE public key for `(vk, nonce)`, carrying the key inside `PrepareError` when
/// `vk` is not deployed yet. Charges `prices.prepare` when non-zero; with the default `0` price,
/// skips calling the ledger while still requiring an authenticated caller.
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
    let prices = store::prices();

    if prices.prepare > 0 {
        billing::charge(caller, prices.prepare).await.map_err(without_key)?;
        settle_spent(caller, prices.prepare).await;
    }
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

/// The IC response limit. A run's stdout is capped at [`guest::STDOUT_LIMIT`], and the signature
/// map has to fit in what remains.
const RESPONSE_LIMIT: usize = 2 * 1024 * 1024;
/// Candid framing around the stdout blob and the signature map, with slack for the reply envelope.
const RESPONSE_ENVELOPE: usize = 1024;
/// Longest LEB128 length prefix Candid uses for a blob, variant index, or vector.
const CANDID_LEN_PREFIX: usize = 5;

const fn all_signatures_fit() -> bool {
    let mut total = guest::STDOUT_LIMIT.saturating_add(RESPONSE_ENVELOPE);
    let mut i = 0;
    while i < SignatureScheme::ALL.len() {
        let entry = CANDID_LEN_PREFIX
            .saturating_add(signing::signature_len(SignatureScheme::ALL[i]))
            .saturating_add(CANDID_LEN_PREFIX);
        total = total.saturating_add(entry);
        i += 1;
    }
    total = total.saturating_add(CANDID_LEN_PREFIX);
    total <= RESPONSE_LIMIT
}

const _: () = assert!(all_signatures_fit());

pub(crate) fn guest_rejection(rejected: &CallRejected) -> Error {
    if rejected.raw_reject_code() == RejectCode::SysUnknown as u32 {
        return Error::GuestFailed("the guest call's result is unknown".to_string());
    }
    if rejected.raw_reject_code() == RejectCode::SysTransient as u32 {
        return Error::GuestFailed("the guest call was not performed".to_string());
    }
    let message = rejected.reject_message();
    let lower = message.to_ascii_lowercase();
    if lower.contains("instruction") && lower.contains("limit") {
        return Error::GuestFailed("the guest hit the instruction limit".to_string());
    }
    if message.is_empty() {
        return Error::GuestFailed("the guest trapped".to_string());
    }
    Error::GuestFailed(format!("the guest trapped: {message}"))
}

fn module_canister(module: &DeployedModule) -> Result<Principal, Error> {
    let bytes = match module {
        DeployedModule::V0(module) => &module.canister,
        DeployedModule::Updatable(module) => &module.canister,
    };
    program_principal(bytes)
        .ok_or_else(|| Error::InvalidModule("module has no program canister; redeploy it to run".to_string()))
}

fn module_sealed_signing_seed(module: DeployedModule) -> Vec<u8> {
    match module {
        DeployedModule::V0(module) => module.sealed_signing_seed,
        DeployedModule::Updatable(module) => module.sealed_signing_seed,
    }
}

/// Reserves `prices.run_reservation`, decrypts the caller's private input, executes the deployed
/// Wasm module in its program canister, signs raw stdout under `(vk, signing_nonce, scheme)`, and
/// settles the reservation against guest instructions executed.
#[update]
async fn run(request: RunRequest) -> RunResult {
    let caller = billing::caller()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let nonce = parse_bytes32("nonce", &request.nonce)?;
    let signing_nonce = parse_bytes32("signing_nonce", &request.signing_nonce)?;
    schemes_argument(&request.schemes)?;
    let precommitted = parse_committed(request.committed.as_ref(), &request.schemes)?;
    require_decryption_key()?;

    match store::get_module(&vk) {
        Some(module) => {
            module_canister(&module)?;
        }
        None => return Err(Error::ModuleNotFound),
    }

    let prices = store::prices();
    let Some(cap) = prices.reservation() else {
        return Err(Error::BillingFailed(
            "the run reservation does not fit in a 64-bit balance".to_string(),
        ));
    };
    if cap > 0 {
        billing::charge(caller, cap).await?;
    }
    let key = match held_decryption_key() {
        Ok(key) => key,
        Err(error) => {
            settle_spent(caller, cap).await;
            return Err(error);
        }
    };
    let Some(private_input) = key.open_input(&vk, &nonce, caller.as_slice(), &request.encrypted_input) else {
        drop(key);
        settle_used(caller, cap, prices.run_base).await;
        return Err(Error::DecryptionFailed);
    };
    let random_seed = Zeroizing::new(key.guest_random_seed(&vk, &private_input));
    drop(key);
    let (sealed_signing_seed, canister) = match store::get_module(&vk) {
        Some(module) => match module_canister(&module) {
            Ok(canister) => (module_sealed_signing_seed(module), canister),
            Err(error) => {
                settle_spent(caller, cap).await;
                return Err(error);
            }
        },
        None => {
            settle_spent(caller, cap).await;
            return Err(Error::ModuleNotFound);
        }
    };
    ic_cdk::println!("run loading");
    let stdin = Zeroizing::new(private_input.to_vec());
    let seed = Zeroizing::new(*random_seed);
    drop(private_input);
    drop(random_seed);
    let (guard, _) = program_canister::guard_canister(canister).await;
    let before = program_canister::cycle_balance(canister).await;
    let guest_call = program_canister::call_exec(canister, &seed, stdin.as_slice()).await;
    drop(stdin);
    drop(seed);
    let reply = match guest_call.result {
        Ok(reply) => {
            if let Some(before) = before {
                program_canister::replenish_spent(canister, before, reply.instructions).await;
            }
            drop(guard);
            reply
        }
        Err(error) => {
            if guest_call.never_ran {
                drop(guard);
                program_canister::top_up_one_run(canister).await;
                settle_unused(caller, cap).await;
            } else {
                let inferred = program_canister::settle_trap_cycles(canister, before).await;
                drop(guard);
                let used = match inferred {
                    Some(instructions) => {
                        ic_cdk::println!("run instructions {instructions}");
                        prices.run(instructions)
                    }
                    None => prices.run(MAX_RUN_INSTRUCTIONS),
                };
                settle_used(caller, cap, used).await;
            }
            return Err(error);
        }
    };
    let guest_instructions = reply.instructions;
    let committed = match sealed_sign::commit_output(&request.schemes, precommitted, reply.output) {
        Ok(committed) => committed,
        Err(error) => {
            ic_cdk::println!("run instructions {guest_instructions}");
            settle_used(caller, cap, prices.run(guest_instructions)).await;
            return Err(error);
        }
    };

    let signing_rand = if schemes_use_aux_rand(&request.schemes) {
        ic_cdk::println!("run raw_rand");
        match consensus_signing_rand().await {
            Ok(tape) => Some(tape),
            Err(error) => {
                ic_cdk::println!("run instructions {guest_instructions}");
                settle_used(caller, cap, prices.run(guest_instructions)).await;
                return Err(error);
            }
        }
    } else {
        None
    };

    let sign_result = {
        let key = held_decryption_key();
        key.and_then(|key| {
            let rand = match signing_rand.as_deref() {
                Some(tape) => sealed_sign::SigningRand::Tape(tape),
                None => sealed_sign::SigningRand::Absent,
            };
            sealed_sign::sign_committed(
                committed,
                &request.schemes,
                &key,
                &vk,
                &sealed_signing_seed,
                &signing_nonce,
                rand,
            )
        })
    };
    drop(signing_rand);
    ic_cdk::println!("run instructions {guest_instructions}");
    settle_used(caller, cap, prices.run(guest_instructions)).await;
    sign_result
}

/// `committed` is optional except for ECDSA, which requires a 32-byte digest that is not zero
/// modulo the secp256k1 order.
///
/// A missing ECDSA `committed`, a wrong-length ECDSA `committed`, an ECDSA `committed` that is
/// zero modulo the order (32 zero bytes or the order's own 32-byte encoding), or a value larger
/// than [`guest::STDOUT_LIMIT`] is `InvalidArgument` and is not charged. Whenever `committed` is
/// provided, the guest's stdout must equal it after the guest returns, regardless of scheme.
fn parse_committed<'a>(
    committed: Option<&'a ByteBuf>,
    schemes: &BTreeSet<SignatureScheme>,
) -> Result<Option<&'a [u8]>, Error> {
    let needs_ecdsa = schemes.contains(&SignatureScheme::Ecdsa_Secp256k1);
    match committed {
        Some(bytes) if needs_ecdsa => {
            if bytes.len() != signing::ECDSA_MESSAGE_LEN {
                return Err(Error::InvalidArgument(format!(
                    "committed must be {} bytes for ecdsa-secp256k1, got {}",
                    signing::ECDSA_MESSAGE_LEN,
                    bytes.len()
                )));
            }
            if signing::ecdsa_prehash_is_zero(bytes) {
                return Err(Error::InvalidArgument(
                    "committed must not be zero modulo the secp256k1 order for ecdsa-secp256k1".to_string(),
                ));
            }
            Ok(Some(bytes.as_slice()))
        }
        Some(bytes) if bytes.len() > guest::STDOUT_LIMIT => Err(Error::InvalidArgument(format!(
            "committed must be at most {} bytes, got {}",
            guest::STDOUT_LIMIT,
            bytes.len()
        ))),
        Some(bytes) => Ok(Some(bytes.as_slice())),
        None if needs_ecdsa => Err(Error::InvalidArgument(
            "committed is required for ecdsa-secp256k1".to_string(),
        )),
        None => Ok(None),
    }
}

async fn consensus_signing_rand() -> Result<Zeroizing<[u8; 32]>, Error> {
    let bytes = Zeroizing::new(
        raw_rand()
            .await
            .map_err(|error| Error::KeyDerivationFailed(format!("raw_rand: {error}")))?,
    );
    let tape: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::KeyDerivationFailed(format!("raw_rand returned {} bytes", bytes.len())))?;
    Ok(Zeroizing::new(tape))
}

fn execution_instructions() -> u64 {
    ic_cdk::api::performance_counter(ic_cdk::api::PerformanceCounterType::InstructionCounter)
}

struct PriorInstructions(u64);

impl PriorInstructions {
    const NONE: Self = Self(0);
}

/// Settles `reserved` against the price of the instructions just run. `used == reserved` when
/// that price is at least the charge, so a fully used call still releases its reservation.
/// A failed settle leaves the reservation in place. The debit stands.
async fn settle_reservation(
    caller: Principal,
    reserved: u64,
    label: &str,
    price: impl FnOnce(u64) -> u64,
    prior: PriorInstructions,
) {
    let instructions = execution_instructions().saturating_add(prior.0);
    ic_cdk::println!("{label} instructions {instructions}");
    settle_used(caller, reserved, price(instructions)).await;
}

/// Settles `reserved` to `used.min(reserved)`. Skips the ledger when `reserved == 0`.
/// A failed settle leaves the reservation in place. The debit stands.
async fn settle_used(caller: Principal, reserved: u64, used: u64) {
    if reserved == 0 {
        return;
    }
    let used = used.min(reserved);
    if let Err(error) = billing::settle(caller, reserved, used).await {
        ic_cdk::println!("teevm: settling the reservation failed: {error:?}");
    }
}

/// Releases a charge that was fully used. Credits nothing.
/// A failed settle leaves the reservation in place.
async fn settle_spent(caller: Principal, amount: u64) {
    if amount == 0 {
        return;
    }
    if let Err(error) = billing::settle(caller, amount, amount).await {
        ic_cdk::println!("teevm: settling the charge failed: {error:?}");
    }
}

/// Releases a reservation that was not used. `used` is 0.
async fn settle_unused(caller: Principal, reserved: u64) {
    if reserved == 0 {
        return;
    }
    if let Err(error) = billing::settle(caller, reserved, 0).await {
        ic_cdk::println!("teevm: settling the reservation failed: {error:?}");
    }
}

fn program_principal(bytes: &[u8]) -> Option<Principal> {
    if bytes.is_empty() {
        None
    } else {
        Principal::try_from(bytes).ok()
    }
}

/// Guest commit, and the only path that unseals a module's signing seed for signing.
///
/// Nothing outside this module can construct [`Committed`], and
/// [`Committed::unseal_seed`] requires one, so an unseal written into `run` before the guest does
/// not compile. [`public_keys`] returns only public halves and the canister attestation.
mod sealed_sign {
    use super::{
        BTreeMap, BTreeSet, ByteBuf, DecryptionKey, Error, PublicKeyResponse, RunResponse, SignatureScheme, Vk,
        program_canister::GuestOutput, signing,
    };
    use zeroize::Zeroizing;

    /// Stdout the guest committed, after it passes the output checks for the requested schemes.
    pub(super) struct Committed {
        stdout: Vec<u8>,
    }

    impl Committed {
        /// Fails when the guest exited non-zero, wrote too much, emitted a non-32-byte ECDSA
        /// output, emitted an ECDSA digest that is zero modulo the secp256k1 order, or did not
        /// match a caller-supplied `committed` value. Does not unseal the module's signing seed.
        fn from_output(
            output: GuestOutput,
            schemes: &BTreeSet<SignatureScheme>,
            precommitted: Option<&[u8]>,
        ) -> Result<Self, Error> {
            let stdout = match output {
                GuestOutput::Stdout(stdout) => stdout,
                GuestOutput::Exit(code) => return Err(Error::GuestFailed(format!("exited with status {code}"))),
                GuestOutput::OutputTooLarge => return Err(Error::OutputTooLarge),
            };
            if schemes.contains(&SignatureScheme::Ecdsa_Secp256k1) {
                if precommitted.is_none() {
                    return Err(Error::InvalidOutput("ecdsa-secp256k1 requires committed".to_string()));
                }
                if stdout.len() != signing::ECDSA_MESSAGE_LEN {
                    return Err(Error::InvalidOutput(format!(
                        "ecdsa-secp256k1 requires a {}-byte output, got {}",
                        signing::ECDSA_MESSAGE_LEN,
                        stdout.len()
                    )));
                }
            }
            if let Some(expected) = precommitted
                && stdout.as_slice() != expected
            {
                return Err(Error::InvalidOutput("output does not match committed".to_string()));
            }
            if schemes.contains(&SignatureScheme::Ecdsa_Secp256k1) && signing::ecdsa_prehash_is_zero(&stdout) {
                return Err(Error::InvalidOutput(
                    "ecdsa-secp256k1 output is zero modulo the secp256k1 order".to_string(),
                ));
            }
            Ok(Self { stdout })
        }

        /// Unseals the module's hedged signing seed `SS'` for this committed stdout. Callers
        /// outside this module cannot build a [`Committed`], so they cannot unseal the seed before
        /// the guest has committed.
        fn unseal_seed(&self, key: &DecryptionKey, vk: &Vk, sealed_seed: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
            let _proof = self;
            #[cfg(test)]
            super::note_unseal();
            unseal_signing_seed(key, vk, sealed_seed)
        }
    }

    fn unseal_signing_seed(key: &DecryptionKey, vk: &Vk, sealed_seed: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let unsealed = key
            .unseal(&signing::seed_path(vk), sealed_seed)
            .ok_or_else(|| Error::KeyDerivationFailed("failed to unseal module signing seed".to_string()))?;
        if unsealed.len() != 32 {
            return Err(Error::KeyDerivationFailed(format!(
                "stored signing seed must be 32 bytes, got {}",
                unsealed.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&unsealed);
        Ok(seed)
    }

    fn unseal_attestation_secret_key(
        key: &DecryptionKey,
        sealed_secret_key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        key.unseal(signing::ATTESTATION_KEY_PATH, sealed_secret_key)
            .ok_or_else(|| Error::KeyDerivationFailed("failed to unseal attestation secret key".to_string()))
    }

    /// Public halves for `(vk, schemes, signing_nonce)` keyed by scheme, plus a Falcon-1024
    /// attestation from the canister's attestation key bound to `canister_id`. Derived and signed
    /// locally from the stored sealed secrets; secrets are dropped before returning.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn public_keys(
        key: &DecryptionKey,
        vk: &Vk,
        sealed_seed: &[u8],
        sealed_attestation_secret_key: &[u8],
        signing_nonce: &[u8; 32],
        canister_id: &[u8],
        schemes: &BTreeSet<SignatureScheme>,
        signing_rand: &[u8; 32],
    ) -> Result<PublicKeyResponse, Error> {
        let keys = {
            let seed = unseal_signing_seed(key, vk, sealed_seed)?;
            let mut out = BTreeMap::new();
            for &scheme in schemes {
                let mixed = signing::mix_signing_nonce(&seed, scheme, signing_nonce);
                let pair = signing::derive(scheme, &mixed);
                out.insert(scheme, ByteBuf::from(pair.public_key));
            }
            out
        };
        let message =
            signing::public_keys_attestation_message(vk, signing_nonce, canister_id, &keys).ok_or_else(|| {
                Error::KeyDerivationFailed("failed to encode public_keys attestation message".to_string())
            })?;
        let attestation = {
            let secret = unseal_attestation_secret_key(key, sealed_attestation_secret_key)?;
            let aux = signing::signing_aux(signing_rand, SignatureScheme::Fn_Dsa_1024_V0_4_0);
            signing::sign_public_keys_attestation(&secret, &message, &aux)
                .map_err(|error| Error::KeyDerivationFailed(error.to_string()))?
        };
        Ok(PublicKeyResponse {
            keys,
            attestation: ByteBuf::from(attestation),
        })
    }

    #[derive(Clone, Copy)]
    pub(super) enum SigningRand<'a> {
        Absent,
        Tape(&'a [u8; 32]),
    }

    /// Builds a [`Committed`] from a finished program canister reply. Does not unseal the signing
    /// seed.
    pub(super) fn commit_output(
        schemes: &BTreeSet<SignatureScheme>,
        precommitted: Option<&[u8]>,
        output: GuestOutput,
    ) -> Result<Committed, Error> {
        Committed::from_output(output, schemes, precommitted)
    }

    pub(super) fn sign_committed(
        committed: Committed,
        schemes: &BTreeSet<SignatureScheme>,
        key: &DecryptionKey,
        vk: &Vk,
        sealed_seed: &[u8],
        signing_nonce: &[u8; 32],
        signing_rand: SigningRand<'_>,
    ) -> Result<RunResponse, Error> {
        if let SigningRand::Absent = signing_rand
            && super::schemes_use_aux_rand(schemes)
        {
            return Err(Error::KeyDerivationFailed("missing signing tape".to_string()));
        }
        let seed = committed.unseal_seed(key, vk, sealed_seed)?;
        let mut signatures = BTreeMap::new();
        for &scheme in schemes {
            let mixed = signing::mix_signing_nonce(&seed, scheme, signing_nonce);
            let pair = signing::derive(scheme, &mixed);
            let aux = scheme_aux(scheme, signing_rand)?;
            let signature = sign_stdout(scheme, &pair.secret_key, &committed.stdout, &aux)?;
            signatures.insert(scheme, ByteBuf::from(signature));
        }
        Ok(RunResponse {
            committed: ByteBuf::from(committed.stdout),
            signatures,
        })
    }

    fn scheme_aux(scheme: SignatureScheme, signing_rand: SigningRand<'_>) -> Result<Zeroizing<[u8; 32]>, Error> {
        match (scheme.uses_aux_rand(), signing_rand) {
            (false, _) => Ok(Zeroizing::new([0u8; 32])),
            (true, SigningRand::Tape(tape)) => Ok(signing::signing_aux(tape, scheme)),
            (true, SigningRand::Absent) => Err(Error::KeyDerivationFailed(format!(
                "{} signing requires a consensus tape",
                scheme.id()
            ))),
        }
    }

    fn sign_stdout(
        scheme: SignatureScheme,
        secret: &[u8],
        stdout: &[u8],
        aux_rand: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        signing::sign(scheme, secret, stdout, aux_rand).map_err(|error| match error {
            signing::SignError::InvalidOutput(reason) => Error::InvalidOutput(reason),
            signing::SignError::SigningFailed(reason) => Error::KeyDerivationFailed(reason),
        })
    }
}

fn schemes_use_aux_rand(schemes: &BTreeSet<SignatureScheme>) -> bool {
    schemes.iter().any(|scheme| scheme.uses_aux_rand())
}

/// `InvalidArgument` when `schemes` is empty.
///
/// Callers check this before they read a signing key or start the guest, so an empty set does not
/// do that work and is not charged.
fn schemes_argument(schemes: &BTreeSet<SignatureScheme>) -> Result<(), Error> {
    if schemes.is_empty() {
        return Err(Error::InvalidArgument("schemes must name at least one".to_string()));
    }
    Ok(())
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io::Write};

    use candid::{CandidType, Deserialize, decode_one, encode_one};
    use flate2::{Compression, GzBuilder, write::GzEncoder};
    use fn_dsa::{DOMAIN_NONE, DomainContext, HASH_ID_RAW, VerifyingKey as _, VerifyingKey1024};
    use hedge::canister::{HedgeError, HedgeSlot as _};
    use lzma_rust2::{DICT_SIZE_MIN, XzOptions, XzWriter};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::api::{Error, RunResponse, RunResult, SignatureScheme};
    use crate::program_canister::GuestOutput;
    use ic_cdk::call::{CallRejected, RejectCode};

    #[test]
    fn sys_transient_never_ran_ignores_the_reject_message() {
        let rejected = CallRejected::with_rejection(
            RejectCode::SysTransient as u32,
            "instruction limit exceeded: the guest trapped".to_string(),
        );
        assert_eq!(
            guest_rejection(&rejected),
            Error::GuestFailed("the guest call was not performed".to_string()),
        );
        let trapped = CallRejected::with_rejection(RejectCode::CanisterError as u32, "unreachable".to_string());
        match guest_rejection(&trapped) {
            Error::GuestFailed(reason) => assert!(reason.contains("trap"), "{reason}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn module_canister_rejects_empty_and_accepts_principal() {
        let v0_empty = DeployedModule::V0(ModuleV0 {
            wasm: vec![0, 1],
            sealed_signing_seed: Vec::new(),
            canister: Vec::new(),
        });
        assert!(matches!(module_canister(&v0_empty), Err(Error::InvalidModule(_))));

        let updatable_empty = DeployedModule::Updatable(UpdatableModule {
            version: 1,
            signature_scheme: SignatureScheme::Ed25519,
            public_key: Vec::new(),
            signature: Vec::new(),
            previous_hash: None,
            wasm: vec![0, 1],
            sealed_signing_seed: Vec::new(),
            canister: Vec::new(),
            code_hash: Vec::new(),
        });
        assert!(matches!(
            module_canister(&updatable_empty),
            Err(Error::InvalidModule(_))
        ));

        let canister = Principal::from_slice(&[7; 10]);
        let v0_with_canister = DeployedModule::V0(ModuleV0 {
            wasm: Vec::new(),
            sealed_signing_seed: Vec::new(),
            canister: canister.as_slice().to_vec(),
        });
        assert_eq!(module_canister(&v0_with_canister), Ok(canister));
    }

    fn ready<T>(fut: impl std::future::Future<Output = T>) -> T {
        use std::task::{Context, Poll, Waker};

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = std::pin::pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the future waited"),
        }
    }

    fn sample_sealed_attestation_key(dk: &DecryptionKey) -> SealedAttestationKey {
        let pair = signing::derive(SignatureScheme::Fn_Dsa_1024_V0_4_0, &[0x77; 32]);
        let sealed_secret_key = dk.seal(signing::ATTESTATION_KEY_PATH, &pair.secret_key);
        SealedAttestationKey {
            public_key: pair.public_key,
            sealed_secret_key,
        }
    }

    #[test]
    fn a_failed_guest_does_not_unseal_signing_seed() {
        let dk = DecryptionKey::from_bytes([1; 32]);
        let att_key = sample_sealed_attestation_key(&dk);
        let vk = [0xaa; 32];
        let seed = [5; 32];
        let signing_nonce = [0x24; 32];
        let sealed_seed = dk.seal(&signing::seed_path(&vk), &seed);
        let scheme = SignatureScheme::Ed25519;
        let schemes = BTreeSet::from([scheme]);
        let response = sealed_sign::public_keys(
            &dk,
            &vk,
            &sealed_seed,
            &att_key.sealed_secret_key,
            &signing_nonce,
            &CANISTER_ID,
            &schemes,
            &signing::FINGERPRINT_RAW_RAND,
        )
        .unwrap();
        assert!(signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &signing_nonce,
            &CANISTER_ID,
            &response.keys,
            &response.attestation,
        ));
        let public_key = response.keys[&scheme].clone();
        let drive = |output: GuestOutput, sealed: &[u8]| {
            let committed = super::sealed_sign::commit_output(&schemes, None, output)?;
            super::sealed_sign::sign_committed(
                committed,
                &schemes,
                &dk,
                &vk,
                sealed,
                &signing_nonce,
                super::sealed_sign::SigningRand::Tape(&signing::FINGERPRINT_RAW_RAND),
            )
        };

        super::UNSEAL_COUNT.with(|count| count.set(0));
        let exited = drive(GuestOutput::Exit(3), &sealed_seed);
        assert_eq!(exited, Err(Error::GuestFailed("exited with status 3".to_string())));
        let too_big = drive(GuestOutput::OutputTooLarge, &sealed_seed);
        assert_eq!(too_big, Err(Error::OutputTooLarge));
        assert_eq!(
            super::UNSEAL_COUNT.with(Cell::get),
            0,
            "a guest that does not commit never unseals the signing seed"
        );

        let bad_seed = drive(GuestOutput::Stdout(Vec::new()), b"corrupt sealed seed");
        assert!(matches!(bad_seed, Err(Error::KeyDerivationFailed(_))), "{bad_seed:?}");

        super::UNSEAL_COUNT.with(|count| count.set(0));
        let response = drive(GuestOutput::Stdout(Vec::new()), &sealed_seed).unwrap();
        assert_eq!(response.committed.as_slice(), b"");
        assert_eq!(super::UNSEAL_COUNT.with(Cell::get), 1);
        assert_eq!(response.signatures.len(), 1);
        assert!(signing::verify(
            scheme,
            &public_key,
            &response.committed,
            &response.signatures[&scheme]
        ));
    }

    #[test]
    fn ecdsa_precommit_rejects_before_unseal_and_allows_other_schemes() {
        let dk = DecryptionKey::from_bytes([1; 32]);
        let att_key = sample_sealed_attestation_key(&dk);
        let vk = [0xbb; 32];
        let seed = [5; 32];
        let signing_nonce = [0x24; 32];
        let sealed_seed = dk.seal(&signing::seed_path(&vk), &seed);
        let all_schemes = BTreeSet::from(SignatureScheme::ALL);
        let public_keys_response = sealed_sign::public_keys(
            &dk,
            &vk,
            &sealed_seed,
            &att_key.sealed_secret_key,
            &signing_nonce,
            &CANISTER_ID,
            &all_schemes,
            &signing::FINGERPRINT_RAW_RAND,
        )
        .unwrap();
        assert!(signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &signing_nonce,
            &CANISTER_ID,
            &public_keys_response.keys,
            &public_keys_response.attestation,
        ));
        let public_keys = public_keys_response.keys;

        let drive = |payload: &[u8], schemes: &BTreeSet<SignatureScheme>, precommitted: Option<&[u8]>| {
            let committed =
                super::sealed_sign::commit_output(schemes, precommitted, GuestOutput::Stdout(payload.to_vec()))?;
            super::sealed_sign::sign_committed(
                committed,
                schemes,
                &dk,
                &vk,
                &sealed_seed,
                &signing_nonce,
                super::sealed_sign::SigningRand::Tape(&signing::FINGERPRINT_RAW_RAND),
            )
        };

        let bad_payloads: [&[u8]; 3] = [&[], &[0xaa; 31], &[0xaa; 33]];
        let ecdsa_only = BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1]);
        super::UNSEAL_COUNT.with(|count| count.set(0));
        for payload in bad_payloads {
            assert!(
                matches!(
                    drive(payload, &ecdsa_only, Some(&[0x11; 32])),
                    Err(Error::InvalidOutput(_))
                ),
                "payload len {}",
                payload.len()
            );
            assert!(
                matches!(
                    drive(payload, &all_schemes, Some(&[0x11; 32])),
                    Err(Error::InvalidOutput(_))
                ),
                "mixed payload len {}",
                payload.len()
            );
        }
        assert_eq!(
            super::UNSEAL_COUNT.with(Cell::get),
            0,
            "wrong-length ECDSA outputs must never unseal the signing seed"
        );

        for payload in bad_payloads {
            for scheme in [
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Ed25519,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
            ] {
                let single_set = BTreeSet::from([scheme]);
                let response = drive(payload, &single_set, None).unwrap();
                assert_eq!(response.committed.as_slice(), payload);
                assert_eq!(response.signatures.len(), 1);
                assert!(signing::verify(
                    scheme,
                    &public_keys[&scheme],
                    payload,
                    &response.signatures[&scheme]
                ));

                let matched = drive(payload, &single_set, Some(payload)).unwrap();
                assert_eq!(matched.committed.as_slice(), payload);
                assert_eq!(matched.signatures, response.signatures);

                let unsealed = super::UNSEAL_COUNT.with(Cell::get);
                assert!(matches!(
                    drive(payload, &single_set, Some(b"not-the-stdout")),
                    Err(Error::InvalidOutput(_))
                ));
                assert_eq!(
                    super::UNSEAL_COUNT.with(Cell::get),
                    unsealed,
                    "{scheme:?} committed mismatch must not unseal the signing seed"
                );
            }
        }

        let valid = [0x33u8; 32];
        let unsealed = super::UNSEAL_COUNT.with(Cell::get);
        for scheme in SignatureScheme::ALL {
            assert!(matches!(
                drive(&valid, &BTreeSet::from([scheme]), Some(&[0x44; 32])),
                Err(Error::InvalidOutput(_))
            ));
        }
        assert_eq!(super::UNSEAL_COUNT.with(Cell::get), unsealed);

        let order: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
            0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
        ];
        let zero_scalars: [&[u8]; 2] = [&[0u8; 32], &order];
        let unsealed = super::UNSEAL_COUNT.with(Cell::get);
        for digest in zero_scalars {
            assert!(
                matches!(drive(digest, &ecdsa_only, Some(digest)), Err(Error::InvalidOutput(_))),
                "ecdsa must not sign a zero scalar"
            );
            assert!(matches!(
                drive(digest, &all_schemes, Some(digest)),
                Err(Error::InvalidOutput(_))
            ));
        }
        assert_eq!(
            super::UNSEAL_COUNT.with(Cell::get),
            unsealed,
            "a zero scalar must not unseal the signing seed"
        );
        for digest in zero_scalars {
            for scheme in [
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Ed25519,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
            ] {
                let schemes = BTreeSet::from([scheme]);
                let response = drive(digest, &schemes, Some(digest)).unwrap();
                assert_eq!(response.committed.as_slice(), digest);
                assert!(signing::verify(
                    scheme,
                    &public_keys[&scheme],
                    digest,
                    &response.signatures[&scheme]
                ));
            }
        }

        super::UNSEAL_COUNT.with(|count| count.set(0));
        let single = drive(&valid, &ecdsa_only, Some(&valid)).unwrap();
        assert_eq!(single.committed.as_slice(), valid.as_slice());
        assert_eq!(super::UNSEAL_COUNT.with(Cell::get), 1);
        assert!(signing::verify(
            SignatureScheme::Ecdsa_Secp256k1,
            &public_keys[&SignatureScheme::Ecdsa_Secp256k1],
            &valid,
            &single.signatures[&SignatureScheme::Ecdsa_Secp256k1]
        ));

        let mixed = drive(&valid, &all_schemes, Some(&valid)).unwrap();
        assert_eq!(mixed.committed.as_slice(), valid.as_slice());
        assert_eq!(super::UNSEAL_COUNT.with(Cell::get), 2);
        assert_eq!(mixed.signatures.len(), SignatureScheme::ALL.len());
        for (&scheme, sig) in &mixed.signatures {
            assert!(signing::verify(scheme, &public_keys[&scheme], &valid, sig));
        }
    }

    #[test]
    fn aux_schemes_need_a_tape_and_the_others_ignore_it() {
        let dk = DecryptionKey::from_bytes([3; 32]);
        let vk = [0xcd; 32];
        let seed = [9; 32];
        let signing_nonce = [0x24; 32];
        let sealed_seed = dk.seal(&signing::seed_path(&vk), &seed);
        let stdout = [b'.'; 32];
        let sign = |scheme: SignatureScheme, tape: Option<&[u8; 32]>| {
            let schemes = BTreeSet::from([scheme]);
            let committed =
                super::sealed_sign::commit_output(&schemes, Some(&stdout), GuestOutput::Stdout(stdout.to_vec()))
                    .unwrap();
            let rand = match tape {
                Some(bytes) => super::sealed_sign::SigningRand::Tape(bytes),
                None => super::sealed_sign::SigningRand::Absent,
            };
            super::sealed_sign::sign_committed(committed, &schemes, &dk, &vk, &sealed_seed, &signing_nonce, rand)
        };
        for scheme in SignatureScheme::ALL {
            let hedged = match scheme {
                SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Fn_Dsa_1024_V0_4_0 => true,
                SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Ed25519 => false,
            };
            let mixed = signing::mix_signing_nonce(&seed, scheme, &signing_nonce);
            let pair = signing::derive(scheme, &mixed);
            let first = sign(scheme, Some(&[0x10; 32])).unwrap();
            let second = sign(scheme, Some(&[0x11; 32])).unwrap();
            assert!(signing::verify(
                scheme,
                &pair.public_key,
                &stdout,
                &first.signatures[&scheme]
            ));
            assert!(signing::verify(
                scheme,
                &pair.public_key,
                &stdout,
                &second.signatures[&scheme]
            ));
            if hedged {
                assert_ne!(first.signatures[&scheme], second.signatures[&scheme], "{scheme:?}");
                super::UNSEAL_COUNT.with(|count| count.set(0));
                assert!(
                    matches!(sign(scheme, None), Err(Error::KeyDerivationFailed(_))),
                    "{scheme:?}"
                );
                assert_eq!(
                    super::UNSEAL_COUNT.with(Cell::get),
                    0,
                    "{scheme:?} missing tape does not unseal"
                );
            } else {
                assert_eq!(first.signatures[&scheme], second.signatures[&scheme], "{scheme:?}");
                let bare = sign(scheme, None).unwrap();
                assert_eq!(first.signatures[&scheme], bare.signatures[&scheme], "{scheme:?}");
            }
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
    fn a_rejected_guest_call_maps_to_guest_failed() {
        use ic_cdk::call::{CallRejected, RejectCode};

        let unknown = CallRejected::with_rejection(RejectCode::SysUnknown as u32, "deadline".into());
        assert_eq!(
            super::guest_rejection(&unknown),
            Error::GuestFailed("the guest call's result is unknown".to_string())
        );
        let limit = CallRejected::with_rejection(
            RejectCode::CanisterError as u32,
            "Canister exceeded the limit of 40000000000 instructions for single message execution".into(),
        );
        assert_eq!(
            super::guest_rejection(&limit),
            Error::GuestFailed("the guest hit the instruction limit".to_string())
        );
        let trap = CallRejected::with_rejection(RejectCode::CanisterError as u32, "unreachable".into());
        assert_eq!(
            super::guest_rejection(&trap),
            Error::GuestFailed("the guest trapped: unreachable".to_string())
        );
        let empty = CallRejected::with_rejection(RejectCode::CanisterError as u32, String::new());
        assert_eq!(
            super::guest_rejection(&empty),
            Error::GuestFailed("the guest trapped".to_string())
        );
    }

    #[test]
    fn run_takes_schemes_and_returns_signatures() {
        let service = __export_service();
        let request = candid_type_body(&service, "RunRequest");
        let response = candid_type_body(&service, "RunResponse");
        assert!(request.contains("schemes : vec SignatureScheme"), "{request}");
        assert!(request.contains("signing_nonce : blob"), "{request}");
        assert!(request.contains("committed : opt blob"), "{request}");
        assert!(!request.contains("scheme :"), "{request}");
        assert!(!request.contains("public_input"), "{request}");
        assert!(
            response.contains("signatures : vec record { SignatureScheme; blob }"),
            "{response}"
        );
        assert!(response.contains("committed"), "{response}");
        assert!(!response.contains("public_key"), "{response}");
        assert!(!response.contains("signature :"), "{response}");
        let deploy = candid_type_body(&service, "DeployResponse");
        assert!(deploy.contains("vk : blob"), "{deploy}");
        assert!(!deploy.contains("public_key"), "{deploy}");
    }

    fn candid_type_body<'a>(service: &'a str, name: &str) -> &'a str {
        let start = service
            .find(&format!("type {name}"))
            .unwrap_or_else(|| panic!("{name}"));
        let body = &service[start..];
        let mut depth = 0usize;
        for (idx, ch) in body.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && body[idx..].starts_with("};") {
                        return &body[..idx + 2];
                    }
                }
                _ => {}
            }
        }
        panic!("end of {name}");
    }

    #[test]
    fn an_empty_scheme_set_is_rejected() {
        assert_eq!(
            super::schemes_argument(&BTreeSet::new()),
            Err(Error::InvalidArgument("schemes must name at least one".to_string()))
        );
        assert_eq!(super::schemes_argument(&BTreeSet::from(SignatureScheme::ALL)), Ok(()));
        assert_eq!(
            super::schemes_argument(&BTreeSet::from([SignatureScheme::Ed25519])),
            Ok(())
        );
    }

    #[test]
    fn committed_is_required_for_ecdsa_and_bounded_for_other_schemes() {
        let ecdsa = BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1]);
        let ed25519 = BTreeSet::from([SignatureScheme::Ed25519]);
        assert_eq!(
            super::parse_committed(None, &ed25519),
            Ok(None),
            "a non-ECDSA run may omit committed"
        );
        assert_eq!(
            super::parse_committed(None, &ecdsa),
            Err(Error::InvalidArgument(
                "committed is required for ecdsa-secp256k1".to_string()
            ))
        );
        let short = ByteBuf::from(vec![1; 31]);
        let long = ByteBuf::from(vec![1; 33]);
        for (bytes, len) in [(&short, 31), (&long, 33)] {
            assert_eq!(
                super::parse_committed(Some(bytes), &ecdsa),
                Err(Error::InvalidArgument(format!(
                    "committed must be 32 bytes for ecdsa-secp256k1, got {len}"
                )))
            );
            assert_eq!(
                super::parse_committed(Some(bytes), &ed25519).unwrap(),
                Some(bytes.as_slice())
            );
        }
        let oversized = ByteBuf::from(vec![0; guest::STDOUT_LIMIT + 1]);
        assert_eq!(
            super::parse_committed(Some(&oversized), &ed25519),
            Err(Error::InvalidArgument(format!(
                "committed must be at most {} bytes, got {}",
                guest::STDOUT_LIMIT,
                guest::STDOUT_LIMIT + 1
            )))
        );
        let exact = ByteBuf::from(vec![0x7a; 32]);
        assert_eq!(
            super::parse_committed(Some(&exact), &ecdsa).unwrap(),
            Some(exact.as_slice())
        );
    }

    #[test]
    fn ecdsa_rejects_an_all_zero_committed() {
        let ecdsa = BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1]);
        let zeros = ByteBuf::from(vec![0; signing::ECDSA_MESSAGE_LEN]);
        let rejected = || {
            Err(Error::InvalidArgument(
                "committed must not be zero modulo the secp256k1 order for ecdsa-secp256k1".to_string(),
            ))
        };
        assert_eq!(super::parse_committed(Some(&zeros), &ecdsa), rejected());
        assert_eq!(
            super::parse_committed(Some(&zeros), &BTreeSet::from(SignatureScheme::ALL)),
            rejected()
        );
        for scheme in [
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ed25519,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
        ] {
            assert_eq!(
                super::parse_committed(Some(&zeros), &BTreeSet::from([scheme])).unwrap(),
                Some(zeros.as_slice()),
                "{scheme:?}"
            );
        }
        let short_zeros = ByteBuf::from(vec![0; 31]);
        assert_eq!(
            super::parse_committed(Some(&short_zeros), &ecdsa),
            Err(Error::InvalidArgument(
                "committed must be 32 bytes for ecdsa-secp256k1, got 31".to_string()
            ))
        );
        let mut almost = vec![0u8; signing::ECDSA_MESSAGE_LEN];
        almost[31] = 1;
        let almost = ByteBuf::from(almost);
        assert_eq!(
            super::parse_committed(Some(&almost), &ecdsa).unwrap(),
            Some(almost.as_slice())
        );
    }

    #[test]
    fn ecdsa_rejects_the_secp256k1_order_encoding() {
        let ecdsa = BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1]);
        let order = ByteBuf::from(vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
            0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
        ]);
        assert!(signing::ecdsa_prehash_is_zero(&order));
        let rejected = || {
            Err(Error::InvalidArgument(
                "committed must not be zero modulo the secp256k1 order for ecdsa-secp256k1".to_string(),
            ))
        };
        assert_eq!(super::parse_committed(Some(&order), &ecdsa), rejected());
        assert_eq!(
            super::parse_committed(Some(&order), &BTreeSet::from(SignatureScheme::ALL)),
            rejected()
        );
        for scheme in [
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ed25519,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
        ] {
            assert_eq!(
                super::parse_committed(Some(&order), &BTreeSet::from([scheme])).unwrap(),
                Some(order.as_slice()),
                "{scheme:?}"
            );
        }
        let mut next = order.to_vec();
        next[31] += 1;
        let next = ByteBuf::from(next);
        assert!(!signing::ecdsa_prehash_is_zero(&next));
        assert_eq!(
            super::parse_committed(Some(&next), &ecdsa).unwrap(),
            Some(next.as_slice())
        );
    }

    #[test]
    fn public_keys_takes_schemes_and_returns_keys_and_attestation() {
        let service = __export_service();
        let request = candid_type_body(&service, "PublicKeyRequest");
        assert!(request.contains("schemes : vec SignatureScheme"), "{request}");
        assert!(request.contains("signing_nonce : blob"), "{request}");
        assert!(!request.contains("scheme :"), "{request}");
        let response = candid_type_body(&service, "PublicKeyResponse");
        assert!(
            response.contains("keys : vec record { SignatureScheme; blob }"),
            "{response}"
        );
        assert!(response.contains("attestation : blob"), "{response}");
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
        assert!(result.contains("Ok : PublicKeyResponse"), "{result}");
        assert!(
            service.lines().all(|line| !line.contains("public_key : (")),
            "{service}"
        );

        let att_method = service
            .lines()
            .find(|line| line.trim_start().starts_with("attestation_key : () ->"))
            .unwrap_or_else(|| panic!("{service}"));
        assert!(att_method.contains("query"), "{att_method}");
        let att_result_name = att_method
            .rsplit("-> (")
            .next()
            .and_then(|rest| rest.split(')').next())
            .unwrap_or_else(|| panic!("{att_method}"));
        let att_result = candid_type_body(&service, att_result_name);
        assert!(
            att_result.contains("Ok : AttestationKeyResponse") && att_result.contains("Err : Error"),
            "{att_result}"
        );
        let att_response = candid_type_body(&service, "AttestationKeyResponse");
        assert!(att_response.contains("public_key : blob"), "{att_response}");
        assert!(att_response.contains("certificate : blob"), "{att_response}");
    }

    fn raw_state() -> DecryptionKeyState {
        DecryptionKeyState::Raw {
            decryption_key: raw_key(),
            attestation_seed: Some(Zeroizing::new([0x31; 32])),
        }
    }

    #[test]
    fn attestation_key_waits_for_s_and_derives_on_hedge_dropping_seed() {
        let dk = DecryptionKey::from_bytes([1; 32]);
        assert_eq!(attestation_key(), Err(Error::NotReady), "neither DK0 nor S");

        DECRYPTION_KEY.with_borrow_mut(|state| *state = raw_state());
        assert_eq!(attestation_key(), Err(Error::NotReady), "DK0 without S");
        assert_eq!(store::attestation_key(), None, "not derived before S");
        assert_eq!(TEST_CERTIFIED_DATA.with_borrow(|slot| *slot), None);

        store::HedgeSlot.write(&hedge::RecordBytes::provisioned(&S));
        let ready_dk = held_decryption_key().unwrap();
        assert!(DECRYPTION_KEY.with_borrow(|state| matches!(state, DecryptionKeyState::Ready(_))));

        let expected_pair = signing::derive(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &signing::hedge_seed(&[0x31; 32], &S),
        );
        let expected_cert_hash = signing::certified_attestation_key_hash(&expected_pair.public_key);
        let stored = store::attestation_key().expect("stored in stable memory on hedge");
        assert_eq!(stored.public_key, expected_pair.public_key);
        assert_eq!(
            TEST_CERTIFIED_DATA.with_borrow(|slot| *slot),
            Some(expected_cert_hash),
            "certified_data commits to the attestation verifying key"
        );
        assert_eq!(
            ready_dk
                .unseal(signing::ATTESTATION_KEY_PATH, &stored.sealed_secret_key)
                .as_deref()
                .map(Vec::as_slice),
            Some(expected_pair.secret_key.as_slice())
        );
        assert_eq!(
            attestation_key(),
            Ok(AttestationKeyResponse {
                public_key: ByteBuf::from(expected_pair.public_key.clone()),
                certificate: ByteBuf::from(expected_cert_hash.to_vec()),
            })
        );

        TEST_CERTIFIED_DATA.with_borrow_mut(|slot| *slot = None);
        assert!(matches!(attestation_key(), Err(Error::InvalidArgument(_))));

        let vk = [0xaa; 32];
        let sealed_seed = dk.seal(&signing::seed_path(&vk), &[5; 32]);
        assert!(matches!(
            sealed_sign::public_keys(
                &dk,
                &vk,
                &sealed_seed,
                b"corrupt",
                &[0x24; 32],
                &CANISTER_ID,
                &BTreeSet::from([SignatureScheme::Ed25519]),
                &signing::FINGERPRINT_RAW_RAND,
            ),
            Err(Error::KeyDerivationFailed(_))
        ));
    }

    #[test]
    fn post_upgrade_rejects_incompatible_stable_format_version() {
        let current = Config {
            vetkd_key_name: "test_key_1".to_string(),
            stable_format_version: store::STABLE_FORMAT_VERSION,
        };
        assert_eq!(validate_upgrade_config(&current, None), Ok(()));
        assert_eq!(
            validate_upgrade_config(
                &current,
                Some(&InitArgs {
                    vetkd_key_name: "test_key_1".to_string(),
                }),
            ),
            Ok(())
        );
        assert!(
            validate_upgrade_config(
                &current,
                Some(&InitArgs {
                    vetkd_key_name: "key_1".to_string(),
                }),
            )
            .unwrap_err()
            .contains("vetkd_key_name is fixed at install")
        );

        let legacy = Config {
            vetkd_key_name: "test_key_1".to_string(),
            stable_format_version: 0,
        };
        assert!(
            validate_upgrade_config(&legacy, None)
                .unwrap_err()
                .contains("incompatible stable-memory format version 0")
        );
    }

    #[test]
    fn all_schemes_fit_beside_a_full_stdout_in_candid_response() {
        use candid::encode_one;

        let signatures = SignatureScheme::ALL
            .into_iter()
            .map(|scheme| (scheme, ByteBuf::from(vec![0u8; signing::signature_len(scheme)])))
            .collect();
        let response: RunResult = Ok(RunResponse {
            committed: ByteBuf::from(vec![0u8; crate::guest::STDOUT_LIMIT]),
            signatures,
        });
        let encoded = encode_one(response).expect("encode");
        assert!(
            encoded.len() <= super::RESPONSE_LIMIT,
            "full stdout + all scheme signatures encoded to {} bytes",
            encoded.len()
        );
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

    #[test]
    fn keys_are_ready_only_with_both_the_vetkd_key_and_s() {
        assert_eq!(ready(ready_keys()).err(), Some(Error::NotReady), "neither");
        assert_eq!(held_decryption_key().err(), Some(Error::NotReady), "neither (held)");

        DECRYPTION_KEY.with_borrow_mut(|state| *state = raw_state());
        assert_eq!(ready(ready_keys()).err(), Some(Error::NotReady), "DK0 without S");
        assert_eq!(
            held_decryption_key().err(),
            Some(Error::NotReady),
            "DK0 without S (held)"
        );

        store::HedgeSlot.write(&hedge::RecordBytes::provisioned(&S));
        DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Missing);
        assert_eq!(
            held_decryption_key().err(),
            Some(Error::NotReady),
            "S without DK0 never fetches vetKD"
        );
        DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Fetching);
        assert_eq!(
            ready(ready_keys()).err(),
            Some(Error::NotReady),
            "S while DK0 is fetching"
        );
        assert_eq!(
            held_decryption_key().err(),
            Some(Error::NotReady),
            "S while DK0 is fetching (held)"
        );

        DECRYPTION_KEY.with_borrow_mut(|state| *state = raw_state());
        let keys = ready(ready_keys()).unwrap();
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
        assert!(Rc::ptr_eq(&held_decryption_key().unwrap(), &keys.decryption_key));
    }

    #[test]
    fn decryption_key_fetch_retries_survive_failed_ingress_fetch() {
        const SEC: u64 = 1_000_000_000;
        let mut now = 100 * SEC;
        DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Missing);
        DECRYPTION_KEY_FETCH_SCHEDULED.with(|scheduled| scheduled.set(false));
        DECRYPTION_KEY_FETCH_FAILURES.with(|failures| failures.set(0));
        DECRYPTION_KEY_NEXT_FETCH_AT_NS.with(|next_at| next_at.set(0));

        assert!(reserve_decryption_key_fetch_timer());
        assert!(!reserve_decryption_key_fetch_timer());

        assert!(claim_decryption_key_fetch(now));
        let ingress_guard = FetchGuard;

        assert_eq!(
            begin_decryption_key_timer_step(now),
            DecryptionKeyTimerStep::WaitForInFlight
        );
        assert_eq!(
            complete_decryption_key_timer_step(DecryptionKeyTimerOutcome::InFlight, now),
            Some(Duration::from_secs(1))
        );
        assert!(reserve_decryption_key_fetch_timer());
        assert!(!reserve_decryption_key_fetch_timer());

        drop(ingress_guard);
        assert!(DECRYPTION_KEY.with_borrow(|state| matches!(state, DecryptionKeyState::Missing)));
        assert_eq!(decryption_key_retry_after_ingress_failure(now), None);
        assert_eq!(DECRYPTION_KEY_FETCH_FAILURES.with(Cell::get), 1);

        assert!(!claim_decryption_key_fetch(now));
        assert!(!claim_decryption_key_fetch(now + SEC - 1));
        assert_eq!(
            begin_decryption_key_timer_step(now + 200_000_000),
            DecryptionKeyTimerStep::WaitForBackoff(Duration::from_nanos(800_000_000))
        );
        assert_eq!(
            complete_decryption_key_timer_step(
                DecryptionKeyTimerOutcome::Backoff(Duration::from_nanos(800_000_000)),
                now + 200_000_000,
            ),
            Some(Duration::from_nanos(800_000_000))
        );
        assert!(reserve_decryption_key_fetch_timer());

        now += SEC;
        assert_eq!(begin_decryption_key_timer_step(now), DecryptionKeyTimerStep::FetchNow);
        drop(FetchGuard);
        assert_eq!(
            complete_decryption_key_timer_step(DecryptionKeyTimerOutcome::Failed, now),
            Some(Duration::from_secs(2))
        );
        assert!(reserve_decryption_key_fetch_timer());
        assert!(!claim_decryption_key_fetch(now + 2 * SEC - 1));

        now += 2 * SEC;
        assert_eq!(begin_decryption_key_timer_step(now), DecryptionKeyTimerStep::FetchNow);
        drop(FetchGuard);
        assert_eq!(
            complete_decryption_key_timer_step(DecryptionKeyTimerOutcome::Failed, now),
            Some(Duration::from_secs(4))
        );

        assert!(!claim_decryption_key_fetch(now + 4 * SEC - 1));
        now += 4 * SEC;
        assert!(claim_decryption_key_fetch(now));
        drop(FetchGuard);
        assert_eq!(
            decryption_key_retry_after_ingress_failure(now),
            Some(Duration::from_secs(8))
        );
        assert!(!claim_decryption_key_fetch(now + 8 * SEC - 1));
        assert!(reserve_decryption_key_fetch_timer());

        DECRYPTION_KEY.with_borrow_mut(|state| *state = raw_state());
        assert_eq!(
            begin_decryption_key_timer_step(now),
            DecryptionKeyTimerStep::AlreadyHeld
        );
        assert_eq!(
            complete_decryption_key_timer_step(DecryptionKeyTimerOutcome::AlreadyHeld, now),
            None
        );
        assert_eq!(DECRYPTION_KEY_FETCH_FAILURES.with(Cell::get), 0);
        assert_eq!(DECRYPTION_KEY_NEXT_FETCH_AT_NS.with(Cell::get), 0);
        assert!(!reserve_decryption_key_fetch_timer());
        assert_eq!(decryption_key_retry_after_ingress_failure(now), None);
    }

    #[test]
    fn ingress_decryption_key_fetch_respects_exponential_backoff() {
        const SEC: u64 = 1_000_000_000;
        DECRYPTION_KEY.with_borrow_mut(|state| *state = DecryptionKeyState::Missing);
        DECRYPTION_KEY_FETCH_SCHEDULED.with(|scheduled| scheduled.set(false));
        DECRYPTION_KEY_FETCH_FAILURES.with(|failures| failures.set(0));
        DECRYPTION_KEY_NEXT_FETCH_AT_NS.with(|next_at| next_at.set(0));
        store::HedgeSlot.write(&hedge::RecordBytes::provisioned(&S));

        let mut now = 10 * SEC;
        for expected_delay_secs in [1u64, 2, 4, 8, 16, 32, 64, 64] {
            assert!(claim_decryption_key_fetch(now), "delay {expected_delay_secs}s");
            drop(FetchGuard);
            assert_eq!(
                decryption_key_retry_after_ingress_failure(now),
                Some(Duration::from_secs(expected_delay_secs))
            );
            TEST_TIME_NS.with(|clock| clock.set(now + expected_delay_secs * SEC - 1));
            assert_eq!(ready(ready_keys()).err(), Some(Error::NotReady));
            assert_eq!(attestation_key(), Err(Error::NotReady));
            assert!(DECRYPTION_KEY.with_borrow(|state| matches!(state, DecryptionKeyState::Missing)));

            now += expected_delay_secs * SEC;
        }
    }

    #[test]
    fn hedge_errors_map_to_teevm_errors() {
        assert_eq!(
            map_hedge_error("provision the hedge secret", HedgeError::NotReady),
            Error::NotReady
        );
        assert_eq!(
            map_hedge_error("provision the hedge secret", HedgeError::Unauthorized),
            Error::Unauthorized("only a controller can provision the hedge secret".to_string())
        );
        assert_eq!(
            map_hedge_error("provision the hedge secret", HedgeError::DecryptionFailed),
            Error::DecryptionFailed
        );
        assert_eq!(
            map_hedge_error(
                "provision the hedge secret",
                HedgeError::InvalidArgument("hedge secret already set".to_string()),
            ),
            Error::InvalidArgument("hedge secret already set".to_string())
        );
        assert_eq!(map_provisioning_key_error(HedgeError::NotReady), Error::NotReady);
        assert_eq!(
            map_provisioning_key_error(HedgeError::Unauthorized),
            Error::Unauthorized("only a controller can read the provisioning key".to_string())
        );
        assert_eq!(
            map_provisioning_key_error(HedgeError::DecryptionFailed),
            Error::DecryptionFailed
        );
        assert_eq!(
            map_provisioning_key_error(HedgeError::InvalidArgument("raw_rand failed".to_string())),
            Error::KeyDerivationFailed("raw_rand failed".to_string())
        );
    }

    #[test]
    fn hedge_if_provisioned_hedges_the_fetched_key_once_s_is_stored() {
        DECRYPTION_KEY.with_borrow_mut(|state| *state = raw_state());
        hedge_if_provisioned();
        assert!(DECRYPTION_KEY.with_borrow(|state| matches!(state, DecryptionKeyState::Raw { .. })));

        store::HedgeSlot.write(&hedge::RecordBytes::provisioned(&S));
        hedge_if_provisioned();
        let hedged = DECRYPTION_KEY.with_borrow(|state| match state {
            DecryptionKeyState::Ready(decryption_key) => seal_probe(decryption_key),
            _ => panic!("the fetched DK0 is hedged when S lands"),
        });
        assert_eq!(hedged, seal_probe(&raw_key().hedge(&S)));
        assert!(store::attestation_key().is_some());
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

    fn xz_with_dict(bytes: &[u8], preset: u32, dict_size: Option<u32>) -> Vec<u8> {
        let mut options = XzOptions::with_preset(preset);
        options.lzma_options.dict_size = dict_size.unwrap_or_else(|| {
            u32::try_from(bytes.len())
                .unwrap_or(u32::MAX)
                .clamp(DICT_SIZE_MIN, options.lzma_options.dict_size)
        });
        let mut encoder = XzWriter::new(Vec::new(), options).unwrap();
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn xz(bytes: &[u8]) -> Vec<u8> {
        xz_with_dict(bytes, 6, None)
    }

    fn xz_stream_with_dict_prop(payload: &[u8], dict_size_prop: u8) -> Vec<u8> {
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xffff_ffffu32;
            for &byte in data {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xedb8_8320 & mask);
                }
            }
            !crc
        }

        fn push_vli(out: &mut Vec<u8>, mut value: u64) {
            while value >= 0x80 {
                out.push((value as u8) | 0x80);
                value >>= 7;
            }
            out.push(value as u8);
        }

        assert!(!payload.is_empty() && payload.len() <= 65_536);
        let flags = [0x00, 0x01];
        let mut out = Vec::new();
        out.extend_from_slice(&XZ_MAGIC);
        out.extend_from_slice(&flags);
        out.extend_from_slice(&crc32(&flags).to_le_bytes());

        let block_header = [0x02, 0x00, 0x21, 0x01, dict_size_prop, 0x00, 0x00, 0x00];
        out.extend_from_slice(&block_header);
        out.extend_from_slice(&crc32(&block_header).to_le_bytes());

        let chunk_len = u16::try_from(payload.len() - 1).unwrap();
        out.push(0x01);
        out.extend_from_slice(&chunk_len.to_be_bytes());
        out.extend_from_slice(payload);
        out.push(0x00);

        let compressed_len = 3 + payload.len() + 1;
        let block_pad = (4 - (compressed_len % 4)) % 4;
        out.resize(out.len() + block_pad, 0);
        out.extend_from_slice(&crc32(payload).to_le_bytes());

        let unpadded_size = (12 + compressed_len + 4) as u64;
        let mut index = vec![0x00, 0x01];
        push_vli(&mut index, unpadded_size);
        push_vli(&mut index, payload.len() as u64);
        while !index.len().is_multiple_of(4) {
            index.push(0);
        }
        let index_crc = crc32(&index);
        index.extend_from_slice(&index_crc.to_le_bytes());
        let backward_size = u32::try_from((index.len() / 4) - 1).unwrap();
        out.extend_from_slice(&index);

        let mut footer_body = [0u8; 6];
        footer_body[..4].copy_from_slice(&backward_size.to_le_bytes());
        footer_body[4..].copy_from_slice(&flags);
        out.extend_from_slice(&crc32(&footer_body).to_le_bytes());
        out.extend_from_slice(&footer_body);
        out.extend_from_slice(b"YZ");
        out
    }

    #[test]
    fn decode_wasm_module_decompresses_single_and_multi_stream_xz() {
        let raw = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start")))"#).unwrap();
        let single = xz(&raw);
        assert!(single.starts_with(&XZ_MAGIC));
        let decoded = decode_wasm_module(single, MAX_DECOMPRESSED_WASM_BYTES).unwrap();
        assert_eq!(decoded, raw);
        assert_eq!(module_hash(&decoded), module_hash(&raw));

        let with_8_mib_dict = xz_with_dict(&raw, 6, Some(8 * 1024 * 1024));
        assert_eq!(
            decode_wasm_module(with_8_mib_dict, MAX_DECOMPRESSED_WASM_BYTES),
            Ok(raw.clone())
        );

        let mid = raw.len() / 2;
        let mut multi = xz(&raw[..mid]);
        multi.extend_from_slice(&xz(&raw[mid..]));
        assert_eq!(decode_wasm_module(multi, MAX_DECOMPRESSED_WASM_BYTES), Ok(raw));

        assert_eq!(decode_wasm_module(xz(b""), MAX_DECOMPRESSED_WASM_BYTES), Ok(vec![]));
    }

    #[test]
    fn decode_wasm_module_rejects_corrupt_truncated_trailing_and_oversized_dict_xz() {
        let raw = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start")))"#).unwrap();
        let valid = xz(&raw);

        let mut bad_header_crc = valid.clone();
        bad_header_crc[8] ^= 0xff;

        let mut bad_body = valid.clone();
        bad_body[24] ^= 0xff;

        let mut bad_footer_crc = valid.clone();
        let len = bad_footer_crc.len();
        bad_footer_crc[len - 12] ^= 0xff;

        let mut bad_footer_magic = valid.clone();
        bad_footer_magic[len - 1] ^= 0x01;

        let mut trailing_zero = valid.clone();
        trailing_zero.push(0x00);

        let mut trailing_byte = valid.clone();
        trailing_byte.push(0xaa);

        let mut trailing_text = valid.clone();
        trailing_text.extend_from_slice(b"trailing non-xz bytes");

        let mut trailing_truncated_stream = valid.clone();
        trailing_truncated_stream.extend_from_slice(&XZ_MAGIC[..4]);

        let mut trailing_magic_only = valid.clone();
        trailing_magic_only.extend_from_slice(&XZ_MAGIC);

        for (label, input) in [
            ("magic only", XZ_MAGIC.to_vec()),
            ("truncated header", valid[..10].to_vec()),
            ("truncated body", valid[..valid.len() - 20].to_vec()),
            ("truncated footer", valid[..valid.len() - 1].to_vec()),
            ("bad header crc", bad_header_crc),
            ("corrupt lzma2 body", bad_body),
            ("bad footer crc", bad_footer_crc),
            ("bad footer magic", bad_footer_magic),
            ("trailing zero byte", trailing_zero),
            ("trailing non-zero byte", trailing_byte),
            ("trailing text", trailing_text),
            ("trailing truncated stream", trailing_truncated_stream),
            ("trailing magic only", trailing_magic_only),
        ] {
            let err = decode_wasm_module(input, MAX_DECOMPRESSED_WASM_BYTES).unwrap_err();
            assert!(err.starts_with("invalid xz-compressed Wasm:"), "{label}: {err}");
        }

        assert_eq!(
            decode_wasm_module(xz_stream_with_dict_prop(&raw, 22), MAX_DECOMPRESSED_WASM_BYTES),
            Ok(raw.clone())
        );
        assert_eq!(
            decode_wasm_module(xz_stream_with_dict_prop(&raw, 23), MAX_DECOMPRESSED_WASM_BYTES),
            Ok(raw.clone())
        );

        let stream_16_mib = xz_stream_with_dict_prop(&raw, 24);
        let mut unlimited_decoded = Vec::new();
        XzReader::new(stream_16_mib.as_slice(), true)
            .read_to_end(&mut unlimited_decoded)
            .unwrap();
        assert_eq!(unlimited_decoded, raw);

        for (label, input) in [
            ("16 MiB dict exceeds 16 MiB mem cap", stream_16_mib),
            ("32 MiB dict bomb", xz_stream_with_dict_prop(&raw, 26)),
            ("64 MiB dict bomb", xz_stream_with_dict_prop(&raw, 28)),
            ("4 GiB dict bomb", xz_stream_with_dict_prop(&raw, 40)),
        ] {
            let err = decode_wasm_module(input, MAX_DECOMPRESSED_WASM_BYTES).unwrap_err();
            assert!(err.starts_with("invalid xz-compressed Wasm:"), "{label}: {err}");
            assert!(err.contains("needed memory too big for mem_limit_kb"), "{label}: {err}");
        }
    }

    #[test]
    fn decode_wasm_module_enforces_xz_decompressed_size_limit() {
        let limit = 64 * 1024;
        let exact = vec![0x5a; limit];
        assert_eq!(decode_wasm_module(xz(&exact), limit), Ok(exact.clone()));

        let over = vec![0x5a; limit + 1];
        assert_eq!(
            decode_wasm_module(xz(&over), limit),
            Err(format!("decompressed Wasm exceeds {limit} bytes"))
        );

        let mut exact_with_trailing = xz(&exact);
        exact_with_trailing.push(0xaa);
        assert!(decode_wasm_module(exact_with_trailing, limit).is_err());

        let mut exact_plus_empty = xz(&exact);
        exact_plus_empty.extend_from_slice(&xz(b""));
        assert_eq!(decode_wasm_module(exact_plus_empty, limit), Ok(exact.clone()));

        let mut exact_plus_one = xz(&exact);
        exact_plus_one.extend_from_slice(&xz(b"x"));
        assert_eq!(
            decode_wasm_module(exact_plus_one, limit),
            Err(format!("decompressed Wasm exceeds {limit} bytes"))
        );

        let chunk = xz(&vec![0u8; 1024 * 1024]);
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

    #[derive(CandidType)]
    struct WirePublicKeyRequest {
        vk: ByteBuf,
        signing_nonce: ByteBuf,
        schemes: Vec<SignatureScheme>,
    }

    #[derive(CandidType)]
    struct WireRunRequest {
        vk: ByteBuf,
        nonce: ByteBuf,
        encrypted_input: ByteBuf,
        schemes: Vec<SignatureScheme>,
        signing_nonce: ByteBuf,
        committed: Option<ByteBuf>,
    }

    #[derive(CandidType, Deserialize)]
    struct WirePublicKeyResponse {
        keys: Vec<(SignatureScheme, ByteBuf)>,
        attestation: ByteBuf,
    }

    #[derive(CandidType, Deserialize)]
    struct WireRunResponse {
        committed: ByteBuf,
        signatures: Vec<(SignatureScheme, ByteBuf)>,
    }

    fn encode_attestation_message_offline(
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        canister_id: &[u8],
        keys: &BTreeMap<SignatureScheme, ByteBuf>,
    ) -> Vec<u8> {
        let mut entries: Vec<(&[u8], &[u8])> = keys
            .iter()
            .map(|(scheme, key)| {
                let scheme_id: &[u8] = match scheme {
                    SignatureScheme::Ecdsa_Secp256k1 => b"ecdsa-secp256k1",
                    SignatureScheme::Schnorr_Secp256k1 => b"schnorr-secp256k1",
                    SignatureScheme::Ed25519 => b"ed25519",
                    SignatureScheme::Fn_Dsa_1024_V0_4_0 => b"fn-dsa-1024-v0-4-0",
                };
                (scheme_id, key.as_slice())
            })
            .collect();
        entries.sort_by_key(|(scheme_id, _)| *scheme_id);

        let mut msg = Vec::new();
        msg.extend_from_slice(vk);
        msg.extend_from_slice(signing_nonce);
        msg.push(u8::try_from(canister_id.len()).unwrap());
        msg.extend_from_slice(canister_id);
        msg.push(u8::try_from(entries.len()).unwrap());
        for (scheme_id, key) in entries {
            msg.push(u8::try_from(scheme_id.len()).unwrap());
            msg.extend_from_slice(scheme_id);
            msg.extend_from_slice(&u16::try_from(key.len()).unwrap().to_be_bytes());
            msg.extend_from_slice(key);
        }
        msg
    }

    #[test]
    fn wire_scheme_order_and_duplicates_collapse_to_a_set() {
        let dk = DecryptionKey::from_bytes([1; 32]);
        let att_key = sample_sealed_attestation_key(&dk);
        let vk = [0xaa; 32];
        let seed = [5; 32];
        let signing_nonce = [0x51; 32];
        let sealed_seed = dk.seal(&signing::seed_path(&vk), &seed);
        let digest: [u8; 32] = Sha256::digest(b"correct horse battery staple").into();

        let drive_pk = |schemes: Vec<SignatureScheme>, rand: &[u8; 32]| -> Vec<u8> {
            let wire = encode_one(WirePublicKeyRequest {
                vk: ByteBuf::from(vk.to_vec()),
                signing_nonce: ByteBuf::from(signing_nonce.to_vec()),
                schemes,
            })
            .unwrap();
            let decoded: PublicKeyRequest = decode_one(&wire).unwrap();
            let result = sealed_sign::public_keys(
                &dk,
                &vk,
                &sealed_seed,
                &att_key.sealed_secret_key,
                &signing_nonce,
                &CANISTER_ID,
                &decoded.schemes,
                rand,
            );
            encode_one(result).unwrap()
        };

        let canonical_pk = decode_one::<PublicKeyResult>(&drive_pk(
            vec![SignatureScheme::Ed25519, SignatureScheme::Fn_Dsa_1024_V0_4_0],
            &[0x10; 32],
        ))
        .unwrap()
        .unwrap();
        let reversed_and_dup_pk = decode_one::<PublicKeyResult>(&drive_pk(
            vec![
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
                SignatureScheme::Ed25519,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
                SignatureScheme::Ed25519,
            ],
            &[0x11; 32],
        ))
        .unwrap()
        .unwrap();
        assert_eq!(canonical_pk.keys, reversed_and_dup_pk.keys);
        assert_ne!(canonical_pk.attestation, reversed_and_dup_pk.attestation);
        for resp in [&canonical_pk, &reversed_and_dup_pk] {
            assert!(signing::verify_public_keys_attestation(
                &att_key.public_key,
                &vk,
                &signing_nonce,
                &CANISTER_ID,
                &resp.keys,
                &resp.attestation,
            ));
        }

        let single_ed_pk = decode_one::<PublicKeyResult>(&drive_pk(vec![SignatureScheme::Ed25519], &[0x12; 32]))
            .unwrap()
            .unwrap();
        let many_dup_pk = decode_one::<PublicKeyResult>(&drive_pk(vec![SignatureScheme::Ed25519; 4_000], &[0x13; 32]))
            .unwrap()
            .unwrap();
        assert_eq!(single_ed_pk.keys, many_dup_pk.keys);
        assert_ne!(single_ed_pk.attestation, many_dup_pk.attestation);
        assert!(signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &signing_nonce,
            &CANISTER_ID,
            &many_dup_pk.keys,
            &many_dup_pk.attestation,
        ));

        let all_pk_reply = drive_pk(
            vec![
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
                SignatureScheme::Ed25519,
                SignatureScheme::Ecdsa_Secp256k1,
            ],
            &[0x14; 32],
        );
        let wire_pk = decode_one::<Result<WirePublicKeyResponse, Error>>(&all_pk_reply)
            .unwrap()
            .unwrap();
        let wire_pk_order: Vec<SignatureScheme> = wire_pk.keys.iter().map(|(scheme, _)| *scheme).collect();
        assert_eq!(
            wire_pk_order,
            [
                SignatureScheme::Ecdsa_Secp256k1,
                SignatureScheme::Ed25519,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
                SignatureScheme::Schnorr_Secp256k1,
            ]
        );
        let all_keys = decode_one::<PublicKeyResult>(&all_pk_reply).unwrap().unwrap().keys;

        let drive_run = |schemes: Vec<SignatureScheme>, rand: &[u8; 32]| -> Vec<u8> {
            let wire = encode_one(WireRunRequest {
                vk: ByteBuf::from(vk.to_vec()),
                nonce: ByteBuf::from([57u8; 32].to_vec()),
                encrypted_input: ByteBuf::new(),
                schemes,
                signing_nonce: ByteBuf::from(signing_nonce.to_vec()),
                committed: Some(ByteBuf::from(digest.to_vec())),
            })
            .unwrap();
            let decoded: RunRequest = decode_one(&wire).unwrap();
            let committed =
                sealed_sign::commit_output(&decoded.schemes, Some(&digest), GuestOutput::Stdout(digest.to_vec()))
                    .unwrap();
            let result = sealed_sign::sign_committed(
                committed,
                &decoded.schemes,
                &dk,
                &vk,
                &sealed_seed,
                &signing_nonce,
                sealed_sign::SigningRand::Tape(rand),
            );
            encode_one(result).unwrap()
        };

        let canonical_run = decode_one::<RunResult>(&drive_run(SignatureScheme::ALL.to_vec(), &[0x20; 32]))
            .unwrap()
            .unwrap();
        let run_reply = drive_run(
            vec![
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
                SignatureScheme::Ed25519,
                SignatureScheme::Ecdsa_Secp256k1,
                SignatureScheme::Schnorr_Secp256k1,
            ],
            &[0x21; 32],
        );
        let run_result = decode_one::<RunResult>(&run_reply).unwrap().unwrap();
        assert_eq!(run_result.committed, canonical_run.committed);
        for scheme in SignatureScheme::ALL {
            assert!(signing::verify(
                scheme,
                &all_keys[&scheme],
                &canonical_run.committed,
                &canonical_run.signatures[&scheme],
            ));
            assert!(signing::verify(
                scheme,
                &all_keys[&scheme],
                &run_result.committed,
                &run_result.signatures[&scheme],
            ));
            if scheme.uses_aux_rand() {
                assert_ne!(canonical_run.signatures[&scheme], run_result.signatures[&scheme]);
            } else {
                assert_eq!(canonical_run.signatures[&scheme], run_result.signatures[&scheme]);
            }
        }
        let wire_run = decode_one::<Result<WireRunResponse, Error>>(&run_reply)
            .unwrap()
            .unwrap();
        let wire_run_order: Vec<SignatureScheme> = wire_run.signatures.iter().map(|(scheme, _)| *scheme).collect();
        assert_eq!(
            wire_run_order,
            [
                SignatureScheme::Ecdsa_Secp256k1,
                SignatureScheme::Ed25519,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
                SignatureScheme::Schnorr_Secp256k1,
            ]
        );
    }

    #[test]
    fn public_keys_attestation_verifies_and_rejects_any_tampering() {
        let dk = DecryptionKey::from_bytes([1; 32]);
        let att_key = sample_sealed_attestation_key(&dk);
        let vrfy_key = VerifyingKey1024::decode(&att_key.public_key).expect("valid fn-dsa-1024 verifying key");
        let att_domain = DomainContext(b"teevm/v0/public-keys");
        let vk = [0xaa; 32];
        let seed = [5; 32];
        let nonce = [0x42; 32];
        let sealed_seed = dk.seal(&signing::seed_path(&vk), &seed);
        let canister_id = CANISTER_ID.as_slice();
        let other_canister = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x08, 0x01, 0x01];

        let order_a = vec![
            SignatureScheme::Ed25519,
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ecdsa_Secp256k1,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
        ];
        let order_b = vec![
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ed25519,
            SignatureScheme::Ecdsa_Secp256k1,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
        ];

        let call_pk = |schemes: Vec<SignatureScheme>, rand: &[u8; 32]| {
            let wire = encode_one(WirePublicKeyRequest {
                vk: ByteBuf::from(vk.to_vec()),
                signing_nonce: ByteBuf::from(nonce.to_vec()),
                schemes,
            })
            .unwrap();
            let decoded: PublicKeyRequest = decode_one(&wire).unwrap();
            sealed_sign::public_keys(
                &dk,
                &vk,
                &sealed_seed,
                &att_key.sealed_secret_key,
                &nonce,
                canister_id,
                &decoded.schemes,
                rand,
            )
            .unwrap()
        };

        let resp_a = call_pk(order_a, &[0x31; 32]);
        let resp_b = call_pk(order_b, &[0x32; 32]);
        assert_eq!(resp_a.attestation.len(), 1280);
        assert_eq!(resp_a.attestation[0], 0x3A);
        assert_eq!(resp_a.keys, resp_b.keys);
        assert_ne!(resp_a.attestation, resp_b.attestation);
        assert!(signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            canister_id,
            &resp_b.keys,
            &resp_b.attestation,
        ));

        let exact_msg = encode_attestation_message_offline(&vk, &nonce, canister_id, &resp_a.keys);
        assert_eq!(
            Some(exact_msg.clone()),
            signing::public_keys_attestation_message(&vk, &nonce, canister_id, &resp_a.keys)
        );
        assert!(vrfy_key.verify(&resp_a.attestation, &att_domain, &HASH_ID_RAW, &exact_msg));
        assert!(signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            canister_id,
            &resp_a.keys,
            &resp_a.attestation,
        ));

        for pos in [0, 15, 31] {
            let mut bad_vk = vk;
            bad_vk[pos] ^= 0x01;
            assert!(
                !signing::verify_public_keys_attestation(
                    &att_key.public_key,
                    &bad_vk,
                    &nonce,
                    canister_id,
                    &resp_a.keys,
                    &resp_a.attestation,
                ),
                "vk flip at {pos} must fail"
            );
        }

        for pos in [0, 15, 31] {
            let mut bad_nonce = nonce;
            bad_nonce[pos] ^= 0x01;
            assert!(
                !signing::verify_public_keys_attestation(
                    &att_key.public_key,
                    &vk,
                    &bad_nonce,
                    canister_id,
                    &resp_a.keys,
                    &resp_a.attestation,
                ),
                "nonce flip at {pos} must fail"
            );
        }

        assert!(!signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            &other_canister,
            &resp_a.keys,
            &resp_a.attestation,
        ));
        let mut flipped_canister = canister_id.to_vec();
        *flipped_canister.last_mut().unwrap() ^= 0x01;
        assert!(!signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            &flipped_canister,
            &resp_a.keys,
            &resp_a.attestation,
        ));
        assert!(!signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            &canister_id[..canister_id.len() - 1],
            &resp_a.keys,
            &resp_a.attestation,
        ));

        let mut swapped_keys = resp_a.keys.clone();
        let ed_key = swapped_keys[&SignatureScheme::Ed25519].clone();
        let schnorr_key = swapped_keys[&SignatureScheme::Schnorr_Secp256k1].clone();
        swapped_keys.insert(SignatureScheme::Ed25519, schnorr_key);
        swapped_keys.insert(SignatureScheme::Schnorr_Secp256k1, ed_key);
        assert!(!signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            canister_id,
            &swapped_keys,
            &resp_a.attestation,
        ));
        let mut subset_keys = resp_a.keys.clone();
        subset_keys.remove(&SignatureScheme::Ed25519);
        assert!(!signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            canister_id,
            &subset_keys,
            &resp_a.attestation,
        ));

        for (&scheme, key) in &resp_a.keys {
            for pos in [0, key.len() - 1] {
                let mut bad_keys = resp_a.keys.clone();
                bad_keys.get_mut(&scheme).unwrap()[pos] ^= 0x01;
                assert!(
                    !signing::verify_public_keys_attestation(
                        &att_key.public_key,
                        &vk,
                        &nonce,
                        canister_id,
                        &bad_keys,
                        &resp_a.attestation,
                    ),
                    "{scheme:?} key flip at {pos} must fail"
                );
            }
        }

        let single_ed = call_pk(vec![SignatureScheme::Ed25519], &[0x33; 32]);
        assert!(signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            canister_id,
            &single_ed.keys,
            &single_ed.attestation,
        ));
        let ed_bytes = single_ed.keys[&SignatureScheme::Ed25519].clone();
        assert!(!signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            canister_id,
            &BTreeMap::from([(SignatureScheme::Schnorr_Secp256k1, ed_bytes.clone())]),
            &single_ed.attestation,
        ));
        assert!(!signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            canister_id,
            &BTreeMap::from([(SignatureScheme::Ecdsa_Secp256k1, ed_bytes)]),
            &single_ed.attestation,
        ));

        let mut bad_sig = resp_a.attestation.clone();
        bad_sig[42] ^= 0x01;
        assert!(!signing::verify_public_keys_attestation(
            &att_key.public_key,
            &vk,
            &nonce,
            canister_id,
            &resp_a.keys,
            &bad_sig,
        ));
    }

    #[test]
    fn stdout_signature_and_public_keys_attestation_never_cross_verify() {
        let dk = DecryptionKey::from_bytes([1; 32]);
        let att_key = sample_sealed_attestation_key(&dk);
        let vk = [0xaa; 32];
        let seed = [5; 32];
        let signing_nonce = [0x88; 32];
        let sealed_seed = dk.seal(&signing::seed_path(&vk), &seed);
        let schemes = BTreeSet::from([SignatureScheme::Fn_Dsa_1024_V0_4_0, SignatureScheme::Ed25519]);

        let pub_resp = sealed_sign::public_keys(
            &dk,
            &vk,
            &sealed_seed,
            &att_key.sealed_secret_key,
            &signing_nonce,
            &CANISTER_ID,
            &schemes,
            &[0x41; 32],
        )
        .unwrap();
        let module_falcon_pk = &pub_resp.keys[&SignatureScheme::Fn_Dsa_1024_V0_4_0];
        let att_msg =
            signing::public_keys_attestation_message(&vk, &signing_nonce, &CANISTER_ID, &pub_resp.keys).unwrap();

        let falcon_only = BTreeSet::from([SignatureScheme::Fn_Dsa_1024_V0_4_0]);
        let committed = sealed_sign::commit_output(&falcon_only, None, GuestOutput::Stdout(att_msg.clone())).unwrap();
        let run_resp = sealed_sign::sign_committed(
            committed,
            &falcon_only,
            &dk,
            &vk,
            &sealed_seed,
            &signing_nonce,
            sealed_sign::SigningRand::Tape(&[0x42; 32]),
        )
        .unwrap();
        assert_eq!(run_resp.committed.as_slice(), att_msg.as_slice());
        let stdout_sig = &run_resp.signatures[&SignatureScheme::Fn_Dsa_1024_V0_4_0];

        assert!(signing::verify_public_keys_attestation_message(
            &att_key.public_key,
            &att_msg,
            &pub_resp.attestation,
        ));
        assert!(signing::verify(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            module_falcon_pk,
            &att_msg,
            stdout_sig,
        ));

        assert!(!signing::verify_public_keys_attestation_message(
            &att_key.public_key,
            &att_msg,
            stdout_sig,
        ));
        assert!(!signing::verify_public_keys_attestation_message(
            module_falcon_pk,
            &att_msg,
            stdout_sig,
        ));

        assert!(!signing::verify(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &att_key.public_key,
            &att_msg,
            &pub_resp.attestation,
        ));
        assert!(!signing::verify(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            module_falcon_pk,
            &att_msg,
            &pub_resp.attestation,
        ));

        assert!(VerifyingKey1024::decode(module_falcon_pk).unwrap().verify(
            stdout_sig,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            &att_msg,
        ));
        assert!(!VerifyingKey1024::decode(&att_key.public_key).unwrap().verify(
            &pub_resp.attestation,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            &att_msg,
        ));
        assert!(!VerifyingKey1024::decode(module_falcon_pk).unwrap().verify(
            stdout_sig,
            &DomainContext(b"teevm/v0/stdout"),
            &HASH_ID_RAW,
            &att_msg,
        ));
    }
}
