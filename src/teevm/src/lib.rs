//! teeVM canister: deploys WASI guest programs, runs them on private input, and signs their
//! stdout under a key bound to the exact Wasm module. Every operation is paid through an x402
//! gateway, and every module is stored for as long as its storage is paid.

pub mod api;
pub mod billing;
pub mod envelope;
mod guest;
mod secrets;
pub mod signing;
mod store;
mod vetkd;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::Duration,
};

use candid::Principal;
// getrandom backend that always fails: replicated execution must never read OS randomness.
#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

use ic_cdk::{
    api::{is_controller, msg_caller, time},
    init, post_upgrade, query, update,
};
use serde_bytes::ByteBuf;

use crate::{
    api::{
        DeployRequest, DeployResponse, DeployResult, Error, ExtendStorageRequest, ExtendStorageResult, InitArgs,
        ModuleState, ModuleStatus, ModuleStatusResult, Operation, Payment, PaymentReceipt, PaymentStatusResult,
        PrepareRequest, PrepareResponse, PrepareResult, PublicKey, PublicKeyRequest, PublicKeyResult, RunRequest,
        RunResponse, RunResult, SignatureAlgorithm,
    },
    billing::{
        ACCESS_STORAGE_DAYS, DEPLOY_STORAGE_DAYS, FUEL_PER_MEGA_FUEL, GRACE_DAYS, LeaseState, MAX_MEGA_FUEL,
        PAYMENT_RETENTION_DAYS, days_ns,
    },
    guest::{GuestError, GuestInput},
    secrets::DecryptionKey,
    store::{Config, DeployedModule, Lease, ModuleV0, PaymentId, PaymentRecord, SealedSigningKey, SigningKeys, Vk},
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

const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Removing a module decodes its record, Wasm bytes included, so a sweep removes few at a time.
const SWEEP_MODULE_BATCH: usize = 8;
const SWEEP_PAYMENT_BATCH: usize = 512;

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
    let mut config = Config {
        vetkd_key_name: args.vetkd_key_name,
        gateways: Vec::new(),
    };
    config.set_gateways(&args.gateways.unwrap_or_default());
    store::set_config(config);
    schedule_decryption_key_fetch();
    schedule_sweep();
}

#[post_upgrade]
fn post_upgrade(args: Option<InitArgs>) {
    let mut config = store::config();
    if let Some(args) = args {
        if args.vetkd_key_name != config.vetkd_key_name {
            ic_cdk::trap(format!(
                "vetkd_key_name is fixed at install (`{}`); changing it would orphan every sealed signing key",
                config.vetkd_key_name
            ));
        }
        if let Some(gateways) = args.gateways {
            config.set_gateways(&gateways);
            store::set_config(config);
        }
    }
    schedule_decryption_key_fetch();
    schedule_sweep();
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

/// Paid calls come only from an x402 gateway, which verified the payment before calling.
fn require_gateway() -> Result<(), Error> {
    if store::config().is_gateway(&msg_caller()) {
        Ok(())
    } else {
        Err(Error::PaymentRequired)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Charge {
    /// This call consumes the payment and applies the operation's effects.
    New,
    /// A retry of the request that consumed the payment: answer again and change nothing.
    Retry,
}

/// A paid call whose payment covers its price.
struct PaidCall {
    id: PaymentId,
    amount: u64,
    operation: Operation,
    request_digest: [u8; 32],
}

impl PaidCall {
    fn admit(payment: &Payment, operation: Operation, price: u64, request_digest: [u8; 32]) -> Result<Self, Error> {
        let id = parse_bytes32("payment id", &payment.id)?;
        if payment.amount < price {
            return Err(Error::InsufficientPayment {
                required: price,
                paid: payment.amount,
            });
        }
        let call = Self {
            id,
            amount: payment.amount,
            operation,
            request_digest,
        };
        call.check()?;
        Ok(call)
    }

    fn check(&self) -> Result<Charge, Error> {
        match store::payment(&self.id) {
            None => Ok(Charge::New),
            Some(record) if record.operation == self.operation && record.request_digest == self.request_digest => {
                Ok(Charge::Retry)
            }
            Some(_) => Err(Error::PaymentAlreadyUsed),
        }
    }

    /// Consumes the payment unless this is a retry. Call it after the last `await`, next to the
    /// operation's effects, so a trap rolls both back and a concurrent call cannot slip between.
    fn charge(&self, now: u64) -> Result<Charge, Error> {
        let charge = self.check()?;
        if charge == Charge::New {
            store::insert_payment(
                &self.id,
                PaymentRecord {
                    operation: self.operation,
                    request_digest: self.request_digest,
                    amount: self.amount,
                    consumed_at: now,
                },
            );
        }
        Ok(charge)
    }
}

/// A module as paid calls see it at a given time.
enum Stored {
    Absent,
    Live { expires_at: u64 },
    Expired { expires_at: u64 },
}

fn stored_module(vk: &Vk, now: u64) -> Result<Stored, Error> {
    if !store::contains_module(vk) {
        return Ok(Stored::Absent);
    }
    let Some(lease) = store::lease(vk) else {
        // A module an older canister stored gets its lease from the upgrade backfill.
        return if signing_keys_pending() {
            Err(Error::NotReady)
        } else {
            Ok(Stored::Absent)
        };
    };
    let expires_at = lease.expires_at;
    Ok(match billing::lease_state(expires_at, now) {
        LeaseState::Live => Stored::Live { expires_at },
        LeaseState::Expired => Stored::Expired { expires_at },
        LeaseState::Deleted => Stored::Absent,
    })
}

fn module_expired(expires_at: u64) -> Error {
    Error::ModuleExpired {
        expired_at: expires_at,
        deleted_at: billing::deleted_at(expires_at),
    }
}

/// The expiry of a module that is live at `now`.
fn require_live_module(vk: &Vk, now: u64) -> Result<u64, Error> {
    match stored_module(vk, now)? {
        Stored::Live { expires_at } => Ok(expires_at),
        Stored::Expired { expires_at } => Err(module_expired(expires_at)),
        Stored::Absent => Err(Error::ModuleNotFound),
    }
}

fn extend_lease(vk: &Vk, expires_at: u64, now: u64, days: u32) -> u64 {
    let expires_at = billing::extended(expires_at, now, days);
    store::set_lease(vk, Lease { expires_at });
    expires_at
}

/// Stores the module and its keys and buys 100 days of storage. Deploying a stored module, even
/// an expired one, keeps its keys and adds 100 days.
#[update]
async fn deploy(request: DeployRequest, payment: Payment) -> DeployResult {
    require_gateway()?;
    let wasm = request.wasm_module.into_vec();
    let vk = module_hash(&wasm);
    let paid = PaidCall::admit(
        &payment,
        Operation::Deploy,
        billing::deploy_price(wasm.len()),
        billing::request_digest(Operation::Deploy, &[&vk]),
    )?;
    guest::validate(&wasm).map_err(Error::InvalidModule)?;

    let mut signing_keys = stored_signing_keys(&vk).unwrap_or_default();
    if SignatureAlgorithm::ALL
        .into_iter()
        .any(|algorithm| signing_keys.get(algorithm).is_none())
    {
        let decryption_key = decryption_key().await?;
        for algorithm in SignatureAlgorithm::ALL {
            if signing_keys.get(algorithm).is_some() {
                continue;
            }
            signing_keys.insert_if_absent(
                algorithm,
                derive_sealed_signing_key(&decryption_key, &vk, algorithm).await?,
            );
        }
    }

    let now = time();
    let charge = paid.charge(now)?;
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
    let lease = store::lease(&vk);
    let expires_at = match (charge, lease) {
        (Charge::Retry, Some(lease)) => lease.expires_at,
        (_, lease) => extend_lease(
            &vk,
            lease.map_or(now, |lease| lease.expires_at),
            now,
            DEPLOY_STORAGE_DAYS,
        ),
    };
    // A trap here also rolls back the charge.
    Ok(deploy_response(&vk, expires_at).expect("every signing key was just stored"))
}

/// Returns a stored public key and adds a day to the module's storage.
#[update]
fn public_key(request: PublicKeyRequest, payment: Payment) -> PublicKeyResult {
    require_gateway()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let algorithm = request.algorithm;
    let paid = PaidCall::admit(
        &payment,
        Operation::PublicKey,
        billing::PUBLIC_KEY_PRICE,
        billing::request_digest(Operation::PublicKey, &[&vk, algorithm.path_segment().as_bytes()]),
    )?;

    let now = time();
    let expires_at = require_live_module(&vk, now)?;
    let stored = stored_signing_keys(&vk).ok_or(Error::ModuleNotFound)?;
    let public_key = ByteBuf::from(require_signing_key(&stored, algorithm)?.public_key.clone());
    if paid.charge(now)? == Charge::New {
        extend_lease(&vk, expires_at, now, ACCESS_STORAGE_DAYS);
    }
    Ok(public_key)
}

/// Returns the input encryption key and adds a day to the module's storage. Works before the
/// module is deployed, so a client can encrypt early.
#[update]
async fn prepare(request: PrepareRequest, payment: Payment) -> PrepareResult {
    require_gateway()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let nonce = parse_bytes32("nonce", &request.nonce)?;
    let paid = PaidCall::admit(
        &payment,
        Operation::Prepare,
        billing::PREPARE_PRICE,
        billing::request_digest(Operation::Prepare, &[&vk, &nonce]),
    )?;
    let key = decryption_key().await?;

    let now = time();
    let expires_at = match stored_module(&vk, now)? {
        Stored::Absent => None,
        Stored::Live { expires_at } => Some(expires_at),
        Stored::Expired { expires_at } => return Err(module_expired(expires_at)),
    };
    let expires_at = match (paid.charge(now)?, expires_at) {
        (Charge::New, Some(expires_at)) => Some(extend_lease(&vk, expires_at, now, ACCESS_STORAGE_DAYS)),
        (_, expires_at) => expires_at,
    };
    Ok(PrepareResponse {
        encryption_key: ByteBuf::from(key.input_encryption_key(&vk, &nonce)),
        expires_at,
    })
}

/// Runs the guest with the declared fuel and signs its stdout. Once the guest has started, the
/// run is charged whether or not it succeeds.
#[update]
async fn run(request: RunRequest, payment: Payment) -> RunResult {
    require_gateway()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let nonce = parse_bytes32("nonce", &request.nonce)?;
    let expected_output = request
        .public_input
        .as_deref()
        .map(hex::decode)
        .transpose()
        .map_err(|_| Error::InvalidArgument("public_input must be hex".to_string()))?;
    let mega_fuel_limit = request.mega_fuel_limit;
    if !(1..=MAX_MEGA_FUEL).contains(&mega_fuel_limit) {
        return Err(Error::InvalidArgument(format!(
            "mega_fuel_limit must be 1 to {MAX_MEGA_FUEL}, got {mega_fuel_limit}"
        )));
    }
    let algorithm = request.algorithm;
    let public_input = request.public_input.as_deref();
    let request_digest = billing::request_digest(
        Operation::Run,
        &[
            &vk,
            &nonce,
            &request.encrypted_input,
            &[u8::from(public_input.is_some())],
            public_input.unwrap_or_default().as_bytes(),
            algorithm.path_segment().as_bytes(),
            &mega_fuel_limit.to_le_bytes(),
        ],
    );
    let paid = PaidCall::admit(
        &payment,
        Operation::Run,
        billing::run_price(mega_fuel_limit),
        request_digest,
    )?;
    let key = decryption_key().await?;

    let now = time();
    require_live_module(&vk, now)?;
    let DeployedModule::V0(module) = store::get_module(&vk).ok_or(Error::ModuleNotFound)?;
    let stored = require_signing_key(&module.signing_keys, algorithm)?;
    let path = signing::derivation_path(&vk, algorithm);
    let secret_key = key.unseal(&path, &stored.sealed_secret).ok_or_else(|| {
        if signing_keys_pending() {
            Error::NotReady
        } else {
            Error::KeyDerivationFailed(format!("stored {} key does not unseal", algorithm.path_segment()))
        }
    })?;
    let private_input = key
        .open_input(&vk, &nonce, &request.encrypted_input)
        .ok_or(Error::DecryptionFailed)?;
    paid.check()?;

    let random_seed = key.guest_random_seed(&vk, &private_input, public_input);
    let outcome = guest::run(
        &module.wasm,
        GuestInput {
            stdin: private_input.to_vec(),
            argument: request.public_input,
            random_seed,
            fuel: u64::from(mega_fuel_limit) * FUEL_PER_MEGA_FUEL,
        },
    )
    .map_err(|error| match error {
        GuestError::OutputTooLarge => Error::OutputTooLarge,
        GuestError::Invalid(reason) => Error::InvalidModule(reason),
        GuestError::Exit(code) => Error::GuestFailed(format!("exited with status {code}")),
        GuestError::OutOfFuel => Error::GuestFailed("ran out of fuel".to_string()),
        GuestError::Trap(reason) => Error::GuestFailed(reason),
    })
    .and_then(|output| {
        if expected_output.is_some_and(|expected| expected != output.stdout) {
            return Err(Error::PublicInputMismatch);
        }
        let signature = signing::sign(algorithm, &secret_key, &output.stdout).map_err(Error::KeyDerivationFailed)?;
        Ok(RunResponse {
            committed: ByteBuf::from(output.stdout),
            signature: ByteBuf::from(signature),
            fuel_used: output.fuel_used,
        })
    });

    let charged = match &outcome {
        Ok(_) => true,
        Err(error) => error.is_charged(),
    };
    if charged {
        paid.charge(now)?;
    }
    outcome
}

/// Buys `days` more storage for a module that has not been deleted, expired or not.
#[update]
fn extend_storage(request: ExtendStorageRequest, payment: Payment) -> ExtendStorageResult {
    require_gateway()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let days = request.days;
    if days == 0 {
        return Err(Error::InvalidArgument("days must be at least 1".to_string()));
    }
    let paid = PaidCall::admit(
        &payment,
        Operation::ExtendStorage,
        billing::extend_storage_price(days),
        billing::request_digest(Operation::ExtendStorage, &[&vk, &days.to_le_bytes()]),
    )?;

    let now = time();
    let expires_at = match stored_module(&vk, now)? {
        Stored::Live { expires_at } | Stored::Expired { expires_at } => expires_at,
        Stored::Absent => return Err(Error::ModuleNotFound),
    };
    if paid.check()? == Charge::Retry {
        return Ok(expires_at);
    }
    let max_days = billing::max_extension_days(expires_at, now);
    if days > max_days {
        return Err(Error::StorageHorizonExceeded { max_days });
    }
    paid.charge(now)?;
    Ok(extend_lease(&vk, expires_at, now, days))
}

/// Free: when the module's storage runs out and when it will be deleted.
#[query]
fn module_status(vk: ByteBuf) -> ModuleStatusResult {
    let vk = parse_bytes32("vk", &vk)?;
    let (state, expires_at) = match stored_module(&vk, time())? {
        Stored::Live { expires_at } => (ModuleState::Live, expires_at),
        Stored::Expired { expires_at } => (ModuleState::Expired, expires_at),
        Stored::Absent => return Err(Error::ModuleNotFound),
    };
    Ok(ModuleStatus {
        state,
        expires_at,
        deleted_at: billing::deleted_at(expires_at),
    })
}

/// Free: whether a payment was consumed, for gateways reconciling settlement. A payment is
/// forgotten 7 days after it is consumed.
#[query]
fn payment_status(id: ByteBuf) -> PaymentStatusResult {
    let id = parse_bytes32("payment id", &id)?;
    Ok(store::payment(&id).map(|record| PaymentReceipt {
        operation: record.operation,
        amount: record.amount,
        consumed_at: record.consumed_at,
        request_digest: ByteBuf::from(record.request_digest.to_vec()),
    }))
}

/// Replaces the principals allowed to make paid calls. Controllers only.
#[update]
fn set_gateways(gateways: Vec<Principal>) {
    if !is_controller(&msg_caller()) {
        ic_cdk::trap("only a controller can set the gateways");
    }
    let mut config = store::config();
    config.set_gateways(&gateways);
    store::set_config(config);
}

/// After a long gap between rounds, a plain interval timer runs at most five overdue sweeps and
/// skips to the next interval. `set_timer_interval_serial` would replay every missed interval.
fn schedule_sweep() {
    ic_cdk_timers::set_timer_interval(SWEEP_INTERVAL, || async { sweep() });
}

/// Deletes modules whose grace period has ended and forgets payments past retention. A full batch
/// schedules another one right away.
fn sweep() {
    let now = time();
    let removed = store::remove_modules_expired_through(now.saturating_sub(days_ns(GRACE_DAYS)), SWEEP_MODULE_BATCH);
    let forgotten = store::remove_payments_consumed_through(
        now.saturating_sub(days_ns(PAYMENT_RETENTION_DAYS)),
        SWEEP_PAYMENT_BATCH,
    );
    if removed == SWEEP_MODULE_BATCH || forgotten == SWEEP_PAYMENT_BATCH {
        ic_cdk_timers::set_timer(Duration::ZERO, async { sweep() });
    }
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
/// and records the last one examined. A module stored before storage was paid for gets
/// [`DEPLOY_STORAGE_DAYS`] from now. Returns whether another batch remains.
async fn fill_missing_signing_key_batch() -> Result<bool, Error> {
    let decryption_key = decryption_key().await?;
    let vks = store::module_vks_after(store::backfill_cursor(), BACKFILL_BATCH);
    if vks.is_empty() {
        store::set_backfill_cursor(None);
        return Ok(false);
    }

    for vk in vks {
        if store::lease(&vk).is_none() {
            store::set_lease(
                &vk,
                Lease {
                    expires_at: time().saturating_add(days_ns(DEPLOY_STORAGE_DAYS)),
                },
            );
        }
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

/// `None` until every algorithm's key is stored.
fn deploy_response(vk: &Vk, expires_at: u64) -> Option<DeployResponse> {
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
        expires_at,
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
    fn run_response_has_a_signature_and_no_public_key() {
        let service = __export_service();
        let start = service.find("type RunResponse").expect("RunResponse");
        let body = &service[start..];
        let end = body.find("};").expect("end of RunResponse");
        let body = &body[..end];
        assert!(body.contains("signature"));
        assert!(body.contains("committed"));
        assert!(!body.contains("public_key"), "{body}");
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
