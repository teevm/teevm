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

use std::{cell::RefCell, future::Future, rc::Rc, time::Duration};

#[cfg(test)]
use std::cell::Cell;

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
use ic_cdk::{init, post_upgrade, query, update};
use ic_cdk_management_canister::raw_rand;
use serde_bytes::ByteBuf;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    api::{
        DeployRequest, DeployResponse, DeployResult, Error, HedgeState, HedgeStatus, HedgeStatusResult, InitArgs,
        MAX_RUN_INSTRUCTIONS, PRICES, PrepareError, PrepareRequest, PrepareResponse, PrepareResult, Prices,
        ProvisionResult, ProvisioningKeyResult, PublicKeyRequest, PublicKeyResult, RunRequest, RunResponse, RunResult,
        SignatureScheme,
    },
    guest::GuestInput,
    hedge::{EphemeralProvisioningKey, OpenProvisionError},
    secrets::{DecryptionKey, RawDecryptionKey},
    store::{Config, DeployedModule, HedgeRecord, ModuleV0, Vk},
};

/// The module VK: BLAKE3 of the Wasm bytes.
pub fn module_hash(wasm: &[u8]) -> Vk {
    *blake3::hash(wasm).as_bytes()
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
    /// Counts signing-key derivations so a test can see that a failed guest never derives one.
    #[cfg(test)]
    static UNSEAL_COUNT: Cell<u32> = const { Cell::new(0) };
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
    Ok(ReadyKeys { decryption_key })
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
            "vetkd_key_name is fixed at install (`{}`); changing it would change every key derived from vetKD",
            config.vetkd_key_name
        ));
    }
    schedule_decryption_key_fetch();
    if matches!(store::hedge_record(), HedgeRecord::Unset) {
        schedule_provisioning_key_fetch();
    }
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
    let wasm = request.wasm_module.into_vec();
    // The decryption key is fetched for free. Validation is the work the price pays for, so an
    // invalid module stays charged, and a module that validates is charged this once. Deploy
    // installs the module. It does not derive or return signing keys.
    ready_keys().await?;
    billing::charge(caller, PRICES.deploy(wasm.len())).await?;
    guest::validate(&wasm).map_err(Error::InvalidModule)?;
    let vk = module_hash(&wasm);
    let response = DeployResponse {
        vk: ByteBuf::from(vk.to_vec()),
    };
    if store::contains_module(&vk) {
        return Ok(response);
    }
    store::insert_module_if_absent(
        vk,
        DeployedModule::V0(ModuleV0 {
            wasm,
            signing_keys: Default::default(),
        }),
    );
    Ok(response)
}

#[update]
async fn public_keys(request: PublicKeyRequest) -> PublicKeyResult {
    // A scheme this build does not define fails while the argument is decoded, before this
    // function runs, so no signing key is derived and the caller is not charged.
    let caller = billing::caller()?;
    let vk = parse_bytes32("vk", &request.vk)?;
    let signing_nonce = parse_bytes32("signing_nonce", &request.signing_nonce)?;
    schemes_argument(&request.schemes)?;
    // Keys are served only once S is set. The hedged seed is never returned on its own.
    // Drop S before the charge await. Derivation reads it again after vetKD returns.
    ready_keys().await?;
    if !store::contains_module(&vk) {
        return Err(Error::ModuleNotFound);
    }

    billing::charge(caller, PRICES.public_key).await?;
    let mut public_keys = Vec::with_capacity(request.schemes.len());
    for scheme in request.schemes {
        // Drop the secret before the next vetKD await. Only the public key leaves this iteration.
        public_keys.push(ByteBuf::from(
            sealed_sign::public_key(&vk, scheme, &signing_nonce).await?,
        ));
    }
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
    let signing_nonce = parse_bytes32("signing_nonce", &request.signing_nonce)?;
    schemes_argument(&request.schemes)?;
    let precommitted = parse_committed(request.committed.as_ref(), &request.schemes)?;
    if !signatures_fit(&request.schemes) {
        return Err(Error::InvalidArgument(
            "signatures do not fit in the response".to_string(),
        ));
    }
    let key = ready_keys().await?.decryption_key;

    let DeployedModule::V0(module) = store::get_module(&vk).ok_or(Error::ModuleNotFound)?;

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
    // The prepare nonce and `committed` are not inputs. The guest seed follows the module and the
    // private input only, so identical guest inputs repeat the same random bytes.
    let random_seed = key.guest_random_seed(&vk, &private_input);
    ic_cdk::println!("run loading");
    let schemes = request.schemes;
    sealed_sign::finish_run(
        &module.wasm,
        &schemes,
        precommitted,
        GuestInput {
            stdin: private_input,
            random_seed,
        },
        |ran| async move {
            refund_unused(caller, cap).await;
            Ok(ran)
        },
        &vk,
        &signing_nonce,
    )
    .await
}

/// `committed`, when the caller sent one, must be 32 bytes. ECDSA requires it.
///
/// A missing or wrong-length value is `InvalidArgument` and is not charged. The guest's stdout is
/// checked against these bytes later, after the guest returns.
fn parse_committed(committed: Option<&ByteBuf>, schemes: &[SignatureScheme]) -> Result<Option<[u8; 32]>, Error> {
    match committed {
        Some(bytes) => bytes
            .as_slice()
            .try_into()
            .map(Some)
            .map_err(|_| Error::InvalidArgument(format!("committed must be 32 bytes, got {}", bytes.len()))),
        None if schemes.contains(&SignatureScheme::Ecdsa_Secp256k1) => Err(Error::InvalidArgument(
            "committed is required for ecdsa-secp256k1".to_string(),
        )),
        None => Ok(None),
    }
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

/// Guest commit, and the only path that returns a signing secret.
///
/// [`Committed`] is private. Nothing outside this module can construct it, and
/// [`Committed::signing_secret`] requires one, so a secret read written into `run` before the
/// guest does not compile. [`public_key`] returns only the public half.
mod sealed_sign {
    use super::{
        ByteBuf, Error, Future, GuestInput, HedgeRecord, RunResponse, SignatureScheme, Vk, guest, signing, store, vetkd,
    };
    use zeroize::Zeroizing;

    /// Stdout the guest committed, after it passes the output checks for the requested schemes.
    struct Committed {
        stdout: Vec<u8>,
    }

    impl Committed {
        /// Fails when the guest trapped, exited non-zero, wrote too much, or an ECDSA stdout is
        /// not the precommitted 32 bytes. Does not derive a signing key.
        fn from_ran(
            ran: guest::Ran,
            schemes: &[SignatureScheme],
            precommitted: Option<&[u8; 32]>,
        ) -> Result<Self, Error> {
            let stdout = ran.stdout.map_err(|error| match error {
                guest::GuestError::OutputTooLarge => Error::OutputTooLarge,
                guest::GuestError::Exit(code) => Error::GuestFailed(format!("exited with status {code}")),
                guest::GuestError::Trap(reason) => Error::GuestFailed(reason),
            })?;
            if schemes.contains(&SignatureScheme::Ecdsa_Secp256k1) {
                let Some(expected) = precommitted else {
                    return Err(Error::InvalidOutput("ecdsa-secp256k1 requires committed".to_string()));
                };
                if stdout.len() != signing::ECDSA_MESSAGE_LEN {
                    return Err(Error::InvalidOutput(format!(
                        "ecdsa-secp256k1 requires a {}-byte output, got {}",
                        signing::ECDSA_MESSAGE_LEN,
                        stdout.len()
                    )));
                }
                if stdout.as_slice() != expected {
                    return Err(Error::InvalidOutput(
                        "ecdsa-secp256k1 output does not match committed".to_string(),
                    ));
                }
            }
            Ok(Self { stdout })
        }

        /// The signing secret for this committed stdout. Callers outside this module cannot build
        /// a [`Committed`], so they cannot ask for a secret before the guest has committed.
        async fn signing_secret(
            &self,
            vk: &Vk,
            scheme: SignatureScheme,
            signing_nonce: &[u8; 32],
        ) -> Result<Zeroizing<Vec<u8>>, Error> {
            {
                let _proof = self;
            }
            Ok(derive_signing_keypair(vk, scheme, signing_nonce).await?.secret_key)
        }
    }

    /// The public half for `(vk, scheme, signing_nonce)`. The secret is dropped here.
    pub(super) async fn public_key(
        vk: &Vk,
        scheme: SignatureScheme,
        signing_nonce: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        Ok(derive_signing_keypair(vk, scheme, signing_nonce).await?.public_key)
    }

    /// `SS' = BLAKE3-KDF("teevm/v0/signing-seed", SS₀ || S)`, then
    /// `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' || signing_nonce)`.
    async fn derive_signing_keypair(
        vk: &Vk,
        scheme: SignatureScheme,
        signing_nonce: &[u8; 32],
    ) -> Result<signing::SigningKeyPair, Error> {
        let path = signing::derivation_path(vk, scheme);
        let key_name = store::config().vetkd_key_name;
        let vetkey = vetkd::derive_vetkey(&key_name, vetkd::SIGNING_KEY_CONTEXT, path.as_bytes())
            .await
            .map_err(Error::KeyDerivationFailed)?;
        // Read S only after vetKD returns, so it is not live across that await. The record wipes
        // its copy on drop; `hedge` borrows that copy and is not a second plain array.
        let record = store::hedge_record();
        let hedge = match &record {
            HedgeRecord::Provisioned(secret) => secret,
            HedgeRecord::Unset => return Err(Error::NotReady),
        };
        let seed = signing::seed_from_vetkey(&vetkey, hedge);
        let mixed = signing::mix_signing_nonce(&seed, signing_nonce);
        Ok(signing::derive(scheme, &mixed))
    }

    /// Runs the guest, lets `between` run (the credit await), then derives signing keys.
    ///
    /// A trap, a non-zero exit, oversized output, or an ECDSA stdout that is not the precommitted
    /// bytes returns before any signing secret is derived.
    pub(super) async fn finish_run<F, Fut>(
        wasm: &[u8],
        schemes: &[SignatureScheme],
        precommitted: Option<[u8; 32]>,
        input: GuestInput,
        between: F,
        vk: &Vk,
        signing_nonce: &[u8; 32],
    ) -> Result<RunResponse, Error>
    where
        F: FnOnce(guest::Ran) -> Fut,
        Fut: Future<Output = Result<guest::Ran, Error>>,
    {
        let committed = commit(wasm, schemes, precommitted, input, between).await?;
        let mut signatures = Vec::with_capacity(schemes.len());
        for scheme in schemes.iter().copied() {
            let signature = {
                let secret = committed.signing_secret(vk, scheme, signing_nonce).await?;
                let signature = sign_stdout(scheme, &secret, &committed.stdout)?;
                drop(secret);
                signature
            };
            signatures.push(ByteBuf::from(signature));
        }
        Ok(RunResponse {
            committed: ByteBuf::from(committed.stdout),
            signatures,
        })
    }

    /// Same guest path as [`finish_run`], with a test double in place of vetKD.
    #[cfg(test)]
    pub(super) async fn finish_run_with<F, Fut, D, DFut>(
        wasm: &[u8],
        schemes: &[SignatureScheme],
        precommitted: Option<[u8; 32]>,
        input: GuestInput,
        between: F,
        derive: D,
    ) -> Result<RunResponse, Error>
    where
        F: FnOnce(guest::Ran) -> Fut,
        Fut: Future<Output = Result<guest::Ran, Error>>,
        D: Fn(SignatureScheme) -> DFut,
        DFut: Future<Output = Result<Zeroizing<Vec<u8>>, Error>>,
    {
        let committed = commit(wasm, schemes, precommitted, input, between).await?;
        sign(schemes, committed, |scheme, _committed| derive(scheme)).await
    }

    async fn commit<F, Fut>(
        wasm: &[u8],
        schemes: &[SignatureScheme],
        precommitted: Option<[u8; 32]>,
        input: GuestInput,
        between: F,
    ) -> Result<Committed, Error>
    where
        F: FnOnce(guest::Ran) -> Fut,
        Fut: Future<Output = Result<guest::Ran, Error>>,
    {
        #[cfg(test)]
        let derived = super::UNSEAL_COUNT.with(std::cell::Cell::get);
        let ran = guest::run(wasm, input).map_err(Error::InvalidModule)?;
        #[cfg(test)]
        assert_eq!(
            super::UNSEAL_COUNT.with(std::cell::Cell::get),
            derived,
            "signing keys stay underived while the guest runs"
        );
        let ran = between(ran).await?;
        Committed::from_ran(ran, schemes, precommitted.as_ref())
    }

    async fn sign<D, DFut>(schemes: &[SignatureScheme], committed: Committed, derive: D) -> Result<RunResponse, Error>
    where
        D: Fn(SignatureScheme, &Committed) -> DFut,
        DFut: Future<Output = Result<Zeroizing<Vec<u8>>, Error>>,
    {
        let mut signatures = Vec::with_capacity(schemes.len());
        for scheme in schemes.iter().copied() {
            let signature = {
                let secret = derive(scheme, &committed).await?;
                let signature = sign_stdout(scheme, &secret, &committed.stdout)?;
                drop(secret);
                signature
            };
            signatures.push(ByteBuf::from(signature));
        }

        Ok(RunResponse {
            committed: ByteBuf::from(committed.stdout),
            signatures,
        })
    }

    fn sign_stdout(scheme: SignatureScheme, secret: &[u8], stdout: &[u8]) -> Result<Vec<u8>, Error> {
        signing::sign(scheme, secret, stdout).map_err(|error| match error {
            signing::SignError::InvalidOutput(reason) => Error::InvalidOutput(reason),
            signing::SignError::SigningFailed(reason) => Error::KeyDerivationFailed(reason),
        })
    }
}

/// One signature per requested scheme, in request order. The caller has already rejected an empty
/// list and a repeat. Production signs inside `sealed_sign`; this helper is what the unit test
/// checks.
#[cfg_attr(not(test), allow(dead_code))]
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

fn scheme_slot(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => 0,
        SignatureScheme::Schnorr_Secp256k1 => 1,
        SignatureScheme::Ed25519 => 2,
        SignatureScheme::Falcon_1024 => 3,
    }
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use std::cell::Cell;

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
    fn a_failed_guest_does_not_derive_signing_keys() {
        let scheme = SignatureScheme::Ed25519;
        let pair = signing::derive(scheme, &[5; 32]);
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
        let secret = pair.secret_key.clone();
        let drive = |wasm: &[u8]| {
            let secret = secret.clone();
            ready(super::sealed_sign::finish_run_with(
                wasm,
                &schemes,
                None,
                guest::GuestInput {
                    stdin: Zeroizing::new(Vec::new()),
                    random_seed: [0; 32],
                },
                |ran| async move { Ok(ran) },
                move |_| {
                    super::note_unseal();
                    let secret = secret.clone();
                    async move { Ok(secret) }
                },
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
            "a guest that does not commit never derives a signing key"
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
    fn ecdsa_precommit_rejects_before_derivation_and_allows_other_schemes() {
        let mut public_keys: [Vec<u8>; SignatureScheme::ALL.len()] = Default::default();
        let mut secrets: [Option<Zeroizing<Vec<u8>>>; SignatureScheme::ALL.len()] = Default::default();
        for scheme in SignatureScheme::ALL {
            let pair = signing::derive(scheme, &[5; 32]);
            let slot = super::scheme_slot(scheme);
            public_keys[slot] = pair.public_key;
            secrets[slot] = Some(pair.secret_key);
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

        let drive = |payload: &[u8], schemes: &[SignatureScheme], precommitted: Option<[u8; 32]>| {
            let secrets = secrets.clone();
            ready(super::sealed_sign::finish_run_with(
                &cat,
                schemes,
                precommitted,
                guest::GuestInput {
                    stdin: Zeroizing::new(payload.to_vec()),
                    random_seed: [0; 32],
                },
                |ran| async move { Ok(ran) },
                move |scheme| {
                    super::note_unseal();
                    let secret = secrets[super::scheme_slot(scheme)].clone().unwrap();
                    async move { Ok(secret) }
                },
            ))
        };

        let bad_payloads: [&[u8]; 3] = [&[], &[0xaa; 31], &[0xaa; 33]];
        super::UNSEAL_COUNT.with(|count| count.set(0));
        for payload in bad_payloads {
            // ECDSA alone fails before unseal.
            assert!(
                matches!(
                    drive(payload, &[SignatureScheme::Ecdsa_Secp256k1], Some([0x11; 32])),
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
                        ],
                        Some([0x11; 32]),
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
            "wrong-length ECDSA outputs must never derive a signing key"
        );

        // Non-ECDSA schemes sign those exact payloads, with committed omitted.
        for payload in bad_payloads {
            for scheme in [
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Ed25519,
                SignatureScheme::Falcon_1024,
            ] {
                let response = drive(payload, &[scheme], None).unwrap();
                assert_eq!(response.committed.as_slice(), payload);
                assert!(signing::verify(
                    scheme,
                    &public_keys[super::scheme_slot(scheme)],
                    payload,
                    &response.signatures[0]
                ));
            }
        }

        // A 32-byte stdout that is not the precommit fails with no signature and no derivation.
        let valid = [0x33u8; 32];
        let derived = super::UNSEAL_COUNT.with(Cell::get);
        assert!(matches!(
            drive(&valid, &[SignatureScheme::Ecdsa_Secp256k1], Some([0x44; 32])),
            Err(Error::InvalidOutput(_))
        ));
        assert_eq!(super::UNSEAL_COUNT.with(Cell::get), derived);

        // Valid 32-byte output that matches committed succeeds for ECDSA alone and for a mixed list.
        super::UNSEAL_COUNT.with(|count| count.set(0));
        let single = drive(&valid, &[SignatureScheme::Ecdsa_Secp256k1], Some(valid)).unwrap();
        assert_eq!(single.committed.as_slice(), valid.as_slice());
        assert_eq!(super::UNSEAL_COUNT.with(Cell::get), 1);
        assert!(signing::verify(
            SignatureScheme::Ecdsa_Secp256k1,
            &public_keys[super::scheme_slot(SignatureScheme::Ecdsa_Secp256k1)],
            &valid,
            &single.signatures[0]
        ));

        let mixed = drive(&valid, &SignatureScheme::ALL, Some(valid)).unwrap();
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
        assert!(request.contains("signing_nonce : blob"), "{request}");
        assert!(request.contains("committed : opt blob"), "{request}");
        assert!(!request.contains("scheme :"), "{request}");
        assert!(!request.contains("public_input"), "{request}");
        assert!(response.contains("signatures : vec blob"), "{response}");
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
    fn committed_is_required_for_ecdsa_and_must_be_32_bytes() {
        let ecdsa = [SignatureScheme::Ecdsa_Secp256k1];
        let ed25519 = [SignatureScheme::Ed25519];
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
                super::parse_committed(Some(bytes), &ed25519),
                Err(Error::InvalidArgument(format!("committed must be 32 bytes, got {len}")))
            );
        }
        let exact = ByteBuf::from(vec![0x7a; 32]);
        assert_eq!(super::parse_committed(Some(&exact), &ecdsa).unwrap(), Some([0x7a; 32]));
    }

    #[test]
    fn public_keys_takes_schemes_and_returns_keys() {
        let service = __export_service();
        let request = candid_type_body(&service, "PublicKeyRequest");
        assert!(request.contains("schemes : vec SignatureScheme"), "{request}");
        assert!(request.contains("signing_nonce : blob"), "{request}");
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
}
