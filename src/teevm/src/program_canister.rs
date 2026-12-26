//! Program canisters: one per deployed guest, controlled by teeVM, holding no keys.

use std::{cell::RefCell, collections::BTreeSet, io::Write};

use candid::Nat;
use flate2::{Compression, GzBuilder};
use ic_cdk::api::{canister_self, subnet_self_node_count};
use ic_cdk::call::{Call, CallFailed, Error as CallError, RejectCode};
use ic_cdk_management_canister::{
    CanisterInstallMode, CanisterSettings, CanisterStatusArgs, ChunkHash, ClearChunkStoreArgs, CreateCanisterArgs,
    DeleteCanisterArgs, DepositCyclesArgs, InstallChunkedCodeArgs, InstallCodeArgs, StopCanisterArgs,
    UpdateSettingsArgs, UploadChunkArgs, canister_status, clear_chunk_store, create_canister_with_extra_cycles,
    delete_canister, deposit_cycles, install_chunked_code, install_code, stop_canister, update_settings, upload_chunk,
};
use sha2::{Digest, Sha256};

use crate::Vk;
use crate::api::{Error, MAX_RUN_INSTRUCTIONS};
use crate::guest::{self, transform_guest};

const FREEZING_THRESHOLD_SECS: u64 = 60;

/// Guest cap plus the one ChaCha20 scratch page above `guest_pages`.
fn wasm_memory_limit() -> u64 {
    guest::GUEST_MEMORY_LIMIT as u64 + 65_536
}
/// Longest span of three consecutive calendar months.
const IDLE_HORIZON_DAYS: u128 = 92;
const DAY_SECONDS: u128 = 24 * 60 * 60;
/// 13-node application-subnet prices. Confidential subnets scale by `nodes / 7`.
const BASE_PER_SECOND_13: u128 = 10_000;
const GIB_PER_SECOND_13: u128 = 317_500;
const UPDATE_BASE_13: u128 = 5_000_000;
const UPLOAD_CHUNK_13: u128 = 200_000_000;
const CYCLES_PER_INSTRUCTION_13: u128 = 1;
const GIB: u128 = 1024 * 1024 * 1024;
const STABLE_STAGING: u128 = 2 * 1024 * 1024 + 1024 * 1024;
const SINGLE_MESSAGE: usize = 1_500_000;
const CHUNK: usize = 1024 * 1024;
const REINSTALL_ATTEMPTS: u32 = 3;
/// `install_code` reserves this many instructions up front and refunds what it does not run.
const INSTALL_INSTRUCTIONS: u128 = 300_000_000_000;

#[derive(Clone, Copy)]
pub(crate) enum InstallMode {
    /// Leave an existing canister in place. Create one when it is missing.
    Keep,
    /// Reinstall an existing canister. Create one when it is missing.
    Replace,
}

#[derive(Debug)]
pub(crate) enum InstallError {
    /// IC `install_code` rejected the submitted Wasm module itself; caller stays billed.
    Module(Error),
    /// Platform-side failure (creation, funding, settings, chunk upload, cycles, transient IC error).
    Platform(Error),
}

pub(crate) struct Prepared {
    gzip: Vec<u8>,
    hash: [u8; 32],
    memory_bytes: u128,
}

pub(crate) struct GuestReply {
    pub instructions: u64,
    pub output: GuestOutput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GuestOutput {
    Stdout(Vec<u8>),
    Exit(i32),
    OutputTooLarge,
}

pub(crate) struct GuestCall {
    pub result: Result<GuestReply, Error>,
    pub never_ran: bool,
}

pub(crate) fn prepare(wasm: &[u8]) -> Result<Prepared, Error> {
    prepare_with_principal(wasm, canister_self().as_slice())
}

fn prepare_with_principal(wasm: &[u8], principal: &[u8]) -> Result<Prepared, Error> {
    let image = transform_guest(wasm, principal).map_err(Error::InvalidModule)?;
    let gzip = gzip_bytes(&image.wasm);
    let memory_bytes = image.wasm.len() as u128 + u128::from(image.initial_pages) * 65_536 + STABLE_STAGING;
    Ok(Prepared {
        hash: sha256(&gzip),
        gzip,
        memory_bytes,
    })
}

pub(crate) async fn install(
    existing: Option<PrincipalId>,
    prepared: &Prepared,
    mode: InstallMode,
) -> Result<PrincipalId, InstallError> {
    if let Some(id) = existing {
        // Serialize replacements against concurrent `run` calls on the same program canister so
        // `fund_for_install` / `fund_horizon` deposits cannot overlap a run's `before`/`after`
        // cycle-balance window (lock order: callers hold `guard_vk`, then acquire `guard_canister`).
        let canister_guard = if matches!(mode, InstallMode::Replace) {
            Some(guard_canister(id).await.0)
        } else {
            None
        };
        match lookup(id).await.map_err(InstallError::Platform)? {
            Presence::Present if matches!(mode, InstallMode::Keep) => return Ok(id),
            Presence::Present => {
                reinstall(id, prepared).await?;
                if let Err(error) = fund_horizon(id, prepared).await {
                    ic_cdk::println!("teevm: program canister top-up failed: {error:?}");
                }
                return Ok(id);
            }
            Presence::Deleted => drop(canister_guard),
        }
    }
    create(prepared).await
}

pub(crate) async fn call_exec(canister: PrincipalId, random_seed: &[u8; 32], stdin: &[u8]) -> GuestCall {
    let mut args = Vec::with_capacity(32 + stdin.len());
    args.extend_from_slice(random_seed);
    args.extend_from_slice(stdin);
    let cycles = run_attachment(subnet_self_node_count());
    let pending = Call::unbounded_wait(canister, "exec")
        .with_raw_args(&args)
        .with_cycles(cycles);
    let outcome = pending.await;
    args.fill(0);
    match outcome {
        Ok(response) => match parse_reply(&response.into_bytes()) {
            Ok((instructions, output)) => GuestCall {
                result: Ok(GuestReply { instructions, output }),
                never_ran: false,
            },
            Err(error) => GuestCall {
                result: Err(error),
                never_ran: false,
            },
        },
        Err(CallFailed::CallRejected(rejected)) => GuestCall {
            never_ran: rejected.raw_reject_code() == RejectCode::SysTransient as u32,
            result: Err(super::guest_rejection(&rejected)),
        },
        Err(_) => GuestCall {
            never_ran: false,
            result: Err(Error::GuestFailed("the guest call was not performed".to_string())),
        },
    }
}

pub(crate) async fn top_up_one_run(canister: PrincipalId) {
    let _guard = acquire(canister_key(canister)).await;
    let Ok(status) = canister_status(&CanisterStatusArgs { canister_id: canister }).await else {
        return;
    };
    let liquid = nat_u128(&status.cycles).saturating_sub(nat_u128(&status.reserved_cycles));
    let cap = one_run_cycles(subnet_self_node_count());
    if liquid < cap {
        let _ = deposit_cycles(&DepositCyclesArgs { canister_id: canister }, cap - liquid).await;
    }
}

pub(crate) async fn guard_vk(vk: &Vk) -> Guard {
    acquire(vk_key(vk)).await.0
}

pub(crate) async fn guard_canister(id: PrincipalId) -> (Guard, bool) {
    acquire(canister_key(id)).await
}

pub(crate) async fn cycle_balance(canister: PrincipalId) -> Option<u128> {
    let status = canister_status(&CanisterStatusArgs { canister_id: canister })
        .await
        .ok()?;
    Some(nat_u128(&status.cycles))
}

/// Deposits what this exec removed, plus one eighth, and never more than one run.
pub(crate) async fn replenish_spent(canister: PrincipalId, before: u128, instructions: u64) {
    let Ok(status) = canister_status(&CanisterStatusArgs { canister_id: canister }).await else {
        return;
    };
    let now = nat_u128(&status.cycles);
    let observed = before.saturating_sub(now);
    let priced = call_cost(subnet_self_node_count(), instructions);
    let spent = observed.min(priced);
    if spent == 0 {
        return;
    }
    let _ = deposit_cycles(
        &DepositCyclesArgs { canister_id: canister },
        spent.saturating_add(spent / 8),
    )
    .await;
}

/// Infers burned guest instructions from the program canister's cycle drop on a trapped or
/// rejected `exec`, and replenishes the spent cycles (plus one eighth) so repeated traps cannot
/// drain the program canister. Must be called while holding `guard_canister(canister)`.
pub(crate) async fn settle_trap_cycles(canister: PrincipalId, before: Option<u128>) -> Option<u64> {
    let before = before?;
    let status = canister_status(&CanisterStatusArgs { canister_id: canister })
        .await
        .ok()?;
    let after = nat_u128(&status.cycles);
    let observed = before.saturating_sub(after);
    let nodes = subnet_self_node_count();
    let inferred = infer_instructions(nodes, observed);
    let spent = observed.min(one_run_cycles(nodes));
    if spent > 0 {
        let _ = deposit_cycles(
            &DepositCyclesArgs { canister_id: canister },
            spent.saturating_add(spent / 8),
        )
        .await;
    }
    Some(inferred)
}

/// Inverts confidential-subnet execution cycle billing (`sev(UPDATE_BASE_13, nodes)` plus
/// `CYCLES_PER_INSTRUCTION_13 * nodes / 7` per instruction), capped at [`MAX_RUN_INSTRUCTIONS`].
pub(crate) fn infer_instructions(nodes: u32, observed_cycles: u128) -> u64 {
    let base = sev(UPDATE_BASE_13, nodes);
    let exec_cycles = observed_cycles.saturating_sub(base);
    let denom = CYCLES_PER_INSTRUCTION_13.saturating_mul(u128::from(nodes.max(1)));
    let inferred = exec_cycles.saturating_mul(7) / denom;
    u64::try_from(inferred).unwrap_or(u64::MAX).min(MAX_RUN_INSTRUCTIONS)
}

pub(crate) fn uploaded_hash(bytes: &[u8]) -> [u8; 32] {
    sha256(bytes)
}

pub(crate) fn hash_matches(module_hash: Option<&[u8]>, uploaded: &[u8]) -> bool {
    module_hash == Some(uploaded_hash(uploaded).as_slice())
}

pub(crate) fn idle_horizon_cycles(nodes: u32, memory_bytes: u128) -> u128 {
    idle_per_second(nodes, memory_bytes).saturating_mul(IDLE_HORIZON_DAYS * DAY_SECONDS)
}

fn idle_per_second(nodes: u32, memory_bytes: u128) -> u128 {
    sev(BASE_PER_SECOND_13, nodes) + sev(GIB_PER_SECOND_13, nodes).saturating_mul(memory_bytes).div_ceil(GIB)
}

pub(crate) fn one_run_cycles(nodes: u32) -> u128 {
    call_cost(nodes, MAX_RUN_INSTRUCTIONS)
}

fn call_cost(nodes: u32, instructions: u64) -> u128 {
    sev(UPDATE_BASE_13, nodes) + sev(CYCLES_PER_INSTRUCTION_13, nodes).max(1) * u128::from(instructions)
}

pub(crate) fn run_attachment(nodes: u32) -> u128 {
    let run = one_run_cycles(nodes);
    run.saturating_add(run / 8)
}

fn freezing_reserve(nodes: u32, memory_bytes: u128) -> u128 {
    idle_per_second(nodes, memory_bytes).saturating_mul(u128::from(FREEZING_THRESHOLD_SECS))
}

fn reserve_from_daily(daily: u128) -> u128 {
    daily
        .saturating_mul(u128::from(FREEZING_THRESHOLD_SECS))
        .div_ceil(DAY_SECONDS)
}

fn install_margin(reserve: u128) -> u128 {
    reserve / 8
}

fn chunk_count(gzip_len: usize) -> usize {
    if gzip_len <= SINGLE_MESSAGE {
        0
    } else {
        gzip_len.div_ceil(CHUNK)
    }
}

fn chunk_upload_cycles(nodes: u32, gzip_len: usize) -> u128 {
    sev(UPLOAD_CHUNK_13, nodes).saturating_mul(chunk_count(gzip_len) as u128)
}

fn chunk_store_bytes(gzip_len: usize) -> u128 {
    (chunk_count(gzip_len) as u128).saturating_mul(CHUNK as u128)
}

fn install_need(nodes: u32, memory_bytes: u128, measured_daily: u128) -> u128 {
    let reserve = freezing_reserve(nodes, memory_bytes).max(reserve_from_daily(measured_daily));
    install_prepayment(nodes)
        .saturating_add(reserve)
        .saturating_add(install_margin(reserve))
}

fn funded_balance(nodes: u32, memory_bytes: u128, measured_daily: u128) -> u128 {
    let reserve = freezing_reserve(nodes, memory_bytes).max(reserve_from_daily(measured_daily));
    let horizon = measured_daily
        .saturating_mul(IDLE_HORIZON_DAYS)
        .max(idle_horizon_cycles(nodes, memory_bytes));
    let install = install_prepayment(nodes).saturating_add(install_margin(reserve));
    horizon.max(install).saturating_add(reserve)
}

fn pre_install_balance(nodes: u32, memory_bytes: u128, gzip_len: usize, measured_daily: u128) -> u128 {
    let memory = memory_bytes.saturating_add(chunk_store_bytes(gzip_len));
    funded_balance(nodes, memory, measured_daily).saturating_add(chunk_upload_cycles(nodes, gzip_len))
}

fn opening_deposit(nodes: u32, memory_bytes: u128, gzip_len: usize) -> u128 {
    pre_install_balance(nodes, memory_bytes, gzip_len, 0)
}

fn install_prepayment(nodes: u32) -> u128 {
    sev(UPDATE_BASE_13, nodes) + sev(CYCLES_PER_INSTRUCTION_13, nodes).max(1) * INSTALL_INSTRUCTIONS
}

fn sev(listed_13: u128, nodes: u32) -> u128 {
    listed_13.saturating_mul(u128::from(nodes.max(1))).div_ceil(7)
}

type PrincipalId = candid::Principal;

enum Presence {
    Present,
    Deleted,
}

async fn lookup(id: PrincipalId) -> Result<Presence, Error> {
    match canister_status(&CanisterStatusArgs { canister_id: id }).await {
        Ok(_) => Ok(Presence::Present),
        Err(CallError::CallRejected(rejected))
            if rejected.raw_reject_code() == RejectCode::DestinationInvalid as u32 =>
        {
            Ok(Presence::Deleted)
        }
        Err(error) => Err(failed("canister_status", &error)),
    }
}

async fn create(prepared: &Prepared) -> Result<PrincipalId, InstallError> {
    let estimate = opening_deposit(subnet_self_node_count(), prepared.memory_bytes, prepared.gzip.len());
    let settings = CanisterSettings {
        controllers: Some(vec![canister_self()]),
        freezing_threshold: Some(Nat::from(FREEZING_THRESHOLD_SECS)),
        wasm_memory_limit: Some(Nat::from(wasm_memory_limit())),
        ..CanisterSettings::default()
    };
    let created = create_canister_with_extra_cycles(
        &CreateCanisterArgs {
            settings: Some(settings),
        },
        estimate,
    )
    .await
    .map_err(|error| InstallError::Platform(failed("create_canister", &error)))?;
    let id = created.canister_id;
    // Install rejects while the canister is under the default 30-day freezing threshold.
    // Put the low threshold and the idle deposit in place before installing.
    if let Err(error) = prepare_balance(id, estimate).await {
        discard(id).await;
        return Err(InstallError::Platform(error));
    }
    if let Err(error) = install_module(id, prepared, CanisterInstallMode::Install, false).await {
        discard(id).await;
        return Err(error);
    }
    if let Err(error) = fund_horizon(id, prepared).await {
        discard(id).await;
        return Err(InstallError::Platform(error));
    }
    ic_cdk::println!("program canister {id}");
    Ok(id)
}

async fn reinstall(id: PrincipalId, prepared: &Prepared) -> Result<(), InstallError> {
    fund_for_install(id, prepared).await.map_err(InstallError::Platform)?;
    install_module(id, prepared, CanisterInstallMode::Reinstall, true).await
}

async fn install_module(
    id: PrincipalId,
    prepared: &Prepared,
    mode: CanisterInstallMode,
    reconcile: bool,
) -> Result<(), InstallError> {
    let chunked = chunk_count(prepared.gzip.len()) > 0;
    for attempt in 0..REINSTALL_ATTEMPTS {
        match send_module(id, prepared, mode).await {
            Ok(()) => {
                if chunked {
                    let _ = clear_chunk_store(&ClearChunkStoreArgs { canister_id: id }).await;
                }
                return Ok(());
            }
            Err(error) if reconcile && is_sys_unknown(&error) => {
                if let Ok(status) = canister_status(&CanisterStatusArgs { canister_id: id }).await
                    && status.module_hash.as_deref() == Some(prepared.hash.as_slice())
                    && hash_matches(status.module_hash.as_deref(), &prepared.gzip)
                {
                    if chunked {
                        let _ = clear_chunk_store(&ClearChunkStoreArgs { canister_id: id }).await;
                    }
                    return Ok(());
                }
                if attempt + 1 == REINSTALL_ATTEMPTS {
                    return Err(InstallError::Platform(failed("reinstall", &error)));
                }
            }
            Err(error) => {
                if is_wasm_rejection(&error) {
                    return Err(InstallError::Module(Error::InvalidModule(format!(
                        "install rejected module: {error}"
                    ))));
                }
                return Err(InstallError::Platform(failed("install", &error)));
            }
        }
    }
    Err(InstallError::Platform(Error::BillingFailed(
        "reinstall did not converge".to_string(),
    )))
}

async fn send_module(id: PrincipalId, prepared: &Prepared, mode: CanisterInstallMode) -> Result<(), CallError> {
    if prepared.gzip.len() <= SINGLE_MESSAGE {
        install_code(&InstallCodeArgs {
            mode,
            canister_id: id,
            wasm_module: prepared.gzip.clone(),
            arg: Vec::new(),
        })
        .await
    } else {
        let mut hashes = Vec::new();
        for chunk in prepared.gzip.chunks(CHUNK) {
            let uploaded = upload_chunk(&UploadChunkArgs {
                canister_id: id,
                chunk: chunk.to_vec(),
            })
            .await?;
            hashes.push(ChunkHash { hash: uploaded.hash });
        }
        ensure_install_balance(id, prepared).await?;
        install_chunked_code(&InstallChunkedCodeArgs {
            mode,
            target_canister: id,
            store_canister: None,
            chunk_hashes_list: hashes,
            wasm_module_hash: prepared.hash.to_vec(),
            arg: Vec::new(),
        })
        .await
    }
}

async fn ensure_install_balance(id: PrincipalId, prepared: &Prepared) -> Result<(), CallError> {
    let status = canister_status(&CanisterStatusArgs { canister_id: id }).await?;
    let measured_daily = nat_u128(&status.idle_cycles_burned_per_day);
    let nodes = subnet_self_node_count();
    let memory = prepared
        .memory_bytes
        .saturating_add(chunk_store_bytes(prepared.gzip.len()));
    let need = install_need(nodes, memory, measured_daily);
    let liquid = nat_u128(&status.cycles).saturating_sub(nat_u128(&status.reserved_cycles));
    if liquid < need {
        deposit_cycles(&DepositCyclesArgs { canister_id: id }, need - liquid).await?;
    }
    Ok(())
}

async fn prepare_balance(id: PrincipalId, estimate: u128) -> Result<(), Error> {
    update_settings(&UpdateSettingsArgs {
        canister_id: id,
        settings: CanisterSettings {
            freezing_threshold: Some(Nat::from(FREEZING_THRESHOLD_SECS)),
            wasm_memory_limit: Some(Nat::from(wasm_memory_limit())),
            ..CanisterSettings::default()
        },
    })
    .await
    .map_err(|error| failed("update_settings", &error))?;
    let status = canister_status(&CanisterStatusArgs { canister_id: id })
        .await
        .map_err(|error| failed("canister_status", &error))?;
    let liquid = nat_u128(&status.cycles).saturating_sub(nat_u128(&status.reserved_cycles));
    if liquid < estimate {
        deposit_cycles(&DepositCyclesArgs { canister_id: id }, estimate - liquid)
            .await
            .map_err(|error| failed("deposit_cycles", &error))?;
    }
    Ok(())
}

async fn fund_for_install(id: PrincipalId, prepared: &Prepared) -> Result<(), Error> {
    let status = canister_status(&CanisterStatusArgs { canister_id: id })
        .await
        .map_err(|error| failed("canister_status", &error))?;
    let measured_daily = nat_u128(&status.idle_cycles_burned_per_day);
    let nodes = subnet_self_node_count();
    let need = pre_install_balance(nodes, prepared.memory_bytes, prepared.gzip.len(), measured_daily);
    let liquid = nat_u128(&status.cycles).saturating_sub(nat_u128(&status.reserved_cycles));
    if liquid < need {
        deposit_cycles(&DepositCyclesArgs { canister_id: id }, need - liquid)
            .await
            .map_err(|error| failed("deposit_cycles", &error))?;
    }
    Ok(())
}

async fn fund_horizon(id: PrincipalId, prepared: &Prepared) -> Result<(), Error> {
    let status = canister_status(&CanisterStatusArgs { canister_id: id })
        .await
        .map_err(|error| failed("canister_status", &error))?;
    let measured_daily = nat_u128(&status.idle_cycles_burned_per_day);
    let nodes = subnet_self_node_count();
    let need = funded_balance(nodes, prepared.memory_bytes, measured_daily);
    let liquid = nat_u128(&status.cycles).saturating_sub(nat_u128(&status.reserved_cycles));
    if liquid < need {
        deposit_cycles(&DepositCyclesArgs { canister_id: id }, need - liquid)
            .await
            .map_err(|error| failed("deposit_cycles", &error))?;
    }
    Ok(())
}

async fn discard(id: PrincipalId) {
    let _ = stop_canister(&StopCanisterArgs { canister_id: id }).await;
    let _ = delete_canister(&DeleteCanisterArgs { canister_id: id }).await;
}

fn is_sys_unknown(error: &CallError) -> bool {
    matches!(error, CallError::CallRejected(rejected) if rejected.raw_reject_code() == RejectCode::SysUnknown as u32)
}

fn is_wasm_rejection(error: &CallError) -> bool {
    let CallError::CallRejected(rejected) = error else {
        return false;
    };
    rejected.raw_reject_code() == RejectCode::CanisterError as u32
        && is_wasm_rejection_message(rejected.reject_message())
}

fn is_wasm_rejection_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if lower.contains("out of cycles") || lower.contains("freezing threshold") {
        return false;
    }
    lower.contains("invalid wasm")
        || lower.contains("wasm module is not valid")
        || lower.contains("could not instrument wasm module")
        || lower.contains("wasm engine error")
        || lower.contains("failed to instantiate")
        || lower.contains("wasm trap")
}

fn failed(context: &str, error: &impl std::fmt::Display) -> Error {
    Error::BillingFailed(format!("{context}: {error}"))
}

fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzBuilder::new().mtime(0).write(Vec::new(), Compression::new(9));
    encoder.write_all(bytes).expect("gzip into memory");
    encoder.finish().expect("gzip finish")
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn nat_u128(value: &Nat) -> u128 {
    let digits = value.0.to_u64_digits();
    match digits.as_slice() {
        [] => 0,
        [lo] => u128::from(*lo),
        [lo, hi] => u128::from(*lo) | (u128::from(*hi) << 64),
        _ => u128::MAX,
    }
}

pub(crate) fn parse_reply(bytes: &[u8]) -> Result<(u64, GuestOutput), Error> {
    if bytes.len() < 9 {
        return Err(Error::GuestFailed(
            "the guest call returned an unexpected reply".to_string(),
        ));
    }
    let (body, tail) = bytes.split_at(bytes.len() - 8);
    let instructions = u64::from_le_bytes(tail.try_into().unwrap_or([0; 8]));
    let output = match body {
        [0, stdout @ ..] => GuestOutput::Stdout(stdout.to_vec()),
        [1, code @ ..] if code.len() == 4 => GuestOutput::Exit(i32::from_le_bytes(code.try_into().unwrap_or([0; 4]))),
        [2] => GuestOutput::OutputTooLarge,
        _ => {
            return Err(Error::GuestFailed(
                "the guest call returned an unexpected reply".to_string(),
            ));
        }
    };
    Ok((instructions, output))
}

fn vk_key(vk: &Vk) -> Vec<u8> {
    let mut key = vec![0];
    key.extend(vk);
    key
}

fn canister_key(id: PrincipalId) -> Vec<u8> {
    let mut key = vec![1];
    key.extend(id.as_slice());
    key
}

thread_local! {
    static HELD: RefCell<BTreeSet<Vec<u8>>> = const { RefCell::new(BTreeSet::new()) };
}

pub(crate) struct Guard {
    key: Vec<u8>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        HELD.with(|held| {
            held.borrow_mut().remove(&self.key);
        });
    }
}

async fn acquire(key: Vec<u8>) -> (Guard, bool) {
    let mut suspended = false;
    loop {
        let won = HELD.with(|held| {
            let mut held = held.borrow_mut();
            if held.contains(&key) {
                false
            } else {
                held.insert(key.clone());
                true
            }
        });
        if won {
            return (Guard { key }, suspended);
        }
        suspended = true;
        let _ = Call::unbounded_wait(canister_self(), "guard_yield").await;
    }
}

/// Lets a deploy or exec that holds a guard await without a timer task.
#[ic_cdk::update(hidden = true)]
fn guard_yield() {
    if ic_cdk::api::msg_caller() != canister_self() {
        ic_cdk::trap("guard_yield accepts only a call from this canister");
    }
}

#[cfg(test)]
mod tests {
    use wasm_encoder::{
        BlockType, CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, MemorySection,
        MemoryType, Module, TypeSection,
    };

    use super::*;

    #[test]
    fn uploaded_hash_is_the_gzip_bytes() {
        let raw = b"\0asmnot-the-hash-input";
        let gzip = gzip_bytes(raw);
        assert_ne!(sha256(raw).as_slice(), sha256(&gzip).as_slice());
        assert!(hash_matches(Some(&sha256(&gzip)), &gzip));
        assert!(!hash_matches(Some(&sha256(raw)), &gzip));
        assert_eq!(uploaded_hash(&gzip), sha256(&gzip));
    }

    #[test]
    fn idle_horizon_covers_at_least_92_days_of_base_burn() {
        let nodes = 13u32;
        let base = sev(BASE_PER_SECOND_13, nodes) * IDLE_HORIZON_DAYS * DAY_SECONDS;
        let with_memory = idle_horizon_cycles(nodes, STABLE_STAGING + 65_536);
        assert!(with_memory > base);
        assert!(with_memory / (IDLE_HORIZON_DAYS * DAY_SECONDS) > sev(BASE_PER_SECOND_13, nodes));
    }

    #[test]
    fn opening_deposit_covers_the_install_prepayment() {
        let nodes = 13;
        assert!(install_prepayment(nodes) >= INSTALL_INSTRUCTIONS);
        let deposit = opening_deposit(nodes, STABLE_STAGING, SINGLE_MESSAGE);
        let reserve = freezing_reserve(nodes, STABLE_STAGING);
        assert!(deposit >= install_prepayment(nodes) + reserve + install_margin(reserve));
    }

    #[test]
    fn a_seven_node_deposit_leaves_the_freezing_reserve_the_prepayment_does_not() {
        let nodes = 7;
        let prepay = install_prepayment(nodes);
        assert_eq!(prepay, 300_005_000_000);
        let observed_gap = 600_221u128;
        assert_eq!(idle_horizon_cycles(nodes, 0).max(prepay), prepay);
        assert_eq!(freezing_reserve(nodes, 0), 600_000);
        assert_eq!(observed_gap - freezing_reserve(nodes, 0), 221);
        assert!(freezing_reserve(nodes, 12_457) >= observed_gap);

        let memory = STABLE_STAGING + 65_536;
        let reserve = freezing_reserve(nodes, memory);
        let horizon = idle_horizon_cycles(nodes, memory);
        let deposit = opening_deposit(nodes, memory, SINGLE_MESSAGE);
        assert!(horizon < prepay);
        assert!(deposit >= prepay + observed_gap);
        assert!(deposit >= prepay + reserve + install_margin(reserve));
        assert!(deposit >= horizon + reserve);

        let measured_daily = horizon / IDLE_HORIZON_DAYS;
        let after_install = funded_balance(nodes, memory, measured_daily);
        assert!(after_install >= horizon + reserve);
        assert!(after_install >= prepay + reserve);
    }

    #[test]
    fn chunked_deposits_leave_install_prepayment_and_reserve_after_uploads() {
        assert_eq!(chunk_count(SINGLE_MESSAGE), 0);
        assert_eq!(chunk_count(SINGLE_MESSAGE + 1), 2);
        assert_eq!(chunk_count(2 * CHUNK), 2);
        assert_eq!(chunk_count(2 * CHUNK + 1), 3);
        assert_eq!(chunk_upload_cycles(7, SINGLE_MESSAGE), 0);
        assert_eq!(chunk_upload_cycles(7, 2_023_828), 400_000_000);
        assert_eq!(chunk_upload_cycles(7, 2_150_000), 600_000_000);
        assert_eq!(chunk_upload_cycles(13, 2_150_000), 3 * sev(UPLOAD_CHUNK_13, 13));

        for nodes in [7u32, 13u32] {
            for gzip_len in [SINGLE_MESSAGE + 1, 2_023_828, 2 * CHUNK + 1, 10 * CHUNK] {
                let memory = STABLE_STAGING + 65_536 + gzip_len as u128;
                let upload_cost = chunk_upload_cycles(nodes, gzip_len);
                let store_mem = chunk_store_bytes(gzip_len);
                let deposit = opening_deposit(nodes, memory, gzip_len);
                let remaining = deposit - upload_cost;
                let reserve = freezing_reserve(nodes, memory + store_mem);
                assert!(remaining >= install_prepayment(nodes) + reserve + install_margin(reserve));
                assert!(remaining >= install_need(nodes, memory + store_mem, 0));

                let high_daily = idle_per_second(nodes, 64 * 1024 * 1024 + store_mem) * DAY_SECONDS;
                let pre_reinstall = pre_install_balance(nodes, memory, gzip_len, high_daily);
                let post_upload = pre_reinstall - upload_cost;
                assert!(post_upload >= install_need(nodes, memory + store_mem, high_daily));
            }
        }

        let seven_node_3chunk = opening_deposit(7, STABLE_STAGING + 65_536 + 2_150_000, 2_150_000);
        let after_3_uploads = seven_node_3chunk - 600_000_000;
        let observed_3chunk_threshold = 300_005_000_000u128 + 656_033;
        assert!(after_3_uploads >= observed_3chunk_threshold);
    }

    #[test]
    fn one_run_attachment_includes_the_margin() {
        let run = one_run_cycles(13);
        assert_eq!(run_attachment(13), run + run / 8);
        assert!(run > u128::from(MAX_RUN_INSTRUCTIONS));
    }

    #[test]
    fn infer_instructions_inverts_base_fee_and_node_scaling_and_caps() {
        // 7-node confidential subnet: exact 1 cycle/instruction above 5M base fee.
        assert_eq!(infer_instructions(7, 0), 0);
        assert_eq!(infer_instructions(7, 5_000_000), 0);
        assert_eq!(infer_instructions(7, 5_000_000 + 1_000_000_000), 1_000_000_000);
        assert_eq!(
            infer_instructions(7, 5_000_000 + u128::from(MAX_RUN_INSTRUCTIONS)),
            MAX_RUN_INSTRUCTIONS
        );
        assert_eq!(infer_instructions(7, u128::MAX), MAX_RUN_INSTRUCTIONS);

        // 14-node confidential subnet: 2 cycles/instruction above 10M base fee.
        assert_eq!(infer_instructions(14, 10_000_000), 0);
        assert_eq!(infer_instructions(14, 10_000_000 + 2_000_000_000), 1_000_000_000);
        assert_eq!(
            infer_instructions(14, 10_000_000 + 2 * u128::from(MAX_RUN_INSTRUCTIONS)),
            MAX_RUN_INSTRUCTIONS
        );
    }

    #[test]
    fn wasm_rejection_messages_distinguish_module_errors_from_platform_errors() {
        assert!(is_wasm_rejection_message(
            "Canister encountered a Wasm engine error: Failed to instantiate module: wasm trap: out of bounds table access"
        ));
        assert!(is_wasm_rejection_message(
            "Canister has invalid Wasm module: function count exceeds limit"
        ));
        assert!(is_wasm_rejection_message(
            "Canister's Wasm module is not valid: Wasm module contains a function at index 14 with 10001 locals that exceeds the maximum allowed number of locals 10000."
        ));
        assert!(is_wasm_rejection_message(
            "Could not instrument wasm module of canister: complex initialization expressions for data segments are not supported!"
        ));
        assert!(is_wasm_rejection_message(
            "COULD NOT INSTRUMENT WASM MODULE OF CANISTER: serialize error"
        ));
        assert!(!is_wasm_rejection_message(
            "Canister is unable to process request because it is below its freezing threshold"
        ));
        assert!(!is_wasm_rejection_message("Canister is out of cycles: please top up"));
    }

    #[test]
    fn prepare_rejects_over_complex_guest_as_invalid_module() {
        let target = 1_000_001u64;
        let pairs = (target - 1) / 51;
        let nops = (target - 1) % 51;
        let mut func = Function::new([]);
        for _ in 0..pairs {
            func.instruction(&Instruction::Block(BlockType::Empty));
            func.instruction(&Instruction::End);
        }
        for _ in 0..nops {
            func.instruction(&Instruction::Nop);
        }
        func.instruction(&Instruction::End);

        let mut types = TypeSection::new();
        types.ty().function([], []);
        let mut functions = FunctionSection::new();
        functions.function(0);
        let mut memories = MemorySection::new();
        memories.memory(MemoryType {
            minimum: 1,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("_start", ExportKind::Func, 0);
        let mut code = CodeSection::new();
        code.function(&func);
        let mut module = Module::new();
        module.section(&types);
        module.section(&functions);
        module.section(&memories);
        module.section(&exports);
        module.section(&code);
        let wasm = module.finish();

        let err = prepare_with_principal(&wasm, b"aaaaa-aa")
            .err()
            .expect("over-complex guest must fail prepare");
        match err {
            Error::InvalidModule(msg) => {
                assert!(msg.contains("function 14"), "{msg}");
                assert!(msg.contains("1000001"), "{msg}");
                assert!(msg.contains("1000000"), "{msg}");
            }
            other => panic!("expected Error::InvalidModule, got {other:?}"),
        }
    }
}
