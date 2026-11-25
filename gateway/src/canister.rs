//! The teeVM canister as the gateway sees it: paid calls made under the gateway's principal.

use std::future::Future;

use candid::{CandidType, Principal, decode_one, encode_args, encode_one};
use ic_agent::Agent;
use serde::de::DeserializeOwned;
use serde_bytes::ByteBuf;
use teevm::{
    api::{
        DeployRequest, DeployResult, Error, ExtendStorageRequest, ExtendStorageResult, ModuleStatusResult, Operation,
        Payment, PaymentStatusResult, PrepareRequest, PrepareResult, PublicKeyRequest, PublicKeyResult, RunRequest,
        RunResult,
    },
    billing,
};

/// A request for one paid operation.
#[derive(Clone, Debug)]
pub enum PaidCall {
    Deploy(DeployRequest),
    Prepare(PrepareRequest),
    PublicKey(PublicKeyRequest),
    Run(RunRequest),
    ExtendStorage(ExtendStorageRequest),
}

impl PaidCall {
    pub fn operation(&self) -> Operation {
        match self {
            PaidCall::Deploy(_) => Operation::Deploy,
            PaidCall::Prepare(_) => Operation::Prepare,
            PaidCall::PublicKey(_) => Operation::PublicKey,
            PaidCall::Run(_) => Operation::Run,
            PaidCall::ExtendStorage(_) => Operation::ExtendStorage,
        }
    }

    /// Identifies the request in the canister's payment ledger.
    pub fn request_digest(&self) -> [u8; 32] {
        match self {
            PaidCall::Deploy(request) => billing::deploy_digest(&teevm::module_hash(&request.wasm_module)),
            PaidCall::Prepare(request) => billing::prepare_digest(request),
            PaidCall::PublicKey(request) => billing::public_key_digest(request),
            PaidCall::Run(request) => billing::run_digest(request),
            PaidCall::ExtendStorage(request) => billing::extend_storage_digest(request),
        }
    }

    /// The price in USDC base units, as the canister computes it.
    pub fn price(&self) -> u64 {
        match self {
            PaidCall::Deploy(request) => billing::deploy_price(request.wasm_module.len()),
            PaidCall::Prepare(_) => billing::PREPARE_PRICE,
            PaidCall::PublicKey(_) => billing::PUBLIC_KEY_PRICE,
            PaidCall::Run(request) => billing::run_price(request.mega_fuel_limit),
            PaidCall::ExtendStorage(request) => billing::extend_storage_price(request.days),
        }
    }
}

/// The canister's answer to a [`PaidCall`] of the same kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaidReply {
    Deploy(DeployResult),
    Prepare(PrepareResult),
    PublicKey(PublicKeyResult),
    Run(RunResult),
    ExtendStorage(ExtendStorageResult),
}

impl PaidReply {
    pub fn error(&self) -> Option<&Error> {
        match self {
            PaidReply::Deploy(result) => result.as_ref().err(),
            PaidReply::Prepare(result) => result.as_ref().err(),
            PaidReply::PublicKey(result) => result.as_ref().err(),
            PaidReply::Run(result) => result.as_ref().err(),
            PaidReply::ExtendStorage(result) => result.as_ref().err(),
        }
    }

    /// Whether the canister consumed the payment, so the gateway must settle it.
    pub fn is_charged(&self) -> bool {
        self.error().is_none_or(Error::is_charged)
    }
}

pub trait Canister: Send + Sync + 'static {
    /// Makes the paid call. `Err` means the outcome is unknown: the call may or may not have
    /// consumed the payment.
    fn call(&self, call: PaidCall, payment: Payment) -> impl Future<Output = Result<PaidReply, String>> + Send;

    /// Asks, through consensus, whether the canister consumed the payment.
    fn payment_status(&self, id: [u8; 32]) -> impl Future<Output = Result<PaymentStatusResult, String>> + Send;

    fn module_status(&self, vk: [u8; 32]) -> impl Future<Output = Result<ModuleStatusResult, String>> + Send;
}

/// The canister reached with `ic-agent`. The agent's identity must be one of the canister's
/// gateways.
pub struct AgentCanister {
    agent: Agent,
    canister_id: Principal,
}

impl AgentCanister {
    pub fn new(agent: Agent, canister_id: Principal) -> Self {
        Self { agent, canister_id }
    }

    async fn update<R: CandidType + DeserializeOwned>(&self, method: &str, arg: Vec<u8>) -> Result<R, String> {
        let reply = self
            .agent
            .update(&self.canister_id, method)
            .with_arg(arg)
            .call_and_wait()
            .await
            .map_err(|error| format!("{method}: {error}"))?;
        decode_one(&reply).map_err(|error| format!("{method} reply: {error}"))
    }

    async fn paid<A: CandidType, R: CandidType + DeserializeOwned>(
        &self,
        method: &str,
        request: A,
        payment: Payment,
    ) -> Result<R, String> {
        let arg = encode_args((request, payment)).map_err(|error| format!("{method} arguments: {error}"))?;
        self.update(method, arg).await
    }
}

impl Canister for AgentCanister {
    async fn call(&self, call: PaidCall, payment: Payment) -> Result<PaidReply, String> {
        let method = call.operation().label();
        Ok(match call {
            PaidCall::Deploy(request) => PaidReply::Deploy(self.paid(method, request, payment).await?),
            PaidCall::Prepare(request) => PaidReply::Prepare(self.paid(method, request, payment).await?),
            PaidCall::PublicKey(request) => PaidReply::PublicKey(self.paid(method, request, payment).await?),
            PaidCall::Run(request) => PaidReply::Run(self.paid(method, request, payment).await?),
            PaidCall::ExtendStorage(request) => PaidReply::ExtendStorage(self.paid(method, request, payment).await?),
        })
    }

    async fn payment_status(&self, id: [u8; 32]) -> Result<PaymentStatusResult, String> {
        let arg = encode_one(ByteBuf::from(id.to_vec())).map_err(|error| error.to_string())?;
        self.update("payment_status", arg).await
    }

    async fn module_status(&self, vk: [u8; 32]) -> Result<ModuleStatusResult, String> {
        let arg = encode_one(ByteBuf::from(vk.to_vec())).map_err(|error| error.to_string())?;
        let reply = self
            .agent
            .query(&self.canister_id, "module_status")
            .with_arg(arg)
            .call()
            .await
            .map_err(|error| format!("module_status: {error}"))?;
        decode_one(&reply).map_err(|error| format!("module_status reply: {error}"))
    }
}
