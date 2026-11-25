//! HTTP routes: one per paid operation, plus a free module status. Binary fields are hex.

use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use serde_json::{Value, json};
use teevm::{
    api::{
        DeployRequest, Error, ExtendStorageRequest, ModuleState, PrepareRequest, PublicKeyRequest, RunRequest,
        SignatureAlgorithm,
    },
    billing::{MAX_MEGA_FUEL, MAX_STORAGE_HORIZON_DAYS},
};

use crate::{
    canister::{Canister, PaidCall, PaidReply},
    facilitator::Facilitator,
    service::{Gateway, Handled},
    x402::{self, PAYMENT_REQUIRED_HEADER, PAYMENT_RESPONSE_HEADER, PAYMENT_SIGNATURE_HEADER, ResourceInfo},
};

/// Hex doubles the 2 MiB the canister accepts in one message.
const BODY_LIMIT: usize = 5 * 1024 * 1024;

struct AppState<F, C> {
    gateway: Arc<Gateway<F, C>>,
    public_url: String,
}

pub fn router<F: Facilitator, C: Canister>(gateway: Arc<Gateway<F, C>>, public_url: String) -> Router {
    let state = Arc::new(AppState {
        gateway,
        public_url: public_url.trim_end_matches('/').to_string(),
    });
    Router::new()
        .route("/v1/deploy", post(deploy::<F, C>))
        .route("/v1/prepare", post(prepare::<F, C>))
        .route("/v1/public-key", post(public_key::<F, C>))
        .route("/v1/run", post(run::<F, C>))
        .route("/v1/extend-storage", post(extend_storage::<F, C>))
        .route("/v1/modules/{vk}", get(module_status::<F, C>))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(state)
}

#[derive(Deserialize)]
struct PrepareBody {
    vk: String,
    nonce: String,
}

#[derive(Deserialize)]
struct PublicKeyBody {
    vk: String,
    algorithm: String,
}

#[derive(Deserialize)]
struct RunBody {
    vk: String,
    nonce: String,
    encrypted_input: String,
    public_input: Option<String>,
    algorithm: String,
    mega_fuel_limit: u32,
}

#[derive(Deserialize)]
struct ExtendStorageBody {
    vk: String,
    days: u32,
}

fn json_body<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|error| format!("invalid JSON body: {error}"))
}

fn hex_field(field: &str, text: &str) -> Result<ByteBuf, String> {
    hex::decode(text)
        .map(ByteBuf::from)
        .map_err(|_| format!("{field} must be hex"))
}

fn hex32(field: &str, text: &str) -> Result<ByteBuf, String> {
    let bytes = hex_field(field, text)?;
    if bytes.len() == 32 {
        Ok(bytes)
    } else {
        Err(format!("{field} must be 32 bytes"))
    }
}

fn algorithm(text: &str) -> Result<SignatureAlgorithm, String> {
    SignatureAlgorithm::ALL
        .into_iter()
        .find(|algorithm| algorithm.path_segment() == text)
        .ok_or_else(|| {
            let names: Vec<_> = SignatureAlgorithm::ALL.map(SignatureAlgorithm::path_segment).into();
            format!("algorithm must be one of {}", names.join(", "))
        })
}

async fn deploy<F: Facilitator, C: Canister>(
    State(state): State<Arc<AppState<F, C>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let call = if body.is_empty() {
        Err("the body must be the Wasm module".to_string())
    } else {
        Ok(PaidCall::Deploy(DeployRequest {
            wasm_module: ByteBuf::from(body.to_vec()),
        }))
    };
    paid(&state, &headers, "/v1/deploy", call).await
}

async fn prepare<F: Facilitator, C: Canister>(
    State(state): State<Arc<AppState<F, C>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let call = json_body::<PrepareBody>(&body).and_then(|body| {
        Ok(PaidCall::Prepare(PrepareRequest {
            vk: hex32("vk", &body.vk)?,
            nonce: hex32("nonce", &body.nonce)?,
        }))
    });
    paid(&state, &headers, "/v1/prepare", call).await
}

async fn public_key<F: Facilitator, C: Canister>(
    State(state): State<Arc<AppState<F, C>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let call = json_body::<PublicKeyBody>(&body).and_then(|body| {
        Ok(PaidCall::PublicKey(PublicKeyRequest {
            vk: hex32("vk", &body.vk)?,
            algorithm: algorithm(&body.algorithm)?,
        }))
    });
    paid(&state, &headers, "/v1/public-key", call).await
}

async fn run<F: Facilitator, C: Canister>(
    State(state): State<Arc<AppState<F, C>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let call = json_body::<RunBody>(&body).and_then(|body| {
        if !(1..=MAX_MEGA_FUEL).contains(&body.mega_fuel_limit) {
            return Err(format!("mega_fuel_limit must be 1 to {MAX_MEGA_FUEL}"));
        }
        if let Some(public_input) = &body.public_input {
            hex_field("public_input", public_input)?;
        }
        Ok(PaidCall::Run(RunRequest {
            vk: hex32("vk", &body.vk)?,
            nonce: hex32("nonce", &body.nonce)?,
            encrypted_input: hex_field("encrypted_input", &body.encrypted_input)?,
            public_input: body.public_input,
            algorithm: algorithm(&body.algorithm)?,
            mega_fuel_limit: body.mega_fuel_limit,
        }))
    });
    paid(&state, &headers, "/v1/run", call).await
}

async fn extend_storage<F: Facilitator, C: Canister>(
    State(state): State<Arc<AppState<F, C>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let call = json_body::<ExtendStorageBody>(&body).and_then(|body| {
        if !(1..=MAX_STORAGE_HORIZON_DAYS).contains(&body.days) {
            return Err(format!("days must be 1 to {MAX_STORAGE_HORIZON_DAYS}"));
        }
        Ok(PaidCall::ExtendStorage(ExtendStorageRequest {
            vk: hex32("vk", &body.vk)?,
            days: body.days,
        }))
    });
    paid(&state, &headers, "/v1/extend-storage", call).await
}

/// Free, so it is not routed through x402.
async fn module_status<F: Facilitator, C: Canister>(
    State(state): State<Arc<AppState<F, C>>>,
    Path(vk): Path<String>,
) -> Response {
    let vk = match hex32("vk", &vk) {
        Ok(vk) => <[u8; 32]>::try_from(vk.as_slice()).expect("32 bytes"),
        Err(message) => return invalid_request(message),
    };
    match state.gateway.canister().module_status(vk).await {
        Ok(Ok(status)) => {
            let state = match status.state {
                ModuleState::Live => "live",
                ModuleState::Expired => "expired",
            };
            let body = json!({
                "state": state,
                "expires_at": status.expires_at,
                "deleted_at": status.deleted_at,
            });
            (StatusCode::OK, axum::Json(body)).into_response()
        }
        Ok(Err(error)) => {
            let (status, body) = error_body(&error);
            (status, axum::Json(body)).into_response()
        }
        Err(reason) => unavailable(reason),
    }
}

fn invalid_request(message: String) -> Response {
    let body = json!({ "error": { "code": "InvalidRequest", "message": message } });
    (StatusCode::BAD_REQUEST, axum::Json(body)).into_response()
}

fn unavailable(reason: String) -> Response {
    let body = json!({ "error": { "code": "Unavailable", "message": reason } });
    (StatusCode::BAD_GATEWAY, axum::Json(body)).into_response()
}

async fn paid<F: Facilitator, C: Canister>(
    state: &AppState<F, C>,
    headers: &HeaderMap,
    path: &str,
    call: Result<PaidCall, String>,
) -> Response {
    let call = match call {
        Ok(call) => call,
        Err(message) => return invalid_request(message),
    };
    let resource = ResourceInfo {
        url: format!("{}{path}", state.public_url),
        description: Some(format!("teeVM {}", call.operation().label())),
        mime_type: Some("application/json".to_string()),
    };
    let header = headers
        .get(PAYMENT_SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok());
    respond(state.gateway.handle(call, resource, header).await)
}

fn header(name: &'static str, value: String) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static(name),
        HeaderValue::from_str(&value).expect("base64 is a valid header value"),
    )
}

fn respond(handled: Handled) -> Response {
    let (status, body, headers) = match handled {
        Handled::PaymentRequired(required) => (
            StatusCode::PAYMENT_REQUIRED,
            serde_json::to_value(&required).expect("x402 types serialize"),
            vec![header(PAYMENT_REQUIRED_HEADER, x402::encode_header(&required))],
        ),
        Handled::InvalidPayment(message) => (
            StatusCode::BAD_REQUEST,
            json!({ "error": { "code": "InvalidPayment", "message": message } }),
            vec![],
        ),
        Handled::PaymentInUse => (
            StatusCode::CONFLICT,
            json!({ "error": { "code": "PaymentInUse", "message": "a request with this payment is in progress" } }),
            vec![],
        ),
        Handled::Answered { reply, settlement } => {
            let (status, body) = reply_body(&reply);
            let headers = settlement
                .map(|settlement| vec![header(PAYMENT_RESPONSE_HEADER, x402::encode_header(&settlement))])
                .unwrap_or_default();
            (status, body, headers)
        }
        Handled::SettlementFailed(settlement) => (
            StatusCode::PAYMENT_REQUIRED,
            json!({ "error": { "code": "SettlementFailed", "message": settlement.error_reason } }),
            vec![header(PAYMENT_RESPONSE_HEADER, x402::encode_header(&settlement))],
        ),
        Handled::Unavailable { reason, settlement } => (
            StatusCode::BAD_GATEWAY,
            json!({ "error": { "code": "Unavailable", "message": reason } }),
            settlement
                .map(|settlement| vec![header(PAYMENT_RESPONSE_HEADER, x402::encode_header(&settlement))])
                .unwrap_or_default(),
        ),
    };
    let mut response = (status, axum::Json(body)).into_response();
    response.headers_mut().extend(headers);
    response
}

fn reply_body(reply: &PaidReply) -> (StatusCode, Value) {
    let body = match reply {
        PaidReply::Deploy(Ok(response)) => {
            let public_keys: Vec<_> = response
                .public_keys
                .iter()
                .map(|key| json!({ "algorithm": key.algorithm.path_segment(), "public_key": hex::encode(&key.public_key) }))
                .collect();
            json!({
                "vk": hex::encode(&response.vk),
                "public_keys": public_keys,
                "expires_at": response.expires_at,
            })
        }
        PaidReply::Prepare(Ok(response)) => json!({
            "encryption_key": hex::encode(&response.encryption_key),
            "expires_at": response.expires_at,
        }),
        PaidReply::PublicKey(Ok(public_key)) => json!({ "public_key": hex::encode(public_key) }),
        PaidReply::Run(Ok(response)) => json!({
            "committed": hex::encode(&response.committed),
            "signature": hex::encode(&response.signature),
            "fuel_used": response.fuel_used,
        }),
        PaidReply::ExtendStorage(Ok(expires_at)) => json!({ "expires_at": expires_at }),
        PaidReply::Deploy(Err(error))
        | PaidReply::Prepare(Err(error))
        | PaidReply::PublicKey(Err(error))
        | PaidReply::Run(Err(error))
        | PaidReply::ExtendStorage(Err(error)) => return error_body(error),
    };
    (StatusCode::OK, body)
}

/// A canister error as an HTTP status and body. `charged` says whether the payment was taken.
fn error_body(error: &Error) -> (StatusCode, Value) {
    let (status, code, details) = match error {
        Error::InvalidArgument(message) => (
            StatusCode::BAD_REQUEST,
            "InvalidArgument",
            json!({ "message": message }),
        ),
        Error::InvalidModule(message) => (StatusCode::BAD_REQUEST, "InvalidModule", json!({ "message": message })),
        Error::ModuleNotFound => (StatusCode::NOT_FOUND, "ModuleNotFound", json!({})),
        Error::NotReady => (StatusCode::SERVICE_UNAVAILABLE, "NotReady", json!({})),
        Error::KeyDerivationFailed(message) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "KeyDerivationFailed",
            json!({ "message": message }),
        ),
        Error::DecryptionFailed => (StatusCode::UNPROCESSABLE_ENTITY, "DecryptionFailed", json!({})),
        Error::GuestFailed(message) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "GuestFailed",
            json!({ "message": message }),
        ),
        Error::OutputTooLarge => (StatusCode::UNPROCESSABLE_ENTITY, "OutputTooLarge", json!({})),
        Error::PublicInputMismatch => (StatusCode::UNPROCESSABLE_ENTITY, "PublicInputMismatch", json!({})),
        Error::PaymentRequired => (
            StatusCode::BAD_GATEWAY,
            "PaymentRequired",
            json!({ "message": "the canister does not accept this gateway" }),
        ),
        Error::InsufficientPayment { required, paid } => (
            StatusCode::PAYMENT_REQUIRED,
            "InsufficientPayment",
            json!({ "required": required, "paid": paid }),
        ),
        Error::PaymentAlreadyUsed => (StatusCode::PAYMENT_REQUIRED, "PaymentAlreadyUsed", json!({})),
        Error::ModuleExpired { expired_at, deleted_at } => (
            StatusCode::GONE,
            "ModuleExpired",
            json!({ "expired_at": expired_at, "deleted_at": deleted_at }),
        ),
        Error::StorageHorizonExceeded { max_days } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "StorageHorizonExceeded",
            json!({ "max_days": max_days }),
        ),
    };
    let mut error_json = json!({ "code": code });
    if let (Some(fields), Value::Object(details)) = (error_json.as_object_mut(), details) {
        fields.extend(details);
    }
    (status, json!({ "error": error_json, "charged": error.is_charged() }))
}
