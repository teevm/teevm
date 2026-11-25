//! x402 facilitators: they check a payment (`/verify`) and move the funds on chain (`/settle`).

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{Json, Router, extract::State, routing::post};

use crate::{
    evm::{self, Address, Network},
    x402::{self, FacilitatorRequest, PaymentPayload, PaymentRequirements, SettleResponse, VerifyResponse},
};

pub trait Facilitator: Send + Sync + 'static {
    fn verify(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> impl Future<Output = Result<VerifyResponse, String>> + Send;

    fn settle(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> impl Future<Output = Result<SettleResponse, String>> + Send;
}

/// A facilitator reached over HTTP, such as `https://x402.org/facilitator` on Base Sepolia.
pub struct HttpFacilitator {
    client: reqwest::Client,
    base_url: String,
}

impl HttpFacilitator {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            client: reqwest::Client::new(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    async fn post<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<T, String> {
        let body = FacilitatorRequest {
            x402_version: x402::X402_VERSION,
            payment_payload: payload.clone(),
            payment_requirements: requirements.clone(),
        };
        let response = self
            .client
            .post(format!("{}/{path}", self.base_url))
            .json(&body)
            .send()
            .await
            .map_err(|error| format!("facilitator {path}: {error}"))?;
        response
            .json()
            .await
            .map_err(|error| format!("facilitator {path} answered with unexpected JSON: {error}"))
    }
}

impl Facilitator for HttpFacilitator {
    async fn verify(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<VerifyResponse, String> {
        self.post("verify", payload, requirements).await
    }

    async fn settle(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<SettleResponse, String> {
        self.post("settle", payload, requirements).await
    }
}

/// An in-memory facilitator with a pretend USDC ledger. It checks payments as a real one does
/// (signature, payee, amount, validity window, unused nonce, balance) but settles by editing its
/// own ledger, so nothing touches a chain.
pub struct MockFacilitator {
    network: Network,
    ledger: Mutex<Ledger>,
}

struct Ledger {
    /// Balance of any address not in `balances`.
    default_balance: u128,
    balances: HashMap<Address, u128>,
    used_nonces: HashSet<(Address, [u8; 32])>,
    settlements: u64,
}

impl Ledger {
    fn balance(&self, address: &Address) -> u128 {
        self.balances.get(address).copied().unwrap_or(self.default_balance)
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs()
}

impl MockFacilitator {
    pub fn new(network: Network, default_balance: u128) -> Self {
        Self {
            network,
            ledger: Mutex::new(Ledger {
                default_balance,
                balances: HashMap::new(),
                used_nonces: HashSet::new(),
                settlements: 0,
            }),
        }
    }

    pub fn set_balance(&self, address: Address, balance: u128) {
        self.ledger.lock().unwrap().balances.insert(address, balance);
    }

    pub fn balance(&self, address: &Address) -> u128 {
        self.ledger.lock().unwrap().balance(address)
    }

    /// How many payments it has settled.
    pub fn settlements(&self) -> u64 {
        self.ledger.lock().unwrap().settlements
    }

    fn check(
        &self,
        ledger: &Ledger,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<(evm::TransferWithAuthorization, Address), (&'static str, String)> {
        let invalid = |reason: &'static str| move |message: String| (reason, message);
        if requirements.scheme != x402::EXACT_SCHEME || !x402::accepts(requirements, &payload.accepted) {
            return Err((
                "invalid_payment_requirements",
                "the payment does not accept these requirements".into(),
            ));
        }
        if requirements.network != self.network.caip2 {
            return Err(("invalid_network", format!("only {} is supported", self.network.caip2)));
        }
        let authorization = x402::authorization(&payload.payload).map_err(invalid("invalid_payload"))?;
        let signature = payload
            .payload
            .signature
            .strip_prefix("0x")
            .and_then(|digits| hex::decode(digits).ok())
            .ok_or(("invalid_payload", "signature is not hex".to_string()))?;
        if evm::recover(&self.network, &authorization, &signature) != Some(authorization.from) {
            return Err((
                "invalid_exact_evm_payload_signature",
                "signature does not match `from`".into(),
            ));
        }
        if !requirements
            .pay_to
            .eq_ignore_ascii_case(&evm::format_hex(&authorization.to))
        {
            return Err((
                "invalid_exact_evm_payload_recipient_mismatch",
                "`to` is not `payTo`".into(),
            ));
        }
        if requirements.amount != authorization.value.to_string() {
            return Err((
                "invalid_exact_evm_payload_authorization_value",
                "value is not the amount".into(),
            ));
        }
        let now = unix_now();
        if authorization.valid_after > now {
            return Err((
                "invalid_exact_evm_payload_authorization_valid_after",
                "not valid yet".into(),
            ));
        }
        if authorization.valid_before <= now {
            return Err(("invalid_exact_evm_payload_authorization_valid_before", "expired".into()));
        }
        if ledger.used_nonces.contains(&(authorization.from, authorization.nonce)) {
            return Err(("invalid_transaction_state", "authorization nonce already used".into()));
        }
        if ledger.balance(&authorization.from) < authorization.value {
            return Err(("insufficient_funds", "balance is below the amount".into()));
        }
        let payer = authorization.from;
        Ok((authorization, payer))
    }
}

impl Facilitator for MockFacilitator {
    async fn verify(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<VerifyResponse, String> {
        let ledger = self.ledger.lock().unwrap();
        Ok(match self.check(&ledger, payload, requirements) {
            Ok((_, payer)) => VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(evm::format_hex(&payer)),
            },
            Err((reason, message)) => VerifyResponse {
                is_valid: false,
                invalid_reason: Some(reason.to_string()),
                invalid_message: Some(message),
                payer: None,
            },
        })
    }

    async fn settle(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<SettleResponse, String> {
        let mut ledger = self.ledger.lock().unwrap();
        let network = self.network.caip2.to_string();
        let (authorization, payer) = match self.check(&ledger, payload, requirements) {
            Ok(checked) => checked,
            Err((reason, message)) => {
                return Ok(SettleResponse {
                    success: false,
                    error_reason: Some(reason.to_string()),
                    error_message: Some(message),
                    payer: None,
                    transaction: String::new(),
                    network,
                });
            }
        };
        let from = ledger.balance(&authorization.from) - authorization.value;
        ledger.balances.insert(authorization.from, from);
        let to = ledger.balance(&authorization.to) + authorization.value;
        ledger.balances.insert(authorization.to, to);
        ledger.used_nonces.insert((authorization.from, authorization.nonce));
        ledger.settlements += 1;
        let transaction = blake3::Hasher::new_derive_key("teevm/mock-facilitator/transaction")
            .update(&authorization.from)
            .update(&authorization.nonce)
            .finalize();
        Ok(SettleResponse {
            success: true,
            error_reason: None,
            error_message: None,
            payer: Some(evm::format_hex(&payer)),
            transaction: evm::format_hex(transaction.as_bytes()),
            network,
        })
    }
}

/// Serves `facilitator` as an HTTP facilitator with `/verify` and `/settle`.
pub fn router(facilitator: Arc<MockFacilitator>) -> Router {
    async fn verify(
        State(facilitator): State<Arc<MockFacilitator>>,
        Json(request): Json<FacilitatorRequest>,
    ) -> Json<VerifyResponse> {
        Json(
            facilitator
                .verify(&request.payment_payload, &request.payment_requirements)
                .await
                .expect("the mock facilitator answers every request"),
        )
    }

    async fn settle(
        State(facilitator): State<Arc<MockFacilitator>>,
        Json(request): Json<FacilitatorRequest>,
    ) -> Json<SettleResponse> {
        Json(
            facilitator
                .settle(&request.payment_payload, &request.payment_requirements)
                .await
                .expect("the mock facilitator answers every request"),
        )
    }

    Router::new()
        .route("/verify", post(verify))
        .route("/settle", post(settle))
        .with_state(facilitator)
}
