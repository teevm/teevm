//! The x402 flow around one paid call: quote, verify, call the canister, settle.
//!
//! The payment is settled only after the canister consumed it, so a call the canister rejects
//! without charging never moves the payer's funds.

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::{Duration, Instant},
};

use serde_bytes::ByteBuf;
use teevm::{
    api::{Operation, Payment, PaymentReceipt},
    billing::PAYMENT_RETENTION_DAYS,
};

use crate::{
    canister::{Canister, PaidCall, PaidReply},
    evm::{Address, Network},
    facilitator::Facilitator,
    x402::{self, PaymentPayload, PaymentRequired, PaymentRequirements, ResourceInfo, SettleResponse},
};

pub struct GatewayConfig {
    pub network: Network,
    pub pay_to: Address,
    /// How long a payer's authorization must stay valid: long enough for a run to finish and
    /// the payment to settle after it.
    pub max_timeout_seconds: u64,
    /// How long a settled payment can be retried without `/verify`. Must end well before the
    /// canister forgets the payment, after which it would take the payment as new.
    pub retry_window: Duration,
}

/// A day: long enough for a client to retry, and well inside the canister's retention.
pub const RETRY_WINDOW: Duration = Duration::from_secs(86_400);

/// How a paid request ended.
#[derive(Debug)]
pub enum Handled {
    /// No usable payment for this request. Carries the offer.
    PaymentRequired(PaymentRequired),
    /// The payment header is malformed.
    InvalidPayment(String),
    /// Another request with the same payment is still in progress.
    PaymentInUse,
    /// The canister answered. `settlement` is set exactly when the call was charged.
    Answered {
        reply: PaidReply,
        settlement: Option<SettleResponse>,
    },
    /// The canister charged the call but the funds did not move, so the answer is withheld.
    SettlementFailed(SettleResponse),
    /// The facilitator or the canister could not be reached. If `settlement` is set, the
    /// canister consumed the payment and it was settled; retrying with the same payment returns
    /// the answer without charging again.
    Unavailable {
        reason: String,
        settlement: Option<SettleResponse>,
    },
}

struct Settled {
    payload: [u8; 32],
    response: SettleResponse,
    at: Instant,
}

/// What the canister's ledger records when this request consumes its payment.
struct Receipt {
    operation: Operation,
    amount: u64,
    request_digest: [u8; 32],
}

impl Receipt {
    fn matches(&self, receipt: &PaymentReceipt) -> bool {
        receipt.operation == self.operation
            && receipt.amount == self.amount
            && receipt.request_digest.as_slice() == self.request_digest
    }
}

pub struct Gateway<F, C> {
    config: GatewayConfig,
    facilitator: F,
    canister: C,
    in_flight: Mutex<HashSet<[u8; 32]>>,
    /// Payments this gateway settled, so a retry can skip `/verify`, which refuses a nonce that is
    /// already used on chain. A production gateway keeps this in durable storage.
    settled: Mutex<HashMap<[u8; 32], Settled>>,
}

/// Releases a payment ID when its request finishes.
struct Claim<'a> {
    in_flight: &'a Mutex<HashSet<[u8; 32]>>,
    id: [u8; 32],
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.in_flight.lock().unwrap().remove(&self.id);
    }
}

impl<F: Facilitator, C: Canister> Gateway<F, C> {
    pub fn new(config: GatewayConfig, facilitator: F, canister: C) -> Self {
        assert!(
            config.retry_window < Duration::from_secs(u64::from(PAYMENT_RETENTION_DAYS) * 86_400),
            "the retry window must end before the canister forgets payments"
        );
        Self {
            config,
            facilitator,
            canister,
            in_flight: Mutex::new(HashSet::new()),
            settled: Mutex::new(HashMap::new()),
        }
    }

    pub fn canister(&self) -> &C {
        &self.canister
    }

    pub fn facilitator(&self) -> &F {
        &self.facilitator
    }

    pub fn requirements(&self, amount: u64) -> PaymentRequirements {
        x402::exact_usdc(
            &self.config.network,
            &self.config.pay_to,
            amount,
            self.config.max_timeout_seconds,
        )
    }

    fn claim(&self, id: [u8; 32]) -> Option<Claim<'_>> {
        // The guard must be gone before a `Claim` exists: dropping one locks `in_flight`.
        let inserted = self.in_flight.lock().unwrap().insert(id);
        inserted.then(|| Claim {
            in_flight: &self.in_flight,
            id,
        })
    }

    pub async fn handle(&self, call: PaidCall, resource: ResourceInfo, header: Option<&str>) -> Handled {
        let price = call.price();
        let requirements = self.requirements(price);
        let required = |error: String| {
            Handled::PaymentRequired(PaymentRequired {
                x402_version: x402::X402_VERSION,
                error: Some(error),
                resource: resource.clone(),
                accepts: vec![requirements.clone()],
            })
        };
        let Some(header) = header else {
            return required("PAYMENT-SIGNATURE header is required".to_string());
        };
        let payload: PaymentPayload = match x402::decode_header(header) {
            Ok(payload) => payload,
            Err(error) => return Handled::InvalidPayment(format!("PAYMENT-SIGNATURE is {error}")),
        };
        if payload.x402_version != x402::X402_VERSION {
            return Handled::InvalidPayment(format!("only x402 version {} is supported", x402::X402_VERSION));
        }
        let authorization = match x402::authorization(&payload.payload) {
            Ok(authorization) => authorization,
            Err(error) => return Handled::InvalidPayment(error),
        };
        if !x402::accepts(&requirements, &payload.accepted) || authorization.value != u128::from(price) {
            return required(format!("this request costs {price} base units of USDC"));
        }

        let id = x402::payment_id(&self.config.network, &authorization);
        let expected = Receipt {
            operation: call.operation(),
            amount: price,
            request_digest: call.request_digest(),
        };
        let payment = Payment {
            id: ByteBuf::from(id.to_vec()),
            amount: price,
        };
        let Some(_claim) = self.claim(id) else {
            return Handled::PaymentInUse;
        };
        let digest = *blake3::hash(&serde_json::to_vec(&payload).expect("x402 types serialize")).as_bytes();

        let earlier = {
            let mut settled = self.settled.lock().unwrap();
            settled.retain(|_, entry| entry.at.elapsed() < self.config.retry_window);
            settled
                .get(&id)
                .map(|settled| (settled.payload, settled.response.clone()))
        };
        if let Some((settled_digest, settlement)) = earlier {
            if settled_digest != digest {
                return required("this payment was already used".to_string());
            }
            // The canister recognizes the retry and answers without charging again.
            return match self.canister.call(call, payment).await {
                Ok(reply) => Handled::Answered {
                    reply,
                    settlement: Some(settlement),
                },
                Err(reason) => Handled::Unavailable {
                    reason,
                    settlement: Some(settlement),
                },
            };
        }

        match self.facilitator.verify(&payload, &requirements).await {
            Ok(verified) if verified.is_valid => {}
            Ok(refused) => {
                let reason = refused.invalid_reason.unwrap_or_else(|| "invalid".to_string());
                return required(format!("payment refused: {reason}"));
            }
            Err(reason) => {
                return Handled::Unavailable {
                    reason,
                    settlement: None,
                };
            }
        }

        let reply = match self.canister.call(call, payment).await {
            Ok(reply) => reply,
            Err(reason) => {
                return self
                    .reconcile(id, &expected, digest, &payload, &requirements, reason)
                    .await;
            }
        };
        if !reply.is_charged() {
            return Handled::Answered {
                reply,
                settlement: None,
            };
        }
        match self.settle(id, digest, &payload, &requirements).await {
            Ok(settlement) => Handled::Answered {
                reply,
                settlement: Some(settlement),
            },
            Err(handled) => *handled,
        }
    }

    /// The canister call failed in transit. Its ledger, read through consensus, says whether
    /// this request consumed the payment and so must be settled.
    async fn reconcile(
        &self,
        id: [u8; 32],
        expected: &Receipt,
        digest: [u8; 32],
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
        reason: String,
    ) -> Handled {
        match self.canister.payment_status(id).await {
            Ok(Ok(Some(receipt))) if !expected.matches(&receipt) => Handled::Unavailable {
                reason: format!("{reason}; the payment was consumed by another request, so it is not settled"),
                settlement: None,
            },
            Ok(Ok(Some(_))) => match self.settle(id, digest, payload, requirements).await {
                Ok(settlement) => Handled::Unavailable {
                    reason: format!("{reason}; the call was charged, so retry with the same payment for its answer"),
                    settlement: Some(settlement),
                },
                Err(handled) => *handled,
            },
            Ok(Ok(None)) => Handled::Unavailable {
                reason,
                settlement: None,
            },
            Ok(Err(error)) => Handled::Unavailable {
                reason: format!("{reason}; payment_status failed: {error:?}"),
                settlement: None,
            },
            Err(status_reason) => Handled::Unavailable {
                reason: format!("{reason}; whether the call was charged is unknown: {status_reason}"),
                settlement: None,
            },
        }
    }

    async fn settle(
        &self,
        id: [u8; 32],
        digest: [u8; 32],
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<SettleResponse, Box<Handled>> {
        match self.facilitator.settle(payload, requirements).await {
            Ok(settlement) if settlement.success => {
                self.settled.lock().unwrap().insert(
                    id,
                    Settled {
                        payload: digest,
                        response: settlement.clone(),
                        at: Instant::now(),
                    },
                );
                Ok(settlement)
            }
            Ok(failed) => Err(Box::new(Handled::SettlementFailed(failed))),
            Err(reason) => Err(Box::new(Handled::Unavailable {
                reason: format!("settlement: {reason}"),
                settlement: None,
            })),
        }
    }
}
