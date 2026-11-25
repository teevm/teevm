//! The payment flow against a scripted canister and the mock facilitator: when the gateway asks
//! for payment, when it settles, and what a retry costs.

use std::{
    collections::HashSet,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use k256::ecdsa::SigningKey;
use serde_bytes::ByteBuf;
use teevm::{
    api::{
        Error, ModuleStatusResult, Operation, Payment, PaymentReceipt, PaymentStatusResult, PrepareRequest,
        PrepareResponse,
    },
    billing::PREPARE_PRICE,
};
use teevm_gateway::{
    canister::{Canister, PaidCall, PaidReply},
    client,
    evm::{self, BASE_SEPOLIA},
    facilitator::MockFacilitator,
    service::{Gateway, GatewayConfig, Handled},
    x402::{self, PaymentRequired, ResourceInfo},
};

const PAY_TO: evm::Address = [0x50; 20];

/// Answers every call with `reply` and remembers the payments a charged reply consumed.
struct ScriptedCanister {
    reply: Result<PaidReply, String>,
    /// Consume the payment even when the call fails in transit.
    consume_on_failure: bool,
    calls: AtomicUsize,
    consumed: Mutex<HashSet<Vec<u8>>>,
}

impl ScriptedCanister {
    fn new(reply: Result<PaidReply, String>) -> Self {
        Self {
            reply,
            consume_on_failure: false,
            calls: AtomicUsize::new(0),
            consumed: Mutex::new(HashSet::new()),
        }
    }
}

impl Canister for ScriptedCanister {
    async fn call(&self, _: PaidCall, payment: Payment) -> Result<PaidReply, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let charged = match &self.reply {
            Ok(reply) => reply.is_charged(),
            Err(_) => self.consume_on_failure,
        };
        if charged {
            self.consumed.lock().unwrap().insert(payment.id.into_vec());
        }
        self.reply.clone()
    }

    async fn payment_status(&self, id: [u8; 32]) -> Result<PaymentStatusResult, String> {
        let consumed = self.consumed.lock().unwrap().contains(id.as_slice());
        Ok(Ok(consumed.then(|| PaymentReceipt {
            operation: Operation::Prepare,
            amount: PREPARE_PRICE,
            consumed_at: 0,
            request_digest: ByteBuf::new(),
        })))
    }

    async fn module_status(&self, _: [u8; 32]) -> Result<ModuleStatusResult, String> {
        Err("not scripted".to_string())
    }
}

struct Setup {
    gateway: Gateway<MockFacilitator, ScriptedCanister>,
    payer: SigningKey,
}

const FUNDS: u128 = 1_000_000;

fn setup_with(canister: ScriptedCanister) -> Setup {
    let facilitator = MockFacilitator::new(BASE_SEPOLIA, 0);
    let payer = SigningKey::from_slice(&[0x77; 32]).unwrap();
    facilitator.set_balance(evm::address_of(payer.verifying_key()), FUNDS);
    let config = GatewayConfig {
        network: BASE_SEPOLIA,
        pay_to: PAY_TO,
        max_timeout_seconds: 300,
    };
    Setup {
        gateway: Gateway::new(config, facilitator, canister),
        payer,
    }
}

fn setup(reply: Result<PaidReply, String>) -> Setup {
    setup_with(ScriptedCanister::new(reply))
}

fn prepare_call() -> PaidCall {
    PaidCall::Prepare(PrepareRequest {
        vk: ByteBuf::from(vec![1; 32]),
        nonce: ByteBuf::from(vec![2; 32]),
    })
}

fn prepared() -> PaidReply {
    PaidReply::Prepare(Ok(PrepareResponse {
        encryption_key: ByteBuf::from(vec![3; 32]),
        expires_at: Some(1),
    }))
}

fn resource() -> ResourceInfo {
    ResourceInfo {
        url: "http://gateway.test/v1/prepare".to_string(),
        description: None,
        mime_type: None,
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

impl Setup {
    fn facilitator_balance(&self) -> u128 {
        self.facilitator().balance(&evm::address_of(self.payer.verifying_key()))
    }

    fn facilitator(&self) -> &MockFacilitator {
        self.gateway.facilitator()
    }

    async fn quote(&self) -> PaymentRequired {
        match self.gateway.handle(prepare_call(), resource(), None).await {
            Handled::PaymentRequired(required) => required,
            other => panic!("expected a quote, got {other:?}"),
        }
    }

    async fn header(&self, nonce: u8) -> String {
        let required = self.quote().await;
        let payload = client::pay(&required, &BASE_SEPOLIA, &self.payer, [nonce; 32], now()).unwrap();
        x402::encode_header(&payload)
    }

    async fn pay(&self, header: &str) -> Handled {
        self.gateway.handle(prepare_call(), resource(), Some(header)).await
    }
}

#[tokio::test]
async fn an_unpaid_request_is_quoted_its_price() {
    let setup = setup(Ok(prepared()));
    let required = setup.quote().await;
    assert_eq!(required.x402_version, 2);
    assert_eq!(required.accepts.len(), 1);
    let offer = &required.accepts[0];
    assert_eq!(offer.amount, PREPARE_PRICE.to_string());
    assert_eq!(offer.network, "eip155:84532");
    assert_eq!(offer.pay_to, evm::format_hex(&PAY_TO));
    assert_eq!(setup.gateway.canister().calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_charged_call_is_settled_once_and_its_retry_is_free() {
    let setup = setup(Ok(prepared()));
    let header = setup.header(1).await;

    let Handled::Answered {
        reply,
        settlement: Some(settlement),
    } = setup.pay(&header).await
    else {
        panic!("expected a settled answer");
    };
    assert_eq!(reply, prepared());
    assert!(settlement.success);
    assert_eq!(setup.facilitator_balance(), FUNDS - u128::from(PREPARE_PRICE));

    let Handled::Answered {
        reply: again,
        settlement: Some(same),
    } = setup.pay(&header).await
    else {
        panic!("expected the retry to be answered");
    };
    assert_eq!((again, same), (reply, settlement));
    assert_eq!(setup.facilitator().settlements(), 1);
    assert_eq!(setup.facilitator_balance(), FUNDS - u128::from(PREPARE_PRICE));
    assert_eq!(setup.gateway.canister().calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_uncharged_rejection_moves_no_funds() {
    let expired = Error::ModuleExpired {
        expired_at: 1,
        deleted_at: 2,
    };
    let setup = setup(Ok(PaidReply::Prepare(Err(expired.clone()))));
    let header = setup.header(1).await;

    let Handled::Answered {
        reply,
        settlement: None,
    } = setup.pay(&header).await
    else {
        panic!("expected an unsettled answer");
    };
    assert_eq!(reply.error(), Some(&expired));
    assert_eq!(setup.facilitator().settlements(), 0);
    assert_eq!(setup.facilitator_balance(), FUNDS);
}

#[tokio::test]
async fn a_failed_guest_is_still_charged() {
    let setup = setup(Ok(PaidReply::Run(Err(Error::GuestFailed(
        "ran out of fuel".to_string(),
    )))));
    let header = setup.header(1).await;
    assert!(matches!(
        setup.pay(&header).await,
        Handled::Answered {
            settlement: Some(_),
            ..
        }
    ));
    assert_eq!(setup.facilitator().settlements(), 1);
}

#[tokio::test]
async fn payments_that_do_not_fit_are_refused_before_the_canister_is_called() {
    let setup = setup(Ok(prepared()));

    let mut required = setup.quote().await;
    required.accepts[0].amount = (PREPARE_PRICE - 1).to_string();
    let underpaid = client::pay(&required, &BASE_SEPOLIA, &setup.payer, [1; 32], now()).unwrap();
    assert!(matches!(
        setup.pay(&x402::encode_header(&underpaid)).await,
        Handled::PaymentRequired(_)
    ));

    let broke = SigningKey::from_slice(&[0x78; 32]).unwrap();
    let required = setup.quote().await;
    let unfunded = client::pay(&required, &BASE_SEPOLIA, &broke, [2; 32], now()).unwrap();
    let Handled::PaymentRequired(refused) = setup.pay(&x402::encode_header(&unfunded)).await else {
        panic!("expected the payment to be refused");
    };
    assert_eq!(refused.error.as_deref(), Some("payment refused: insufficient_funds"));

    let mut forged = client::pay(&required, &BASE_SEPOLIA, &setup.payer, [3; 32], now()).unwrap();
    forged.payload.authorization.from = evm::format_hex(&[0x99; 20]);
    assert!(matches!(
        setup.pay(&x402::encode_header(&forged)).await,
        Handled::PaymentRequired(_)
    ));

    assert!(matches!(setup.pay("not base64").await, Handled::InvalidPayment(_)));
    assert_eq!(setup.gateway.canister().calls.load(Ordering::SeqCst), 0);
    assert_eq!(setup.facilitator_balance(), FUNDS);
}

#[tokio::test]
async fn a_settled_payment_cannot_be_reused_with_another_signature() {
    let setup = setup(Ok(prepared()));
    let required = setup.quote().await;
    let payload = client::pay(&required, &BASE_SEPOLIA, &setup.payer, [1; 32], now()).unwrap();
    assert!(matches!(
        setup.pay(&x402::encode_header(&payload)).await,
        Handled::Answered {
            settlement: Some(_),
            ..
        }
    ));

    // Same payer and nonce, so the same payment ID, but a different authorization.
    let other = client::pay(&required, &BASE_SEPOLIA, &setup.payer, [1; 32], now() + 1).unwrap();
    assert_ne!(other, payload);
    let Handled::PaymentRequired(refused) = setup.pay(&x402::encode_header(&other)).await else {
        panic!("expected the reuse to be refused");
    };
    assert_eq!(refused.error.as_deref(), Some("this payment was already used"));
    assert_eq!(setup.gateway.canister().calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_lost_reply_is_settled_only_if_the_canister_consumed_the_payment() {
    let lost = || Err("connection reset".to_string());

    let consumed = setup_with(ScriptedCanister {
        consume_on_failure: true,
        ..ScriptedCanister::new(lost())
    });
    let header = consumed.header(1).await;
    assert!(matches!(
        consumed.pay(&header).await,
        Handled::Unavailable {
            settlement: Some(_),
            ..
        }
    ));
    assert_eq!(consumed.facilitator().settlements(), 1);

    let not_consumed = setup(lost());
    let header = not_consumed.header(1).await;
    assert!(matches!(
        not_consumed.pay(&header).await,
        Handled::Unavailable { settlement: None, .. }
    ));
    assert_eq!(not_consumed.facilitator().settlements(), 0);
    assert_eq!(not_consumed.facilitator_balance(), FUNDS);
}
