//! The whole HTTP route: client → gateway → `ic-agent` → teeVM on PocketIC, with the mock
//! facilitator served over HTTP. No chain and no funds are involved.
//!
//! Needs the canister and guest builds; `scripts/test.sh` builds both and runs everything.

use std::{path::PathBuf, sync::Arc, time::SystemTime};

use candid::{Principal, encode_one};
use ic_agent::{Agent, Identity, identity::BasicIdentity};
use k256::ecdsa::SigningKey;
use pocket_ic::{PocketIcBuilder, update_candid_as};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use reqwest::StatusCode;
use serde_bytes::ByteBuf;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use teevm::{
    api::{Error, InitArgs, Payment, PrepareRequest, PrepareResult, SignatureAlgorithm},
    billing, envelope, module_hash, signing,
};
use teevm_gateway::{
    canister::AgentCanister,
    client,
    evm::{self, BASE_SEPOLIA},
    facilitator::{self, HttpFacilitator, MockFacilitator},
    http,
    service::{Gateway, GatewayConfig, RETRY_WINDOW},
    x402::{self, PAYMENT_REQUIRED_HEADER, PAYMENT_RESPONSE_HEADER, PAYMENT_SIGNATURE_HEADER, SettleResponse},
};

const SECRET: &[u8] = b"correct horse battery staple";
const SPIN: &str = r#"(module (memory (export "memory") 1) (func (export "_start") (loop $l (br $l))))"#;
const FUNDS: u128 = 100 * 1_000_000;

fn artifact(env: &str, relative: &str) -> Vec<u8> {
    let path = std::env::var_os(env).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target")
            .join(relative)
    });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set {env}",
            path.display()
        )
    })
}

fn canister_wasm() -> Vec<u8> {
    artifact("TEEVM_WASM", "wasm32-unknown-unknown/release/teevm.wasm")
}

fn sha256_guest() -> Vec<u8> {
    artifact("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm")
}

async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[test]
fn paid_operations_over_http() {
    let identity = BasicIdentity::from_raw_key(&[0x42; 32]);
    let gateway_principal = identity.sender().unwrap();

    let mut pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let canister = pic.create_canister();
    pic.add_cycles(canister, 100_000_000_000_000);
    let init = InitArgs {
        vetkd_key_name: "test_key_1".to_string(),
        gateways: Some(vec![gateway_principal]),
    };
    pic.install_canister(canister, canister_wasm(), encode_one(init).unwrap(), None);
    // The decryption key arrives by timer; a `prepare` that is not refused means it is there.
    for attempt in 0_u8.. {
        let prepare = PrepareRequest {
            vk: ByteBuf::from(vec![0; 32]),
            nonce: ByteBuf::from(vec![0; 32]),
        };
        let payment = Payment {
            id: ByteBuf::from(vec![attempt; 32]),
            amount: billing::PREPARE_PRICE,
        };
        let (result,): (PrepareResult,) =
            update_candid_as(&pic, canister, gateway_principal, "prepare", (prepare, payment)).unwrap();
        match result {
            Err(Error::NotReady) if attempt < 100 => pic.tick(),
            Err(error) => panic!("the canister never became ready: {error:?}"),
            Ok(_) => break,
        }
    }
    let ic_url = pic.make_live(None);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(scenario(ic_url.to_string(), canister, identity));
    drop(runtime);
    pic.stop_live();
}

struct Client {
    http: reqwest::Client,
    base: String,
    payer: SigningKey,
    nonce: u8,
}

struct Reply {
    status: StatusCode,
    body: Value,
    settlement: Option<SettleResponse>,
    header: Option<String>,
}

impl Client {
    async fn post(&self, path: &str, body: reqwest::Body, payment: Option<&str>) -> reqwest::Response {
        let mut request = self.http.post(format!("{}{path}", self.base)).body(body);
        if let Some(payment) = payment {
            request = request.header(PAYMENT_SIGNATURE_HEADER, payment);
        }
        request.send().await.unwrap()
    }

    /// Posts without paying, pays what the gateway asks, and posts again.
    async fn paid(&mut self, path: &str, body: impl Fn() -> reqwest::Body) -> Reply {
        let quote = self.post(path, body(), None).await;
        assert_eq!(quote.status(), StatusCode::PAYMENT_REQUIRED, "{path}");
        let required = x402::decode_header(quote.headers()[PAYMENT_REQUIRED_HEADER].to_str().unwrap()).unwrap();
        self.nonce += 1;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = client::pay(&required, &BASE_SEPOLIA, &self.payer, [self.nonce; 32], now).unwrap();
        let header = x402::encode_header(&payload);
        self.send(path, body(), &header).await
    }

    async fn send(&self, path: &str, body: reqwest::Body, header: &str) -> Reply {
        let response = self.post(path, body, Some(header)).await;
        let status = response.status();
        let settlement = response
            .headers()
            .get(PAYMENT_RESPONSE_HEADER)
            .map(|value| x402::decode_header(value.to_str().unwrap()).unwrap());
        Reply {
            status,
            body: response.json().await.unwrap(),
            settlement,
            header: Some(header.to_string()),
        }
    }
}

fn json_body(value: Value) -> impl Fn() -> reqwest::Body {
    move || reqwest::Body::from(value.to_string())
}

async fn scenario(ic_url: String, canister_id: Principal, identity: BasicIdentity) {
    let agent = Agent::builder()
        .with_url(ic_url)
        .with_identity(identity)
        .build()
        .unwrap();
    agent.fetch_root_key().await.unwrap();

    let facilitator = Arc::new(MockFacilitator::new(BASE_SEPOLIA, 0));
    let payer = SigningKey::from_slice(&[0x77; 32]).unwrap();
    let payer_address = evm::address_of(payer.verifying_key());
    facilitator.set_balance(payer_address, FUNDS);
    let facilitator_url = serve(facilitator::router(facilitator.clone())).await;
    let pay_to = [0x50; 20];
    let gateway = Gateway::new(
        GatewayConfig {
            network: BASE_SEPOLIA,
            pay_to,
            max_timeout_seconds: 300,
            retry_window: RETRY_WINDOW,
        },
        HttpFacilitator::new(facilitator_url),
        AgentCanister::new(agent, canister_id),
    );
    let base = serve(http::router(Arc::new(gateway), "http://gateway.test".to_string())).await;
    let mut client = Client {
        http: reqwest::Client::new(),
        base,
        payer,
        nonce: 0,
    };
    let spent = |facilitator: &MockFacilitator| FUNDS - facilitator.balance(&payer_address);

    // Deploy: quoted at $0.70 plus one base unit per byte, settled once, and a retry is free.
    let guest = sha256_guest();
    let deploy_body = || reqwest::Body::from(guest.clone());
    let deployed = client.paid("/v1/deploy", deploy_body).await;
    assert_eq!(deployed.status, StatusCode::OK, "{}", deployed.body);
    assert!(
        deployed
            .settlement
            .as_ref()
            .is_some_and(|settlement| settlement.success)
    );
    let vk = hex::encode(module_hash(&guest));
    assert_eq!(deployed.body["vk"], vk);
    let deploy_price = billing::deploy_price(guest.len());
    assert_eq!(spent(&facilitator), u128::from(deploy_price));
    let retried = client
        .send("/v1/deploy", deploy_body(), deployed.header.as_deref().unwrap())
        .await;
    assert_eq!((retried.status, &retried.body), (StatusCode::OK, &deployed.body));
    assert_eq!(retried.settlement, deployed.settlement);
    assert_eq!(facilitator.settlements(), 1);
    assert_eq!(spent(&facilitator), u128::from(deploy_price));

    // Prepare, then run with the private input sealed to the returned key.
    let nonce = hex::encode([5; 32]);
    let prepared = client
        .paid("/v1/prepare", json_body(json!({ "vk": vk, "nonce": nonce })))
        .await;
    assert_eq!(prepared.status, StatusCode::OK, "{}", prepared.body);
    assert_eq!(
        prepared.body["expires_at"],
        deployed.body["expires_at"].as_u64().unwrap() + billing::DAY_NS
    );
    let encryption_key = hex::decode(prepared.body["encryption_key"].as_str().unwrap()).unwrap();
    let vk_bytes = module_hash(&guest);
    let sealed = envelope::seal(
        &encryption_key,
        &vk_bytes,
        &[5; 32],
        SECRET,
        &mut ChaCha20Rng::from_seed([9; 32]),
    )
    .unwrap();
    let digest = Sha256::digest(SECRET);
    let ran = client
        .paid(
            "/v1/run",
            json_body(json!({
                "vk": vk,
                "nonce": nonce,
                "encrypted_input": hex::encode(&sealed),
                "public_input": hex::encode(digest),
                "algorithm": "ed25519",
                "mega_fuel_limit": billing::MAX_MEGA_FUEL,
            })),
        )
        .await;
    assert_eq!(ran.status, StatusCode::OK, "{}", ran.body);
    assert_eq!(ran.body["committed"], hex::encode(digest));
    let ed25519_key = deployed.body["public_keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["algorithm"] == "ed25519")
        .unwrap()["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(signing::verify(
        SignatureAlgorithm::Ed25519,
        &hex::decode(ed25519_key).unwrap(),
        &digest,
        &hex::decode(ran.body["signature"].as_str().unwrap()).unwrap(),
    ));

    // A guest that runs out of its declared fuel is charged for that fuel.
    let spin = wat::parse_str(SPIN).unwrap();
    let spin_vk = hex::encode(module_hash(&spin));
    assert_eq!(
        client
            .paid("/v1/deploy", || reqwest::Body::from(spin.clone()))
            .await
            .status,
        StatusCode::OK
    );
    let spin_key = client
        .paid("/v1/prepare", json_body(json!({ "vk": spin_vk, "nonce": nonce })))
        .await;
    let spin_key = hex::decode(spin_key.body["encryption_key"].as_str().unwrap()).unwrap();
    let spin_input = envelope::seal(
        &spin_key,
        &module_hash(&spin),
        &[5; 32],
        b"",
        &mut ChaCha20Rng::from_seed([9; 32]),
    )
    .unwrap();
    let before = spent(&facilitator);
    let out_of_fuel = client
        .paid(
            "/v1/run",
            json_body(json!({
                "vk": spin_vk,
                "nonce": nonce,
                "encrypted_input": hex::encode(&spin_input),
                "algorithm": "ed25519",
                "mega_fuel_limit": 1,
            })),
        )
        .await;
    assert_eq!(out_of_fuel.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(out_of_fuel.body["error"]["code"], "GuestFailed");
    assert_eq!(out_of_fuel.body["charged"], true);
    assert!(out_of_fuel.settlement.is_some());
    assert_eq!(spent(&facilitator) - before, u128::from(billing::run_price(1)));

    // A call the canister rejects without charging moves no funds.
    let before = (spent(&facilitator), facilitator.settlements());
    let missing = client
        .paid(
            "/v1/public-key",
            json_body(json!({ "vk": hex::encode([0xab; 32]), "algorithm": "ed25519" })),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body["charged"], false);
    assert_eq!(missing.settlement, None);
    assert_eq!((spent(&facilitator), facilitator.settlements()), before);

    // Storage can be bought ahead, and its expiry read for free.
    let extended = client
        .paid("/v1/extend-storage", json_body(json!({ "vk": vk, "days": 10 })))
        .await;
    assert_eq!(extended.status, StatusCode::OK, "{}", extended.body);
    let status: Value = client
        .http
        .get(format!("{}/v1/modules/{vk}", client.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["state"], "live");
    assert_eq!(status["expires_at"], extended.body["expires_at"]);

    // Malformed requests are refused before any quote.
    let malformed = client.post("/v1/run", json_body(json!({ "vk": "zz" }))(), None).await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    let not_hex = json!({
        "vk": vk,
        "nonce": nonce,
        "encrypted_input": "",
        "public_input": "not hex",
        "algorithm": "ed25519",
        "mega_fuel_limit": 1,
    });
    let not_hex = client.post("/v1/run", json_body(not_hex)(), None).await;
    assert_eq!(not_hex.status(), StatusCode::BAD_REQUEST);
}
