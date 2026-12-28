#![cfg(feature = "test-overrides")]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use candid::{CandidType, Nat, Principal, encode_args, encode_one};
use ic_agent::Identity as _;
use pocket_ic::common::rest::{CanisterHttpReply, CanisterHttpResponse, MockCanisterHttpResponse};
use pocket_ic::{CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, query_candid_as, update_candid_as};
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_client::{
    CanisterError, ClientError, LedgerError, MAINNET_ATTESTATION_KEY, PINNED_ATTESTATION_KEY, Purchase, RootKey,
    SignatureScheme, SigningNonce, TeevmClient, VerificationFailure, identity_ed25519,
};
use teevm_core::{
    AttestationKeyResponse, CERTIFICATE_MAX_AGE, Client, Transport, TransportError, verify_attestation_key,
};
use teevm_hedge::seal_provision;
use teevm_ledger_api::{
    BalanceResult, DOLLAR, EthereumPayments, GrantRequest, LEDGER_ID_VAR, PaymentConfig, SetPaymentConfigResult,
    TEEVM_ID_VAR,
};

#[derive(CandidType)]
struct InitArgs {
    vetkd_key_name: String,
}

#[derive(CandidType, Deserialize, Debug)]
enum HedgeState {
    WaitingForProvisioningKey,
    AwaitingSecret,
    Ready,
}

#[derive(CandidType, Deserialize, Debug)]
struct HedgeStatus {
    state: HedgeState,
    check_value: Option<ByteBuf>,
}

fn artifact(env: &str, relative: &str) -> Vec<u8> {
    let path = std::env::var_os(env).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(relative)
    });
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn principal(byte: u8) -> Principal {
    Principal::self_authenticating([byte; 32])
}

#[test]
fn pocketic_deploys_runs_and_verifies_offline() {
    let mut pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let subnet = pic.topology().get_app_subnets()[0];
    let controller = principal(0xc0);
    let cycles = Some(100_000_000_000_000u128);
    let teevm = pic
        .create_canister_with_params(
            Some(controller),
            pocket_ic::CreateCanisterParams {
                cycles,
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
                ..Default::default()
            },
        )
        .unwrap();
    let ledger = pic
        .create_canister_with_params(
            Some(controller),
            pocket_ic::CreateCanisterParams {
                cycles,
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
                ..Default::default()
            },
        )
        .unwrap();
    let unconfigured_ledger = pic
        .create_canister_with_params(
            Some(controller),
            pocket_ic::CreateCanisterParams {
                cycles,
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
                ..Default::default()
            },
        )
        .unwrap();
    let identity = identity_ed25519([0x51; 32]);
    let user = identity.sender().unwrap();
    set_env(&pic, controller, teevm, LEDGER_ID_VAR, ledger);
    set_env(&pic, controller, ledger, TEEVM_ID_VAR, teevm);
    let ledger_wasm = artifact("TEEVM_LEDGER_WASM", "wasm32-unknown-unknown/release/teevm_ledger.wasm");
    let teevm_wasm = artifact("TEEVM_WASM", "wasm32-unknown-unknown/release/teevm.wasm");
    let guest = artifact("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm");
    pic.install_canister(ledger, ledger_wasm.clone(), encode_args(()).unwrap(), Some(controller));
    pic.install_canister(
        unconfigured_ledger,
        ledger_wasm,
        encode_args(()).unwrap(),
        Some(controller),
    );
    pic.install_canister(
        teevm,
        teevm_wasm,
        encode_one(InitArgs {
            vetkd_key_name: "test_key_1".to_string(),
        })
        .unwrap(),
        Some(controller),
    );
    let grant = GrantRequest {
        account: user,
        amount: Nat::from(1_000 * DOLLAR),
    };
    let (granted,): (BalanceResult,) = update_candid_as(&pic, ledger, controller, "grant", (grant,)).unwrap();
    assert!(granted.is_ok());

    let payment_config = PaymentConfig {
        ethereum: Some(EthereumPayments {
            rpc_url: "https://example.invalid".to_string(),
            chain_id: 31337,
            ecdsa_key_name: "dfx_test_key".to_string(),
            usdc_contract: "0x1000000000000000000000000000000000000001".to_string(),
            usdt_contract: "0x1000000000000000000000000000000000000002".to_string(),
        }),
        base: None,
    };
    let (configured,): (SetPaymentConfigResult,) =
        update_candid_as(&pic, ledger, controller, "set_payment_config", (payment_config,)).unwrap();
    assert_eq!(configured, Ok(()));

    let provisioning_key = wait_provisioning_key(&pic, teevm, controller);
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([3u8; 32]);
    let sealed = seal_provision(&provisioning_key, teevm.as_slice(), &[0x11; 32], &mut rng).unwrap();
    let (provisioned,): (Result<HedgeStatus, CanisterError>,) =
        update_candid_as(&pic, teevm, controller, "provision", (ByteBuf::from(sealed),)).unwrap();
    assert!(matches!(provisioned.unwrap().state, HedgeState::Ready));

    let root = RootKey::from_der(pic.root_key().expect("nns root key")).unwrap();
    let verified_key = wait_and_verify_attestation(&pic, teevm, user, &root);

    let mock_watcher = MockWatcherServer::start();

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let verified_key_hex = hex(&verified_key);
    let build_status = Command::new("cargo")
        .current_dir(&repo_root)
        .args([
            "test",
            "--locked",
            "--no-run",
            "-p",
            "teevm-client",
            "--features",
            "test-overrides",
            "--test",
            "pocket_live",
        ])
        .env("TEEVM_ATTESTATION_KEY", &verified_key_hex)
        .env("TEEVM_DEPOSIT_WATCHER_URL", &mock_watcher.url)
        .status()
        .expect("compile pocket_live");
    assert!(build_status.success(), "pocket_live compile failed with {build_status}");

    let url = pic.make_live(None);

    assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
    let mainnet_pinned_client = TeevmClient::custom(url.as_str(), teevm, ledger, root.clone(), identity).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let vk = runtime.block_on(mainnet_pinned_client.deploy(&guest)).unwrap();
    let err = runtime
        .block_on(mainnet_pinned_client.public_keys(vk, SigningNonce::new([0x51; 32]), &[SignatureScheme::Ed25519]))
        .unwrap_err();
    assert_eq!(err, ClientError::Verification(VerificationFailure::Attestation));

    let status = Command::new("cargo")
        .current_dir(&repo_root)
        .args([
            "test",
            "--locked",
            "-p",
            "teevm-client",
            "--features",
            "test-overrides",
            "--test",
            "pocket_live",
            "--",
            "--ignored",
            "--nocapture",
        ])
        .env("TEEVM_ATTESTATION_KEY", &verified_key_hex)
        .env("TEEVM_DEPOSIT_WATCHER_URL", &mock_watcher.url)
        .env("TEEVM_URL", url.as_str())
        .env("TEEVM_CANISTER", teevm.to_text())
        .env("TEEVM_LEDGER", ledger.to_text())
        .env("TEEVM_UNCONFIGURED_LEDGER", unconfigured_ledger.to_text())
        .env("TEEVM_ROOT_KEY", hex(root.as_bytes()))
        .status()
        .expect("spawn pocket_live");
    assert!(status.success(), "pocket_live failed with {status}");

    let watched_requests = mock_watcher.stop();
    let expected_body = format!(r#"{{"principal":"{}"}}"#, user.to_text());
    assert_eq!(
        watched_requests,
        vec![
            ("POST /watch".to_string(), expected_body.clone()),
            ("POST /watch".to_string(), expected_body),
        ],
        "deposit_address must POST /watch best-effort even when the second response returns 500"
    );
}

struct MockWatcherServer {
    url: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<(String, String)>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockWatcherServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock watcher");
        listener.set_nonblocking(true).expect("set nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop_thread = Arc::clone(&stop);
        let requests_thread = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            let mut seen = 0usize;
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let status = match read_http_request(&mut stream) {
                            Some((request_line, _)) if request_line == "HEAD /" => "200 OK",
                            Some((request_line, body)) => {
                                requests_thread.lock().unwrap().push((request_line, body));
                                seen += 1;
                                if seen == 2 {
                                    "500 Internal Server Error"
                                } else {
                                    "200 OK"
                                }
                            }
                            None => continue,
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                        );
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{addr}"),
            stop,
            requests,
            handle: Some(handle),
        }
    }

    fn stop(mut self) -> Vec<(String, String)> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.requests.lock().unwrap().clone()
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = headers.lines();
    let first_line = lines.next()?.trim();
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let content_length = lines
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..buf.len().min(header_end + content_length)]).to_string();
    Some((format!("{method} {path}"), body))
}

fn set_env(pic: &PocketIc, controller: Principal, canister: Principal, name: &str, value: Principal) {
    let settings = CanisterSettings {
        environment_variables: Some(vec![EnvironmentVariable {
            name: name.to_string(),
            value: value.to_text(),
        }]),
        ..CanisterSettings::default()
    };
    pic.update_canister_settings(canister, Some(controller), settings)
        .unwrap();
}

fn wait_provisioning_key(pic: &PocketIc, teevm: Principal, controller: Principal) -> Vec<u8> {
    for _ in 0..100 {
        let (result,): (Result<ByteBuf, CanisterError>,) =
            update_candid_as(pic, teevm, controller, "provisioning_key", ()).unwrap();
        match result {
            Ok(key) => return key.into_vec(),
            Err(CanisterError::NotReady) => pic.tick(),
            Err(error) => panic!("provisioning_key: {error:?}"),
        }
    }
    panic!("provisioning key was not drawn");
}

fn wait_and_verify_attestation(pic: &PocketIc, teevm: Principal, user: Principal, root: &RootKey) -> Vec<u8> {
    for _ in 0..100 {
        let (result,): (Result<AttestationKeyResponse, CanisterError>,) =
            query_candid_as(pic, teevm, user, "attestation_key", ()).unwrap();
        match result {
            Ok(response) => {
                let now_ns = u128::from(pic.get_time().as_nanos_since_unix_epoch());
                let verified = verify_attestation_key(
                    &response.public_key,
                    &response.certificate,
                    &teevm,
                    root,
                    now_ns,
                    CERTIFICATE_MAX_AGE,
                )
                .expect("PocketIC attestation_key certificate must verify once during setup");
                return verified.public_key().to_vec();
            }
            Err(CanisterError::NotReady) => pic.tick(),
            Err(error) => panic!("attestation_key: {error:?}"),
        }
    }
    panic!("attestation key was not certified");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct PocketRpcTransport<'a> {
    pic: &'a PocketIc,
    caller: Principal,
    deposit_address_hex: String,
}

impl Transport for PocketRpcTransport<'_> {
    fn caller(&self) -> Principal {
        self.caller
    }

    async fn query(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.pic
            .query_call(canister, self.caller, method, args.to_vec())
            .map_err(|error| TransportError::new(format!("{error:?}")))
    }

    async fn update(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        let message = self
            .pic
            .submit_call(canister, self.caller, method, args.to_vec())
            .map_err(|error| TransportError::new(format!("{error:?}")))?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(reply) = self.pic.ingress_status(message.clone()) {
                return reply.map_err(|error| TransportError::new(format!("{error:?}")));
            }
            for request in self.pic.get_canister_http() {
                let text = String::from_utf8_lossy(&request.body);
                let body = if text.contains("eth_chainId") {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x7a69"}"#.to_string()
                } else if text.contains("eth_getBlockByNumber") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"number":"0x64"}}"#.to_string()
                } else if text.contains("eth_getTransactionReceipt") {
                    let deposit_hex = &self.deposit_address_hex;
                    let amount_hex = format!("0x{:064x}", 10_000_000u64);
                    format!(
                        r#"{{"jsonrpc":"2.0","id":1,"result":{{"status":"0x1","blockNumber":"0x10","logs":[{{"address":"0x1000000000000000000000000000000000000001","topics":["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef","0x000000000000000000000000f39fd6e51aad88f6f4ce6ab8827279cfffb92266","0x000000000000000000000000{deposit_hex}"],"data":"{amount_hex}","logIndex":"0x0","removed":false}}]}}}}"#
                    )
                } else {
                    panic!("unexpected outcall body: {text}");
                };
                self.pic.mock_canister_http_response(MockCanisterHttpResponse {
                    subnet_id: request.subnet_id,
                    request_id: request.request_id,
                    response: CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
                        status: 200,
                        headers: Vec::new(),
                        body: body.into_bytes(),
                    }),
                    additional_responses: Vec::new(),
                });
            }
            assert!(Instant::now() < deadline, "{method} did not finish");
            self.pic.tick();
        }
    }
}

#[test]
fn pocketic_deposit_address_and_claim_deposits_credit_balance() {
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let subnet = pic.topology().get_app_subnets()[0];
    let controller = principal(0xc0);
    let teevm = principal(0x7e);
    let ledger = pic
        .create_canister_with_params(
            Some(controller),
            pocket_ic::CreateCanisterParams {
                cycles: Some(100_000_000_000_000u128),
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
                ..Default::default()
            },
        )
        .unwrap();
    set_env(&pic, controller, ledger, TEEVM_ID_VAR, teevm);
    let ledger_wasm = artifact("TEEVM_LEDGER_WASM", "wasm32-unknown-unknown/release/teevm_ledger.wasm");
    pic.install_canister(ledger, ledger_wasm, encode_args(()).unwrap(), Some(controller));
    let payment_config = PaymentConfig {
        ethereum: Some(EthereumPayments {
            rpc_url: "https://example.invalid".to_string(),
            chain_id: 31337,
            ecdsa_key_name: "dfx_test_key".to_string(),
            usdc_contract: "0x1000000000000000000000000000000000000001".to_string(),
            usdt_contract: "0x1000000000000000000000000000000000000002".to_string(),
        }),
        base: None,
    };
    let (configured,): (SetPaymentConfigResult,) =
        update_candid_as(&pic, ledger, controller, "set_payment_config", (payment_config,)).unwrap();
    assert_eq!(configured, Ok(()));

    let user = principal(0x55);
    let (granted,): (BalanceResult,) = update_candid_as(
        &pic,
        ledger,
        controller,
        "grant",
        (GrantRequest {
            account: user,
            amount: Nat::from(DOLLAR),
        },),
    )
    .unwrap();
    assert!(granted.is_ok());

    let transport = PocketRpcTransport {
        pic: &pic,
        caller: user,
        deposit_address_hex: String::new(),
    };
    let client = Client::new(transport, teevm, ledger);

    let deposit = block_on_ready(client.deposit_address()).unwrap();
    assert!(deposit.starts_with("0x") && deposit.len() == 42, "{deposit}");
    assert_eq!(block_on_ready(client.deposit_address()).unwrap(), deposit);

    let tx_hash = format!("0x{}", "ab".repeat(32));
    let transport_with_addr = PocketRpcTransport {
        pic: &pic,
        caller: user,
        deposit_address_hex: deposit.trim_start_matches("0x").to_ascii_lowercase(),
    };
    let claim_client = Client::new(transport_with_addr, teevm, ledger);
    let purchase = block_on_ready(claim_client.claim_deposits(&[&tx_hash])).unwrap();
    assert_eq!(
        purchase,
        Purchase {
            credited: 10 * DOLLAR,
            balance: i64::try_from(11 * DOLLAR).unwrap(),
        }
    );
    assert_eq!(
        block_on_ready(claim_client.ledger_balance()).unwrap(),
        i64::try_from(11 * DOLLAR).unwrap()
    );
    assert_eq!(
        block_on_ready(claim_client.claim_deposits(&[&tx_hash])).unwrap_err(),
        ClientError::Ledger(LedgerError::NothingToClaim)
    );

    let new_user = principal(0x56);
    let new_user_transport = PocketRpcTransport {
        pic: &pic,
        caller: new_user,
        deposit_address_hex: String::new(),
    };
    let new_user_client = Client::new(new_user_transport, teevm, ledger);
    let new_user_deposit = block_on_ready(new_user_client.deposit_address()).unwrap();
    let new_user_claim_client = Client::new(
        PocketRpcTransport {
            pic: &pic,
            caller: new_user,
            deposit_address_hex: new_user_deposit.trim_start_matches("0x").to_ascii_lowercase(),
        },
        teevm,
        ledger,
    );
    let self_serve_tx = format!("0x{}", "cd".repeat(32));
    let self_serve_purchase = block_on_ready(new_user_claim_client.claim_deposits(&[&self_serve_tx])).unwrap();
    assert_eq!(
        self_serve_purchase,
        Purchase {
            credited: 10 * DOLLAR,
            balance: i64::try_from(10 * DOLLAR).unwrap(),
        }
    );
    assert_eq!(
        block_on_ready(new_user_claim_client.ledger_balance()).unwrap(),
        i64::try_from(10 * DOLLAR).unwrap()
    );
}

fn block_on_ready<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("PocketRpcTransport future unexpectedly returned Pending"),
    }
}
