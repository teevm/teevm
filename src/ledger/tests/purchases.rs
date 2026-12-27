//! Buying credits with USDC and USDT, and withdrawing them, on PocketIC against a local `anvil`
//! Ethereum devnet that answers the ledger's HTTPS outcalls. The transfers are real devnet
//! transactions, but the tokens are mock contracts that only emit ERC-20 `Transfer` logs and hold
//! no balances.
//!
//! They need the ledger build and `anvil`; `scripts/test.sh` provides both.

mod common;

use std::{
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use candid::{CandidType, Deserialize, Int, Nat, Principal, decode_one, encode_args, utils::ArgumentEncoder};
use common::{ledger_base_wasm, ledger_f6c57a6_wasm, ledger_wasm, principal};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder,
    common::rest::{CanisterHttpReject, CanisterHttpReply, CanisterHttpResponse, MockCanisterHttpResponse},
    query_candid_as, update_candid_as,
};
use serde_json::{Value, json};
use teevm_ledger_api::{
    BalanceResult, ChargeRequest, ChargerSetResult, DOLLAR, DepositAddressResult, Error, EthereumPayments,
    GrantRequest, POINTLESS_CLAIM_FEE, PaymentConfig, PaymentConfigResult, Purchase, PurchaseResult,
    SetPaymentConfigResult, SettleRequest, Stablecoin, TEEVM_ID_VAR, WithdrawEthRequest, WithdrawRequest,
    WithdrawResult,
};

/// A threshold ECDSA key on PocketIC's test key subnet.
const ECDSA_KEY: &str = "dfx_test_key";
/// Mock token addresses on anvil.
const USDC: &str = "0x1000000000000000000000000000000000000001";
const USDT: &str = "0x1000000000000000000000000000000000000002";
const UNKNOWN_TOKEN: &str = "0x1000000000000000000000000000000000000003";
/// Where the withdrawal tests send tokens.
const TREASURY: &str = "0x000000000000000000000000000000000000dEaD";
/// anvil's first prefunded, unlocked account.
const ANVIL_ACCOUNT: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
/// Runtime code of a mock ERC-20 token: any call emits `Transfer(caller, to, amount)` from the
/// `transfer(address to, uint256 amount)` calldata and returns true. It keeps no balances.
///
/// ```text
/// PUSH1 0x24 CALLDATALOAD PUSH1 0 MSTORE   ; memory[0..32] = amount
/// PUSH1 0x04 CALLDATALOAD CALLER           ; topics 2 and 1: to, from
/// PUSH32 <Transfer topic> PUSH1 32 PUSH1 0 LOG3
/// PUSH1 1 PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
/// ```
const MOCK_TOKEN_CODE: &str = "0x602435600052600435337fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef60206000a3600160005260206000f3";
/// A contract that forwards its calldata to the USDC mock twice, so one transaction emits two
/// USDC `Transfer` logs. It reverts if either call fails.
const TWICE_TO_USDC: &str = "0x1000000000000000000000000000000000000004";
/// Runtime code of [`TWICE_TO_USDC`].
///
/// ```text
/// CALLDATASIZE PUSH1 0 PUSH1 0 CALLDATACOPY                       ; memory = calldata
/// 2 × (PUSH1 0 PUSH1 0 CALLDATASIZE PUSH1 0 PUSH1 0 PUSH20 <USDC> GAS CALL
///      ISZERO PUSH1 0x4f JUMPI)                                  ; call USDC, revert on failure
/// STOP
/// 0x4f: JUMPDEST PUSH1 0 DUP1 REVERT
/// ```
const TWICE_TO_USDC_CODE: &str = "0x3660006000376000600036600060007310000000000000000000000000000000000000015af115604f576000600036600060007310000000000000000000000000000000000000015af115604f57005b600080fd";

fn purchase(credited: u64, balance: i64) -> PurchaseResult {
    Ok(Purchase {
        credited: Nat::from(credited),
        balance: Int::from(balance),
    })
}

fn fee() -> i64 {
    i64::try_from(POINTLESS_CLAIM_FEE).unwrap()
}

fn ethereum_payments(rpc_url: &str) -> PaymentConfig {
    PaymentConfig {
        ethereum: Some(EthereumPayments {
            rpc_url: rpc_url.to_string(),
            chain_id: 31337,
            ecdsa_key_name: ECDSA_KEY.to_string(),
            usdc_contract: USDC.to_string(),
            usdt_contract: USDT.to_string(),
        }),
    }
}

struct Ledger {
    pic: PocketIc,
    id: Principal,
    controller: Principal,
    /// Stands in for the teeVM canister: its calls may charge.
    teevm: Principal,
}

impl Ledger {
    fn install(pic: PocketIc) -> Self {
        Self::install_wasm(pic, ledger_wasm())
    }

    fn install_wasm(pic: PocketIc, wasm: Vec<u8>) -> Self {
        let controller = principal(0xC0);
        let teevm = principal(0x7E);
        let settings = CanisterSettings {
            environment_variables: Some(vec![EnvironmentVariable {
                name: TEEVM_ID_VAR.to_string(),
                value: teevm.to_text(),
            }]),
            ..CanisterSettings::default()
        };
        let subnet = pic.topology().get_app_subnets()[0];
        let id = pic.create_canister_on_subnet(Some(controller), Some(settings), subnet);
        pic.add_cycles(id, 1_000_000_000_000_000);
        pic.install_canister(id, wasm, encode_args(()).unwrap(), Some(controller));
        Self {
            pic,
            id,
            controller,
            teevm,
        }
    }

    fn call<R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        sender: Principal,
        method: &str,
        args: impl ArgumentEncoder,
    ) -> R {
        update_candid_as::<_, (R,)>(&self.pic, self.id, sender, method, args)
            .unwrap()
            .0
    }

    fn configure(&self, config: PaymentConfig) {
        let configured: SetPaymentConfigResult = self.call(self.controller, "set_payment_config", (config,));
        assert_eq!(configured, Ok(()));
    }

    /// Opens `account` at a balance of zero, so a later pointless claim has an account to debit.
    fn open_at_zero(&self, account: Principal) {
        let granted: BalanceResult = self.call(
            self.controller,
            "grant",
            (GrantRequest {
                account,
                amount: Nat::from(1u64),
            },),
        );
        assert_eq!(granted, Ok(Int::from(1)));
        let charged: BalanceResult = self.call(
            self.teevm,
            "charge",
            (ChargeRequest {
                account,
                amount: Nat::from(1u64),
            },),
        );
        assert_eq!(charged, Ok(Int::from(0)));
    }

    /// The account's balance, read as a controller.
    fn credits(&self, account: Principal) -> Option<Int> {
        let balance =
            query_candid_as::<_, (BalanceResult,)>(&self.pic, self.id, self.controller, "balance_of", (account,))
                .unwrap()
                .0;
        match balance {
            Ok(balance) => Some(balance),
            Err(Error::NoAccount) => None,
            Err(error) => panic!("a controller reads every balance: {error:?}"),
        }
    }

    fn deposit_address(&self, account: Principal) -> String {
        let address: DepositAddressResult = self.call(account, "deposit_address", ());
        address.unwrap()
    }

    /// The claim's result. Fails if the call makes an HTTPS outcall.
    fn claim_seeing_no_outcall(&self, account: Principal, tx_hashes: &[&str]) -> PurchaseResult {
        let tx_hashes: Vec<String> = tx_hashes.iter().map(|hash| (*hash).to_string()).collect();
        self.call_seeing_no_outcall(account, "claim_deposits", (tx_hashes,))
    }

    fn call_seeing_no_outcall<R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        sender: Principal,
        method: &str,
        args: impl ArgumentEncoder,
    ) -> R {
        let message = self
            .pic
            .submit_call(self.id, sender, method, encode_args(args).unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let requests = self.pic.get_canister_http();
            assert!(requests.is_empty(), "{method} made an HTTPS outcall");
            if let Some(reply) = self.pic.ingress_status(message.clone()) {
                return decode_one(&reply.unwrap_or_else(|error| panic!("{method} trapped: {error:?}"))).unwrap();
            }
            assert!(Instant::now() < deadline, "{method} did not finish");
            self.pic.tick();
        }
    }

    fn claim(&self, account: Principal, tx_hashes: &[&str]) -> PurchaseResult {
        let tx_hashes: Vec<String> = tx_hashes.iter().map(|hash| hash.to_string()).collect();
        self.call_answering_outcalls(account, "claim_deposits", (tx_hashes,), None)
            .0
    }

    fn claim_at_outcall(&self, account: Principal, tx_hashes: &[&str]) -> (PurchaseResult, Int) {
        let tx_hashes: Vec<String> = tx_hashes.iter().map(|hash| hash.to_string()).collect();
        let (result, at_outcall) = self.call_answering_outcalls(account, "claim_deposits", (tx_hashes,), Some(account));
        (result, at_outcall.expect("the claim made an HTTPS outcall"))
    }

    /// Makes an update call and answers each HTTPS outcall it makes by forwarding the request to
    /// the URL it names, which is the local anvil node.
    fn call_answering_outcalls<R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        sender: Principal,
        method: &str,
        args: impl ArgumentEncoder,
        watch: Option<Principal>,
    ) -> (R, Option<Int>) {
        let message = self
            .pic
            .submit_call(self.id, sender, method, encode_args(args).unwrap())
            .unwrap();
        let client = reqwest::blocking::Client::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut at_outcall = None;
        loop {
            if let Some(reply) = self.pic.ingress_status(message.clone()) {
                return (decode_one(&reply.unwrap()).unwrap(), at_outcall);
            }
            let requests = self.pic.get_canister_http();
            if at_outcall.is_none()
                && !requests.is_empty()
                && let Some(account) = watch
            {
                at_outcall = Some(
                    self.credits(account)
                        .expect("the pointless-claim fee is stored before the outcall"),
                );
            }
            for request in requests {
                let response = client
                    .post(&request.url)
                    .header("Content-Type", "application/json")
                    .body(request.body.clone())
                    .send()
                    .unwrap();
                let status = response.status().as_u16();
                let body = response.bytes().unwrap().to_vec();
                self.pic.mock_canister_http_response(MockCanisterHttpResponse {
                    subnet_id: request.subnet_id,
                    request_id: request.request_id,
                    response: CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
                        status,
                        headers: Vec::new(),
                        body,
                    }),
                    additional_responses: Vec::new(),
                });
            }
            assert!(Instant::now() < deadline, "{method} did not finish");
            self.pic.tick();
        }
    }
}

fn tool(env: &str) -> PathBuf {
    std::env::var_os(env)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("set {env}; scripts/test.sh downloads a pinned build and sets it"))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A child process that is killed when this is dropped.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn json_rpc(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let response = reqwest::blocking::Client::new()
        .post(url)
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .send()
        .map_err(|error| error.to_string())?;
    let response: Value = serde_json::from_slice(&response.bytes().map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    match &response["error"] {
        Value::Null => Ok(response["result"].clone()),
        error => Err(format!("{method}: {error}")),
    }
}

/// Retries `attempt` until it returns something, for up to a minute.
fn eventually<T>(what: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(value) = attempt() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

struct Anvil {
    _process: Process,
    url: String,
}

impl Anvil {
    fn start() -> Self {
        let port = free_port();
        let child = Command::new(tool("ANVIL_BIN"))
            .args(["--port", &port.to_string(), "--silent"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let anvil = Self {
            _process: Process(child),
            url: format!("http://localhost:{port}"),
        };
        eventually("anvil", || anvil.rpc("eth_chainId", json!([])).ok());
        for token in [USDC, USDT, UNKNOWN_TOKEN] {
            anvil.rpc("anvil_setCode", json!([token, MOCK_TOKEN_CODE])).unwrap();
        }
        anvil
            .rpc("anvil_setCode", json!([TWICE_TO_USDC, TWICE_TO_USDC_CODE]))
            .unwrap();
        anvil
    }

    fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        json_rpc(&self.url, method, params)
    }

    /// Sends a transaction from anvil's first account, which anvil mines at once.
    fn send(&self, transaction: Value) -> String {
        let mut transaction = transaction;
        transaction["from"] = json!(ANVIL_ACCOUNT);
        let hash = self.rpc("eth_sendTransaction", json!([transaction])).unwrap();
        hash.as_str().unwrap().to_string()
    }

    fn send_tokens(&self, token: &str, to: &str, amount: u64) -> String {
        self.send(json!({ "to": token, "data": transfer_data(to, amount) }))
    }

    fn mine(&self, blocks: u64) {
        self.rpc("anvil_mine", json!([format!("{blocks:#x}")])).unwrap();
    }

    /// anvil's finalized block trails its head by 64 blocks.
    fn finalize(&self) {
        self.mine(64);
    }

    fn eth_balance(&self, address: &str) -> u128 {
        parse_hex_u128(&self.rpc("eth_getBalance", json!([address, "latest"])).unwrap())
    }
}

fn parse_hex_u128(value: &Value) -> u128 {
    let hex = value.as_str().unwrap().strip_prefix("0x").unwrap();
    u128::from_str_radix(hex, 16).unwrap()
}

#[test]
fn only_controllers_configure_payments_and_unconfigured_payments_are_refused() {
    let ledger = Ledger::install(PocketIc::new());
    let alice = principal(1);
    let payments = ethereum_payments("https://example.com");

    let refused: SetPaymentConfigResult = ledger.call(alice, "set_payment_config", (payments.clone(),));
    assert!(matches!(refused, Err(Error::Unauthorized(_))));

    let address: DepositAddressResult = ledger.call(Principal::anonymous(), "deposit_address", ());
    assert!(matches!(address, Err(Error::Unauthorized(_))));
    let claim: PurchaseResult = ledger.call(Principal::anonymous(), "claim_deposits", (Vec::<String>::new(),));
    assert!(matches!(claim, Err(Error::Unauthorized(_))));
    assert_eq!(ledger.credits(Principal::anonymous()), None);
    let address: DepositAddressResult = ledger.call(alice, "deposit_address", ());
    assert!(matches!(address, Err(Error::NotAccepted(_))));
    let hash = format!("0x{}", "ab".repeat(32));
    assert_eq!(
        ledger.claim_seeing_no_outcall(alice, &[&hash]),
        Err(Error::NotAccepted("Ethereum payments are not configured".to_string()))
    );
    assert_eq!(ledger.credits(alice), None, "payments off do not create an account");
    ledger.open_at_zero(alice);
    assert_eq!(ledger.credits(alice), Some(Int::from(0)));
    assert_eq!(
        ledger.claim_seeing_no_outcall(alice, &[&hash]),
        Err(Error::NotAccepted("Ethereum payments are not configured".to_string()))
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(0)), "payments off do not debit");

    let mut bad_contract = payments.clone();
    if let Some(ethereum) = &mut bad_contract.ethereum {
        ethereum.usdc_contract = "USDC".to_string();
    }
    let refused: SetPaymentConfigResult = ledger.call(ledger.controller, "set_payment_config", (bad_contract,));
    assert!(matches!(refused, Err(Error::InvalidArgument(_))));

    ledger.configure(payments.clone());
    let stored =
        query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, ledger.controller, "payment_config", ())
            .unwrap()
            .0;
    assert_eq!(stored, Ok(payments));
    let refused = query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, alice, "payment_config", ())
        .unwrap()
        .0;
    assert!(matches!(refused, Err(Error::Unauthorized(_))));
}

/// The stored RPC URL may contain an API key. Only a controller's `payment_config` returns it.
/// Anonymous and other callers get `Unauthorized`. That error, a failed outcall, a trap, and the
/// canister logs do not contain the key. The outcall uses the stored URL.
#[test]
fn anonymous_payment_config_and_outcall_errors_hide_the_rpc_api_key() {
    let key = "k7Qm2pL9xR4vN8sT3wY6";
    let url = format!("https://eth-mainnet.g.alchemy.com/v2/{key}");
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    let alice = principal(1);
    let payments = ethereum_payments(&url);
    ledger.configure(payments.clone());

    let refused = |caller: Principal| match query_candid_as::<_, (PaymentConfigResult,)>(
        &ledger.pic,
        ledger.id,
        caller,
        "payment_config",
        (),
    ) {
        Ok((result,)) => {
            let text = format!("{result:?}");
            assert!(!text.contains(key), "{text}");
            assert!(matches!(result, Err(Error::Unauthorized(_))), "{text}");
        }
        Err(reject) => {
            let text = format!("{reject:?}");
            assert!(!text.contains(key), "a trap contains the API key: {text}");
            panic!("payment_config trapped: {text}");
        }
    };
    refused(Principal::anonymous());
    refused(alice);

    let visible =
        query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, ledger.controller, "payment_config", ())
            .unwrap()
            .0;
    assert_eq!(visible, Ok(payments));

    let tx = format!("0x{}", "ab".repeat(32));
    ledger.open_at_zero(alice);
    let message = ledger
        .pic
        .submit_call(ledger.id, alice, "claim_deposits", encode_args((vec![tx],)).unwrap())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut charged_before_outcall = false;
    let result = loop {
        if let Some(reply) = ledger.pic.ingress_status(message.clone()) {
            let bytes = match reply {
                Ok(bytes) => bytes,
                Err(reject) => {
                    let text = format!("{reject:?}");
                    assert!(!text.contains(key), "a trap contains the API key: {text}");
                    panic!("claim_deposits trapped: {text}");
                }
            };
            break decode_one::<PurchaseResult>(&bytes).unwrap();
        }
        let requests = ledger.pic.get_canister_http();
        if !charged_before_outcall && !requests.is_empty() {
            assert_eq!(
                ledger.credits(alice),
                Some(Int::from(-fee())),
                "the fee is stored before the HTTPS outcall"
            );
            charged_before_outcall = true;
        }
        for request in requests {
            assert_eq!(request.url, url, "the outcall uses the stored URL");
            ledger.pic.mock_canister_http_response(MockCanisterHttpResponse {
                subnet_id: request.subnet_id,
                request_id: request.request_id,
                response: CanisterHttpResponse::CanisterHttpReject(CanisterHttpReject {
                    reject_code: 2,
                    message: format!("Failed to directly connect to {}: timed out", request.url),
                }),
                additional_responses: Vec::new(),
            });
        }
        assert!(Instant::now() < deadline, "claim_deposits did not finish");
        ledger.pic.tick();
    };
    let Err(Error::PaymentFailed(message)) = &result else {
        panic!("the rejected outcall should fail the claim, got {result:?}");
    };
    assert!(!message.contains(key), "{message}");
    assert!(
        message.contains("eth-mainnet.g.alchemy.com"),
        "the error keeps the host: {message}"
    );
    assert!(!format!("{result:?}").contains(key));
    assert!(charged_before_outcall, "the rejected claim made an HTTPS outcall");
    assert_eq!(
        ledger.credits(alice),
        Some(Int::from(-fee())),
        "a failed outcall keeps the fee"
    );

    let logs = ledger
        .pic
        .fetch_canister_logs(ledger.id, ledger.controller)
        .unwrap_or_else(|reject| {
            let text = format!("{reject:?}");
            assert!(!text.contains(key), "a trap contains the API key: {text}");
            panic!("fetching logs trapped: {text}");
        });
    for record in logs {
        let text = String::from_utf8_lossy(&record.content);
        assert!(!text.contains(key), "a log contains the API key: {text}");
    }
}

#[test]
fn buying_with_usdc_and_usdt_on_an_anvil_devnet() {
    let (anvil, ledger) = ledger_on_devnet();
    let (alice, bob) = (principal(1), principal(2));
    let deposit = ledger.deposit_address(alice);
    assert!(deposit.starts_with("0x") && deposit.len() == 42, "{deposit}");
    assert_eq!(ledger.deposit_address(alice), deposit);
    let bobs_deposit = ledger.deposit_address(bob);
    assert_ne!(bobs_deposit, deposit);
    ledger.open_at_zero(alice);
    ledger.open_at_zero(bob);

    assert_eq!(
        ledger.claim_seeing_no_outcall(alice, &[]),
        Err(Error::NothingToClaim),
        "an empty list"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(0)));
    assert!(matches!(
        ledger.claim_seeing_no_outcall(alice, &["0x12"]),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.credits(alice), Some(Int::from(0)));
    let usdc_6 = anvil.send_tokens(USDC, &deposit, 6_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&usdc_6]),
        Err(Error::PurchaseTooSmall(Nat::from(6 * DOLLAR))),
        "$6 is below the $10 minimum"
    );
    assert_eq!(
        ledger.credits(alice),
        Some(Int::from(-fee())),
        "a refused claim credits nothing and keeps the pointless-claim fee"
    );

    let usdt = anvil.send_tokens(USDT, &deposit, 4_500_001);
    let eth = anvil.send(json!({ "to": deposit, "value": "0x2386f26fc10000" }));
    let unknown_token = anvil.send_tokens(UNKNOWN_TOKEN, &deposit, 50_000_000);
    let to_bob = anvil.send_tokens(USDC, &bobs_deposit, 30_000_000);
    anvil.finalize();
    let usdc_20 = anvil.send_tokens(USDC, &deposit, 20_000_000);
    let never_sent = format!("0x{}", "ab".repeat(32));
    assert_eq!(
        ledger.claim(bob, &[&usdc_6, &usdt]),
        Err(Error::NothingToClaim),
        "those transfers paid alice's address"
    );
    assert_eq!(ledger.credits(bob), Some(Int::from(-fee())));
    let alice_before = -fee();
    let mixed: u64 = 1_050_000_100;
    assert_eq!(ledger.credits(alice), Some(Int::from(alice_before)));
    ledger.pic.advance_time(Duration::from_secs(60));
    assert_eq!(
        ledger.claim(
            alice,
            &[
                &usdc_6,
                &usdt,
                &eth,
                &unknown_token,
                &to_bob,
                &usdc_20,
                &never_sent,
                &usdc_6
            ]
        ),
        purchase(mixed, alice_before + mixed as i64),
        "the refused $6 of USDC and $4.500001 of USDT, exact to the base unit, and nothing for ETH, \
         another token, bob's deposit, an unfinalized or unknown transaction, or a repeated hash. \
         Some hash credited, so this call's fee is not kept and is not taken out of the credit"
    );
    assert_eq!(
        ledger.claim(alice, &[&usdc_6, &usdt]),
        Err(Error::NothingToClaim),
        "each transfer is credited once"
    );
    let alice_after_repeat = alice_before + mixed as i64 - fee();
    assert_eq!(ledger.credits(alice), Some(Int::from(alice_after_repeat)));
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&usdc_20]),
        purchase(20 * DOLLAR, alice_after_repeat + 20 * DOLLAR as i64)
    );
    assert_eq!(
        ledger.claim(bob, &[&to_bob]),
        purchase(30 * DOLLAR, 30 * DOLLAR as i64 - fee())
    );

    let too_many: Vec<String> = (0..21_u32).map(|i| format!("0x{i:064x}")).collect();
    let too_many: Vec<&str> = too_many.iter().map(String::as_str).collect();
    assert!(
        matches!(
            ledger.claim_seeing_no_outcall(alice, &too_many),
            Err(Error::InvalidArgument(_))
        ),
        "a claim names at most 20 transactions"
    );

    let charge = |amount: u64| -> BalanceResult {
        ledger.call(
            ledger.teevm,
            "charge",
            (ChargeRequest {
                account: alice,
                amount: Nat::from(amount),
            },),
        )
    };
    let alice_before_charge = alice_after_repeat + 20 * DOLLAR as i64;
    assert!(alice_before_charge > 0);
    assert_eq!(ledger.credits(alice), Some(Int::from(alice_before_charge)));
    assert_eq!(charge(alice_before_charge as u64), Ok(Int::from(0)));
    assert!(matches!(charge(1), Err(Error::InvalidArgument(_))));
    assert_eq!(ledger.credits(alice), Some(Int::from(0)));
}

#[test]
fn a_transaction_with_two_transfers_is_credited_for_both_once() {
    let (anvil, ledger) = ledger_on_devnet();
    let alice = principal(1);
    let deposit = ledger.deposit_address(alice);
    ledger.open_at_zero(alice);
    let twice = anvil.send_tokens(TWICE_TO_USDC, &deposit, 5_000_000);
    anvil.finalize();
    let logs = anvil.rpc("eth_getTransactionReceipt", json!([twice])).unwrap()["logs"].clone();
    assert_eq!(logs.as_array().map(Vec::len), Some(2), "{logs}");

    let (credited, during) = ledger.claim_at_outcall(alice, &[&twice]);
    assert_eq!(during, Int::from(-fee()), "the fee is debited before the outcalls");
    assert_eq!(
        credited,
        purchase(10 * DOLLAR, 10 * DOLLAR as i64),
        "two $5 transfers in one transaction"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(10 * DOLLAR as i64)));

    let more = anvil.send_tokens(USDC, &deposit, 10_000_000);
    anvil.finalize();
    let bogus = format!("0x{}", "cd".repeat(32));
    let (partial, during) = ledger.claim_at_outcall(alice, &[&more, &bogus]);
    assert_eq!(during, Int::from(10 * DOLLAR as i64 - fee()));
    assert_eq!(
        partial,
        purchase(10 * DOLLAR, 20 * DOLLAR as i64),
        "one hash credits and one does not, so the fee is returned and not taken from the credit"
    );

    let (again, during) = ledger.claim_at_outcall(alice, &[&twice]);
    assert_eq!(again, Err(Error::NothingToClaim), "neither transfer is credited twice");
    assert_eq!(during, Int::from(20 * DOLLAR as i64 - fee()));
    assert_eq!(ledger.credits(alice), Some(during));
}

#[test]
fn a_transaction_that_added_nothing_can_be_claimed_once_the_config_is_corrected() {
    let (anvil, ledger) = ledger_on_devnet();
    let alice = principal(1);
    let mut wrong = ethereum_payments(&anvil.url);
    if let Some(ethereum) = &mut wrong.ethereum {
        ethereum.usdc_contract = UNKNOWN_TOKEN.to_string();
    }
    ledger.configure(wrong);
    let deposit = ledger.deposit_address(alice);
    ledger.open_at_zero(alice);
    let usdc = anvil.send_tokens(USDC, &deposit, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&usdc]),
        Err(Error::NothingToClaim),
        "the config names the wrong USDC contract"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(-fee())));

    ledger.configure(ethereum_payments(&anvil.url));
    ledger.pic.advance_time(Duration::from_secs(60));
    assert_eq!(
        ledger.claim(alice, &[&usdc]),
        purchase(10 * DOLLAR, 10 * DOLLAR as i64 - fee())
    );
}

/// Calldata of `transfer(to, amount)`.
fn transfer_data(to: &str, amount: u64) -> String {
    format!("0xa9059cbb{:0>64}{amount:064x}", to.trim_start_matches("0x"))
}

/// A ledger on a PocketIC with threshold ECDSA keys, taking payments on a fresh anvil devnet.
fn ledger_on_devnet() -> (Anvil, Ledger) {
    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(ethereum_payments(&anvil.url));
    (anvil, ledger)
}

/// The log topic that holds `address` as an indexed event argument.
fn address_topic(address: &str) -> String {
    format!("0x{:0>64}", address.trim_start_matches("0x").to_lowercase())
}

#[test]
fn only_controllers_withdraw_usdc_and_usdt_from_deposit_addresses() {
    let (anvil, ledger) = ledger_on_devnet();
    let (alice, bob) = (principal(1), principal(2));
    let deposit = ledger.deposit_address(alice);
    anvil.send_tokens(USDC, &deposit, 25_000_000);
    anvil.send_tokens(USDT, &deposit, 4_500_000);
    anvil.send(json!({ "to": deposit, "value": "0xde0b6b3a7640000" }));

    let request = |account, token, amount: u64, nonce| WithdrawRequest {
        account,
        token,
        amount: Nat::from(amount),
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(10_000_000_000_u64),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce,
    };
    let withdraw = |sender, request: WithdrawRequest| -> WithdrawResult {
        ledger.call_answering_outcalls(sender, "withdraw", (request,), None).0
    };

    assert!(matches!(
        withdraw(alice, request(alice, Stablecoin::Usdc, 25_000_000, 0)),
        Err(Error::Unauthorized(_))
    ));
    let usdc = withdraw(ledger.controller, request(alice, Stablecoin::Usdc, 25_000_000, 0)).unwrap();
    let usdt = withdraw(ledger.controller, request(alice, Stablecoin::Usdt, 4_500_000, 1)).unwrap();
    assert_eq!(usdc.from, deposit);
    assert_eq!(usdt.from, deposit);

    for (withdrawal, token, amount, nonce) in [(&usdc, USDC, 25_000_000_u64, 0_u64), (&usdt, USDT, 4_500_000, 1)] {
        let receipt = anvil
            .rpc("eth_getTransactionReceipt", json!([withdrawal.tx_hash]))
            .unwrap();
        assert_eq!(receipt["status"], "0x1", "{receipt}");
        assert_eq!(receipt["from"], deposit.to_lowercase());
        assert_eq!(receipt["to"], token);
        let log = &receipt["logs"][0];
        assert_eq!(log["address"], token);
        assert_eq!(log["topics"][1], address_topic(&deposit));
        assert_eq!(log["topics"][2], address_topic(TREASURY));
        assert_eq!(log["data"], format!("0x{amount:064x}"));
        let transaction = anvil
            .rpc("eth_getTransactionByHash", json!([withdrawal.tx_hash]))
            .unwrap();
        assert_eq!(transaction["type"], "0x2");
        assert_eq!(transaction["nonce"], format!("{nonce:#x}"));
    }

    assert!(matches!(
        withdraw(ledger.controller, request(alice, Stablecoin::Usdc, 25_000_000, 0)),
        Err(Error::PaymentFailed(reason)) if reason.contains("nonce 0")
    ));
    assert_eq!(
        anvil
            .rpc("eth_getTransactionCount", json!([deposit, "latest"]))
            .unwrap(),
        "0x2"
    );

    assert!(
        matches!(
            withdraw(ledger.controller, request(bob, Stablecoin::Usdc, 1, 0)),
            Err(Error::PaymentFailed(reason)) if reason.to_lowercase().contains("insufficient funds")
        ),
        "bob's deposit address has no ETH for gas"
    );

    let refused =
        |request: WithdrawRequest| matches!(withdraw(ledger.controller, request), Err(Error::InvalidArgument(_)));
    assert!(refused(request(alice, Stablecoin::Usdc, 0, 2)));
    assert!(refused(WithdrawRequest {
        to: "0x0000000000000000000000000000000000000000".to_string(),
        ..request(alice, Stablecoin::Usdc, 1, 2)
    }));
    assert!(refused(WithdrawRequest {
        to: "treasury".to_string(),
        ..request(alice, Stablecoin::Usdc, 1, 2)
    }));
    assert!(refused(WithdrawRequest {
        max_priority_fee_per_gas: Nat::from(20_000_000_000_u64),
        ..request(alice, Stablecoin::Usdc, 1, 2)
    }));
    assert!(refused(request(Principal::anonymous(), Stablecoin::Usdc, 1, 0)));
}

#[test]
fn a_new_account_can_self_serve_first_claim_without_a_controller_grant() {
    let (anvil, ledger) = ledger_on_devnet();
    let alice = principal(21);
    assert_eq!(ledger.credits(alice), None);
    let deposit = ledger.deposit_address(alice);
    assert_eq!(ledger.credits(alice), None);

    let too_many: Vec<String> = (0..21_u32).map(|i| format!("0x{i:064x}")).collect();
    let too_many: Vec<&str> = too_many.iter().map(String::as_str).collect();
    assert_eq!(ledger.claim_seeing_no_outcall(alice, &[]), Err(Error::NothingToClaim));
    assert!(matches!(
        ledger.claim_seeing_no_outcall(alice, &["0x12"]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.claim_seeing_no_outcall(alice, &too_many),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.credits(alice), None);

    let bogus = format!("0x{}", "cd".repeat(32));
    assert_eq!(ledger.claim(alice, &[&bogus]), Err(Error::NothingToClaim));
    assert_eq!(ledger.credits(alice), None);
    assert!(matches!(
        ledger.claim_seeing_no_outcall(alice, &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(alice), None);

    ledger.pic.advance_time(Duration::from_secs(60));
    let usdc_6 = anvil.send_tokens(USDC, &deposit, 6_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&usdc_6]),
        Err(Error::PurchaseTooSmall(Nat::from(6 * DOLLAR)))
    );
    assert_eq!(ledger.credits(alice), None);

    ledger.pic.advance_time(Duration::from_secs(60));
    let usdt_4_50 = anvil.send_tokens(USDT, &deposit, 4_500_000);
    anvil.finalize();
    let expected = 1_050_000_000u64;
    assert_eq!(
        ledger.claim(alice, &[&usdc_6, &usdt_4_50]),
        purchase(expected, expected as i64)
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(expected)));

    let own_balance = query_candid_as::<_, (BalanceResult,)>(&ledger.pic, ledger.id, alice, "balance_of", (alice,))
        .unwrap()
        .0;
    assert_eq!(own_balance, Ok(Int::from(expected)));

    let charged: BalanceResult = ledger.call(
        ledger.teevm,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(charged, Ok(Int::from(expected - DOLLAR)));

    assert_eq!(ledger.claim(alice, &[&bogus]), Err(Error::NothingToClaim));
    assert_eq!(
        ledger.credits(alice),
        Some(Int::from((expected - DOLLAR) as i64 - fee()))
    );
}

#[test]
fn new_account_claim_rate_limit_blocks_throwaway_spam_and_survives_upgrade() {
    let (anvil, ledger) = ledger_on_devnet();
    let prepaid = principal(30);
    let granted: BalanceResult = ledger.call(
        ledger.controller,
        "grant",
        (GrantRequest {
            account: prepaid,
            amount: Nat::from(POINTLESS_CLAIM_FEE),
        },),
    );
    assert_eq!(granted, Ok(Int::from(POINTLESS_CLAIM_FEE)));
    let broke = principal(31);
    ledger.open_at_zero(broke);
    let bogus = format!("0x{}", "ef".repeat(32));

    let noisy = principal(99);
    assert_eq!(ledger.claim(noisy, &[&bogus]), Err(Error::NothingToClaim));
    assert!(matches!(
        ledger.claim_seeing_no_outcall(noisy, &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(noisy), None);

    for tag in 100u8..109 {
        let throwaway = principal(tag);
        assert_eq!(ledger.claim(throwaway, &[&bogus]), Err(Error::NothingToClaim));
        assert_eq!(ledger.credits(throwaway), None);
    }

    let blocked = principal(110);
    assert!(matches!(
        ledger.claim_seeing_no_outcall(blocked, &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(blocked), None);

    assert!(matches!(
        ledger.claim_seeing_no_outcall(broke, &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(broke), Some(Int::from(0)));

    assert_eq!(ledger.claim(prepaid, &[&bogus]), Err(Error::NothingToClaim));
    assert_eq!(ledger.credits(prepaid), Some(Int::from(0)));
    assert!(matches!(
        ledger.claim_seeing_no_outcall(prepaid, &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(prepaid), Some(Int::from(0)));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    let after_upgrade = principal(111);
    assert!(matches!(
        ledger.claim_seeing_no_outcall(after_upgrade, &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(after_upgrade), None);

    ledger.pic.advance_time(Duration::from_secs(60));
    let deposit_111 = ledger.deposit_address(after_upgrade);
    let tx_111 = anvil.send_tokens(USDC, &deposit_111, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(after_upgrade, &[&tx_111]),
        purchase(10 * DOLLAR, 10 * DOLLAR as i64)
    );
    assert_eq!(ledger.credits(after_upgrade), Some(Int::from(10 * DOLLAR)));

    let next_user = principal(112);
    let deposit_112 = ledger.deposit_address(next_user);
    let tx_112 = anvil.send_tokens(USDC, &deposit_112, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(next_user, &[&tx_112]),
        purchase(10 * DOLLAR, 10 * DOLLAR as i64)
    );
    assert_eq!(ledger.credits(next_user), Some(Int::from(10 * DOLLAR)));
}

#[test]
fn an_upgrade_from_8719e40_preserves_balances_and_enables_self_serve_claims() {
    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install_wasm(pic, ledger_base_wasm());
    let alice = principal(40);
    let granted: BalanceResult = ledger.call(
        ledger.controller,
        "grant",
        (GrantRequest {
            account: alice,
            amount: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(granted, Ok(Int::from(DOLLAR)));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();
    ledger.configure(ethereum_payments(&anvil.url));

    assert_eq!(ledger.credits(alice), Some(Int::from(DOLLAR)));
    let bob = principal(41);
    assert_eq!(ledger.credits(bob), None);
    let deposit = ledger.deposit_address(bob);
    let tx = anvil.send_tokens(USDC, &deposit, 10_000_000);
    anvil.finalize();
    assert_eq!(ledger.claim(bob, &[&tx]), purchase(10 * DOLLAR, 10 * DOLLAR as i64));
    assert_eq!(ledger.credits(bob), Some(Int::from(10 * DOLLAR)));
}

#[test]
fn an_upgrade_from_f6c57a6_preserves_all_stable_memories_and_enables_self_serve_claims() {
    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install_wasm(pic, ledger_f6c57a6_wasm());
    let config = ethereum_payments(&anvil.url);
    ledger.configure(config.clone());

    let alice = principal(50);
    let bob = principal(51);
    let carol = principal(52);
    let signer = ledger.pic.create_canister();

    let authorized: ChargerSetResult = ledger.call(ledger.controller, "authorize_charger", (signer,));
    assert_eq!(authorized, Ok(()));
    let granted_alice: BalanceResult = ledger.call(
        ledger.controller,
        "grant",
        (GrantRequest {
            account: alice,
            amount: Nat::from(5 * DOLLAR),
        },),
    );
    assert_eq!(granted_alice, Ok(Int::from(5 * DOLLAR)));
    let granted_bob: BalanceResult = ledger.call(
        ledger.controller,
        "grant",
        (GrantRequest {
            account: bob,
            amount: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(granted_bob, Ok(Int::from(DOLLAR)));

    let alice_deposit = ledger.deposit_address(alice);
    let alice_tx = anvil.send_tokens(USDC, &alice_deposit, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&alice_tx]),
        purchase(10 * DOLLAR, 15 * DOLLAR as i64)
    );

    let charged_signer: BalanceResult = ledger.call(
        signer,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(2 * DOLLAR),
        },),
    );
    assert_eq!(charged_signer, Ok(Int::from(13 * DOLLAR)));
    let charged_teevm: BalanceResult = ledger.call(
        ledger.teevm,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(charged_teevm, Ok(Int::from(12 * DOLLAR)));

    let carol_deposit = ledger.deposit_address(carol);
    let carol_tx = anvil.send_tokens(USDC, &carol_deposit, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim_seeing_no_outcall(carol, &[&carol_tx]),
        Err(Error::NoAccount)
    );
    assert_eq!(ledger.credits(carol), None);

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    let stored_config =
        query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, ledger.controller, "payment_config", ())
            .unwrap()
            .0;
    assert_eq!(stored_config, Ok(config));
    assert_eq!(ledger.credits(alice), Some(Int::from(12 * DOLLAR)));
    assert_eq!(ledger.credits(bob), Some(Int::from(DOLLAR)));

    assert_eq!(ledger.claim(alice, &[&alice_tx]), Err(Error::NothingToClaim));
    assert_eq!(ledger.credits(alice), Some(Int::from(12 * DOLLAR as i64 - fee())));

    let settled_signer: BalanceResult = ledger.call(
        signer,
        "settle",
        (SettleRequest {
            account: alice,
            reserved: Nat::from(2 * DOLLAR),
            used: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(settled_signer, Ok(Int::from(13 * DOLLAR as i64 - fee())));
    let settled_teevm: BalanceResult = ledger.call(
        ledger.teevm,
        "settle",
        (SettleRequest {
            account: alice,
            reserved: Nat::from(DOLLAR),
            used: Nat::from(0u64),
        },),
    );
    assert_eq!(settled_teevm, Ok(Int::from(14 * DOLLAR as i64 - fee())));

    let post_upgrade_charge: BalanceResult = ledger.call(
        signer,
        "charge",
        (ChargeRequest {
            account: bob,
            amount: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(post_upgrade_charge, Ok(Int::from(0)));

    assert_eq!(
        ledger.claim(carol, &[&carol_tx]),
        purchase(10 * DOLLAR, 10 * DOLLAR as i64)
    );
    assert_eq!(ledger.credits(carol), Some(Int::from(10 * DOLLAR)));

    let dave = principal(53);
    let bogus = format!("0x{}", "de".repeat(32));
    assert_eq!(ledger.claim(dave, &[&bogus]), Err(Error::NothingToClaim));
    assert!(matches!(
        ledger.claim_seeing_no_outcall(dave, &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(dave), None);
}

#[test]
fn a_broke_self_opened_account_is_rate_limited_and_can_recover_with_a_real_deposit() {
    let (anvil, ledger) = ledger_on_devnet();
    let alice = principal(60);
    let deposit = ledger.deposit_address(alice);

    let first_tx = anvil.send_tokens(USDC, &deposit, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&first_tx]),
        purchase(10 * DOLLAR, 10 * DOLLAR as i64)
    );

    let spent: BalanceResult = ledger.call(
        ledger.teevm,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(10 * DOLLAR),
        },),
    );
    assert_eq!(spent, Ok(Int::from(0)));

    let bogus = format!("0x{}", "fa".repeat(32));
    assert_eq!(ledger.claim(alice, &[&bogus]), Err(Error::NothingToClaim));
    assert_eq!(ledger.credits(alice), Some(Int::from(-fee())));

    assert!(matches!(
        ledger.claim_seeing_no_outcall(alice, &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(
        ledger.credits(alice),
        Some(Int::from(-fee())),
        "a broke self-opened account cannot spam unpaid outcalls past the per-principal cooldown"
    );

    ledger.pic.advance_time(Duration::from_secs(60));
    let recovery_tx = anvil.send_tokens(USDC, &deposit, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&recovery_tx]),
        purchase(10 * DOLLAR, 10 * DOLLAR as i64 - fee())
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(10 * DOLLAR as i64 - fee())));

    assert_eq!(ledger.claim(alice, &[&bogus]), Err(Error::NothingToClaim));
    assert_eq!(
        ledger.claim(alice, &[&bogus]),
        Err(Error::NothingToClaim),
        "once prepaid again, repeated claims pay POINTLESS_CLAIM_FEE without hitting the unpaid-claim cooldown"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(10 * DOLLAR as i64 - 3 * fee())));
}

#[test]
fn controllers_sweep_leftover_eth_after_erc20_withdraw() {
    let (anvil, ledger) = ledger_on_devnet();
    let (alice, bob) = (principal(1), principal(2));
    let deposit = ledger.deposit_address(alice);
    anvil.send_tokens(USDC, &deposit, 25_000_000);
    anvil.send(json!({ "to": deposit, "value": "0xde0b6b3a7640000" }));

    let withdraw_request = WithdrawRequest {
        account: alice,
        token: Stablecoin::Usdc,
        amount: Nat::from(25_000_000_u64),
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(10_000_000_000_u64),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 0,
    };
    let usdc: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw", (withdraw_request,), None)
        .0;
    let usdc = usdc.unwrap();
    assert_eq!(usdc.from, deposit);

    let max_fee = 10_000_000_000_u128;
    let max_priority = 1_000_000_000_u128;
    let sweep_request = |nonce| WithdrawEthRequest {
        account: alice,
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(max_fee),
        max_priority_fee_per_gas: Nat::from(max_priority),
        nonce,
    };

    for non_controller in [alice, bob, Principal::anonymous(), ledger.teevm] {
        let refused: WithdrawResult =
            ledger.call_seeing_no_outcall(non_controller, "withdraw_eth", (sweep_request(1),));
        assert!(matches!(refused, Err(Error::Unauthorized(_))), "{non_controller}");
    }

    let deposit_before = anvil.eth_balance(&deposit);
    let treasury_before = anvil.eth_balance(TREASURY);
    let max_gas_cost = 21_000 * max_fee;
    assert!(deposit_before > max_gas_cost);

    let swept: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw_eth", (sweep_request(1),), None)
        .0;
    let swept = swept.unwrap();
    assert_eq!(swept.from, deposit);

    let receipt = anvil.rpc("eth_getTransactionReceipt", json!([swept.tx_hash])).unwrap();
    assert_eq!(receipt["status"], "0x1", "{receipt}");
    assert_eq!(receipt["from"], deposit.to_lowercase());
    assert_eq!(receipt["to"], TREASURY.to_lowercase());
    assert_eq!(receipt["gasUsed"], "0x5208");
    assert_eq!(receipt["logs"].as_array().map(Vec::len), Some(0));

    let transaction = anvil.rpc("eth_getTransactionByHash", json!([swept.tx_hash])).unwrap();
    let expected_value = deposit_before - max_gas_cost;
    assert_eq!(transaction["type"], "0x2");
    assert_eq!(transaction["nonce"], "0x1");
    assert_eq!(transaction["gas"], "0x5208");
    assert_eq!(transaction["input"], "0x");
    assert_eq!(parse_hex_u128(&transaction["value"]), expected_value);

    let effective_gas_price = parse_hex_u128(&receipt["effectiveGasPrice"]);
    assert_eq!(anvil.eth_balance(TREASURY), treasury_before + expected_value);
    assert_eq!(
        anvil.eth_balance(&deposit),
        deposit_before - expected_value - 21_000 * effective_gas_price
    );
    assert!(anvil.eth_balance(&deposit) <= max_gas_cost);

    let second: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw_eth", (sweep_request(2),), None)
        .0;
    assert!(matches!(second, Err(Error::PaymentFailed(_))), "{second:?}");
    assert_eq!(
        anvil
            .rpc("eth_getTransactionCount", json!([deposit, "latest"]))
            .unwrap(),
        "0x2"
    );
}

#[test]
fn withdraw_eth_rejects_insufficient_balance_and_invalid_arguments() {
    let (anvil, ledger) = ledger_on_devnet();
    let max_fee = 10_000_000_000_u128;
    let max_priority = 1_000_000_000_u128;
    let max_gas_cost = 21_000 * max_fee;

    let request = |account, nonce| WithdrawEthRequest {
        account,
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(max_fee),
        max_priority_fee_per_gas: Nat::from(max_priority),
        nonce,
    };
    let sweep = |req: WithdrawEthRequest| -> WithdrawResult {
        ledger
            .call_answering_outcalls(ledger.controller, "withdraw_eth", (req,), None)
            .0
    };

    let empty = principal(10);
    let empty_addr = ledger.deposit_address(empty);
    assert!(matches!(sweep(request(empty, 0)), Err(Error::PaymentFailed(_))));
    assert_eq!(
        anvil
            .rpc("eth_getTransactionCount", json!([empty_addr, "latest"]))
            .unwrap(),
        "0x0"
    );

    let short = principal(11);
    let short_addr = ledger.deposit_address(short);
    anvil.send(json!({ "to": short_addr, "value": format!("{:#x}", max_gas_cost - 1) }));
    assert!(matches!(sweep(request(short, 0)), Err(Error::PaymentFailed(_))));
    assert_eq!(
        anvil
            .rpc("eth_getTransactionCount", json!([short_addr, "latest"]))
            .unwrap(),
        "0x0"
    );

    let exact = principal(12);
    let exact_addr = ledger.deposit_address(exact);
    anvil.send(json!({ "to": exact_addr, "value": format!("{max_gas_cost:#x}") }));
    assert!(matches!(sweep(request(exact, 0)), Err(Error::PaymentFailed(_))));
    assert_eq!(
        anvil
            .rpc("eth_getTransactionCount", json!([exact_addr, "latest"]))
            .unwrap(),
        "0x0"
    );

    let one_wei = principal(13);
    let one_wei_addr = ledger.deposit_address(one_wei);
    anvil.send(json!({ "to": one_wei_addr, "value": format!("{:#x}", max_gas_cost + 1) }));
    let treasury_before = anvil.eth_balance(TREASURY);
    let swept = sweep(request(one_wei, 0)).unwrap();
    assert_eq!(swept.from, one_wei_addr);
    let receipt = anvil.rpc("eth_getTransactionReceipt", json!([swept.tx_hash])).unwrap();
    assert_eq!(receipt["status"], "0x1", "{receipt}");
    let transaction = anvil.rpc("eth_getTransactionByHash", json!([swept.tx_hash])).unwrap();
    assert_eq!(parse_hex_u128(&transaction["value"]), 1);
    assert_eq!(anvil.eth_balance(TREASURY), treasury_before + 1);
    assert_eq!(
        anvil
            .rpc("eth_getTransactionCount", json!([one_wei_addr, "latest"]))
            .unwrap(),
        "0x1"
    );

    let refused = |req: WithdrawEthRequest| {
        let result: WithdrawResult = ledger.call_seeing_no_outcall(ledger.controller, "withdraw_eth", (req,));
        matches!(result, Err(Error::InvalidArgument(_)))
    };
    assert!(refused(WithdrawEthRequest {
        to: "0x0000000000000000000000000000000000000000".to_string(),
        ..request(empty, 0)
    }));
    assert!(refused(WithdrawEthRequest {
        to: "treasury".to_string(),
        ..request(empty, 0)
    }));
    assert!(refused(WithdrawEthRequest {
        to: "0x1234".to_string(),
        ..request(empty, 0)
    }));
    assert!(refused(request(Principal::anonymous(), 0)));
    assert!(refused(WithdrawEthRequest {
        max_fee_per_gas: Nat::from(0_u64),
        max_priority_fee_per_gas: Nat::from(0_u64),
        ..request(empty, 0)
    }));
    assert!(refused(WithdrawEthRequest {
        max_priority_fee_per_gas: Nat::from(20_000_000_000_u64),
        ..request(empty, 0)
    }));
    assert!(refused(WithdrawEthRequest {
        max_fee_per_gas: Nat::from(u128::MAX),
        max_priority_fee_per_gas: Nat::from(1_u64),
        ..request(empty, 0)
    }));

    ledger.configure(PaymentConfig { ethereum: None });
    let not_accepted: WithdrawResult =
        ledger.call_seeing_no_outcall(ledger.controller, "withdraw_eth", (request(empty, 0),));
    assert!(matches!(not_accepted, Err(Error::NotAccepted(_))));
}

#[test]
fn withdraw_eth_rejects_contract_recipient_without_spending_eth() {
    let (anvil, ledger) = ledger_on_devnet();
    let alice = principal(14);
    let deposit = ledger.deposit_address(alice);
    anvil.send(json!({ "to": deposit, "value": "0xde0b6b3a7640000" }));
    let contract_wallet = "0x1000000000000000000000000000000000000005";
    anvil
        .rpc("anvil_setCode", json!([contract_wallet, "0x600080fd"]))
        .unwrap();

    let balance_before = anvil.eth_balance(&deposit);
    let max_fee = 10_000_000_000_u128;
    let request = |to: &str| WithdrawEthRequest {
        account: alice,
        to: to.to_string(),
        max_fee_per_gas: Nat::from(max_fee),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 0,
    };

    for recipient in [contract_wallet, USDC] {
        let refused: WithdrawResult = ledger
            .call_answering_outcalls(ledger.controller, "withdraw_eth", (request(recipient),), None)
            .0;
        assert!(matches!(refused, Err(Error::InvalidArgument(_))), "{refused:?}");
        assert_eq!(anvil.eth_balance(&deposit), balance_before);
        assert_eq!(
            anvil
                .rpc("eth_getTransactionCount", json!([deposit, "latest"]))
                .unwrap(),
            "0x0"
        );
    }

    let treasury_before = anvil.eth_balance(TREASURY);
    let swept: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw_eth", (request(TREASURY),), None)
        .0;
    let swept = swept.unwrap();
    assert_eq!(swept.from, deposit);
    let receipt = anvil.rpc("eth_getTransactionReceipt", json!([swept.tx_hash])).unwrap();
    assert_eq!(receipt["status"], "0x1", "{receipt}");
    assert_eq!(
        anvil.eth_balance(TREASURY),
        treasury_before + balance_before - 21_000 * max_fee
    );
}

#[test]
fn withdraw_eth_outcall_errors_hide_the_rpc_api_key() {
    let key = "k7Qm2pL9xR4vN8sT3wY6";
    let url = format!("https://eth-mainnet.g.alchemy.com/v2/{key}");
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(ethereum_payments(&url));

    let request = WithdrawEthRequest {
        account: principal(1),
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(10_000_000_000_u64),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 0,
    };
    let message = ledger
        .pic
        .submit_call(
            ledger.id,
            ledger.controller,
            "withdraw_eth",
            encode_args((request,)).unwrap(),
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let result = loop {
        if let Some(reply) = ledger.pic.ingress_status(message.clone()) {
            let bytes = reply.unwrap();
            break decode_one::<WithdrawResult>(&bytes).unwrap();
        }
        for http in ledger.pic.get_canister_http() {
            assert_eq!(http.url, url);
            let body: Value = serde_json::from_slice(&http.body).unwrap();
            let response = match body["method"].as_str() {
                Some("eth_chainId") => CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
                    status: 200,
                    headers: Vec::new(),
                    body: br#"{"jsonrpc":"2.0","id":1,"result":"0x7a69"}"#.to_vec(),
                }),
                Some("eth_getCode") => CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
                    status: 200,
                    headers: Vec::new(),
                    body: br#"{"jsonrpc":"2.0","id":1,"result":"0x"}"#.to_vec(),
                }),
                Some("eth_getBalance") => CanisterHttpResponse::CanisterHttpReject(CanisterHttpReject {
                    reject_code: 2,
                    message: format!("Failed to directly connect to {}: timed out", http.url),
                }),
                other => panic!("unexpected RPC method: {other:?}"),
            };
            ledger.pic.mock_canister_http_response(MockCanisterHttpResponse {
                subnet_id: http.subnet_id,
                request_id: http.request_id,
                response,
                additional_responses: Vec::new(),
            });
        }
        assert!(Instant::now() < deadline, "withdraw_eth did not finish");
        ledger.pic.tick();
    };
    let Err(Error::PaymentFailed(message)) = &result else {
        panic!("expected PaymentFailed, got {result:?}");
    };
    assert!(!message.contains(key), "{message}");
    assert!(message.contains("eth-mainnet.g.alchemy.com"), "{message}");

    let logs = ledger.pic.fetch_canister_logs(ledger.id, ledger.controller).unwrap();
    for record in logs {
        let text = String::from_utf8_lossy(&record.content);
        assert!(!text.contains(key), "a log contains the API key: {text}");
    }
}

#[test]
fn upgrade_from_8719e40_preserves_state_and_enables_eth_sweep() {
    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install_wasm(pic, ledger_base_wasm());
    let config = ethereum_payments(&anvil.url);
    ledger.configure(config.clone());

    let alice = principal(1);
    let granted: BalanceResult = ledger.call(
        ledger.controller,
        "grant",
        (GrantRequest {
            account: alice,
            amount: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(granted, Ok(Int::from(DOLLAR)));

    let deposit = ledger.deposit_address(alice);
    anvil.send_tokens(USDC, &deposit, 15_000_000);
    anvil.send_tokens(USDT, &deposit, 5_000_000);
    anvil.send(json!({ "to": deposit, "value": "0xde0b6b3a7640000" }));

    let withdraw_request = WithdrawRequest {
        account: alice,
        token: Stablecoin::Usdc,
        amount: Nat::from(15_000_000_u64),
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(10_000_000_000_u64),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 0,
    };
    let pre_upgrade: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw", (withdraw_request,), None)
        .0;
    assert_eq!(pre_upgrade.unwrap().from, deposit);

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert_eq!(ledger.credits(alice), Some(Int::from(DOLLAR)));
    let stored =
        query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, ledger.controller, "payment_config", ())
            .unwrap()
            .0;
    assert_eq!(stored, Ok(config));
    assert_eq!(ledger.deposit_address(alice), deposit);

    let post_upgrade_usdt = WithdrawRequest {
        account: alice,
        token: Stablecoin::Usdt,
        amount: Nat::from(5_000_000_u64),
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(10_000_000_000_u64),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 1,
    };
    let usdt: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw", (post_upgrade_usdt,), None)
        .0;
    assert_eq!(usdt.unwrap().from, deposit);

    let max_fee = 10_000_000_000_u128;
    let deposit_before = anvil.eth_balance(&deposit);
    let treasury_before = anvil.eth_balance(TREASURY);
    let sweep_request = WithdrawEthRequest {
        account: alice,
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(max_fee),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 2,
    };
    let refused: WithdrawResult = ledger.call_seeing_no_outcall(alice, "withdraw_eth", (sweep_request.clone(),));
    assert!(matches!(refused, Err(Error::Unauthorized(_))));

    let swept: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw_eth", (sweep_request,), None)
        .0;
    let swept = swept.unwrap();
    assert_eq!(swept.from, deposit);
    let receipt = anvil.rpc("eth_getTransactionReceipt", json!([swept.tx_hash])).unwrap();
    assert_eq!(receipt["status"], "0x1", "{receipt}");
    assert_eq!(
        anvil.eth_balance(TREASURY),
        treasury_before + deposit_before - 21_000 * max_fee
    );

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();
    assert_eq!(ledger.credits(alice), Some(Int::from(DOLLAR)));
}

#[test]
fn upgrade_from_f6c57a6_preserves_state_and_enables_eth_sweep() {
    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install_wasm(pic, ledger_f6c57a6_wasm());
    let config = ethereum_payments(&anvil.url);
    ledger.configure(config.clone());

    let alice = principal(1);
    let granted: BalanceResult = ledger.call(
        ledger.controller,
        "grant",
        (GrantRequest {
            account: alice,
            amount: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(granted, Ok(Int::from(DOLLAR)));

    let deposit = ledger.deposit_address(alice);
    let usdc_tx = anvil.send_tokens(USDC, &deposit, 15_000_000);
    anvil.send(json!({ "to": deposit, "value": "0xde0b6b3a7640000" }));
    anvil.finalize();

    assert_eq!(
        ledger.claim(alice, &[&usdc_tx]),
        purchase(15 * DOLLAR, 16 * DOLLAR as i64)
    );

    let signer = ledger.pic.create_canister();
    let revoked_signer = ledger.pic.create_canister();
    let auth: ChargerSetResult = ledger.call(ledger.controller, "authorize_charger", (signer,));
    assert_eq!(auth, Ok(()));
    let auth_revoked: ChargerSetResult = ledger.call(ledger.controller, "authorize_charger", (revoked_signer,));
    assert_eq!(auth_revoked, Ok(()));

    let charged: BalanceResult = ledger.call(
        signer,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(2 * DOLLAR),
        },),
    );
    assert_eq!(charged, Ok(Int::from(14 * DOLLAR)));
    let charged: BalanceResult = ledger.call(
        ledger.teevm,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(3 * DOLLAR),
        },),
    );
    assert_eq!(charged, Ok(Int::from(11 * DOLLAR)));
    let charged: BalanceResult = ledger.call(
        revoked_signer,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(DOLLAR),
        },),
    );
    assert_eq!(charged, Ok(Int::from(10 * DOLLAR)));
    let revoked: ChargerSetResult = ledger.call(ledger.controller, "revoke_charger", (revoked_signer,));
    assert_eq!(revoked, Ok(()));

    let withdraw_request = WithdrawRequest {
        account: alice,
        token: Stablecoin::Usdc,
        amount: Nat::from(15_000_000_u64),
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(10_000_000_000_u64),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 0,
    };
    let pre_upgrade: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw", (withdraw_request,), None)
        .0;
    assert_eq!(pre_upgrade.unwrap().from, deposit);

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert_eq!(ledger.credits(alice), Some(Int::from(10 * DOLLAR)));
    let stored =
        query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, ledger.controller, "payment_config", ())
            .unwrap()
            .0;
    assert_eq!(stored, Ok(config));
    assert_eq!(ledger.deposit_address(alice), deposit);

    assert_eq!(
        ledger.claim(alice, &[&usdc_tx]),
        Err(Error::NothingToClaim),
        "credited deposits survive the upgrade"
    );
    let balance = 10 * DOLLAR as i64 - fee();
    assert_eq!(ledger.credits(alice), Some(Int::from(balance)));

    let charged: BalanceResult = ledger.call(
        signer,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(DOLLAR),
        },),
    );
    let balance = balance - DOLLAR as i64;
    assert_eq!(charged, Ok(Int::from(balance)));

    let over_settle: BalanceResult = ledger.call(
        signer,
        "settle",
        (SettleRequest {
            account: alice,
            reserved: Nat::from(3 * DOLLAR + 1),
            used: Nat::from(0_u64),
        },),
    );
    assert!(matches!(over_settle, Err(Error::InvalidArgument(_))));

    let settled: BalanceResult = ledger.call(
        signer,
        "settle",
        (SettleRequest {
            account: alice,
            reserved: Nat::from(3 * DOLLAR),
            used: Nat::from(DOLLAR),
        },),
    );
    let balance = balance + 2 * DOLLAR as i64;
    assert_eq!(settled, Ok(Int::from(balance)));

    let settled: BalanceResult = ledger.call(
        ledger.teevm,
        "settle",
        (SettleRequest {
            account: alice,
            reserved: Nat::from(3 * DOLLAR),
            used: Nat::from(2 * DOLLAR),
        },),
    );
    let balance = balance + DOLLAR as i64;
    assert_eq!(settled, Ok(Int::from(balance)));

    let blocked: BalanceResult = ledger.call(
        revoked_signer,
        "charge",
        (ChargeRequest {
            account: alice,
            amount: Nat::from(1_u64),
        },),
    );
    assert!(matches!(blocked, Err(Error::Unauthorized(_))));

    let settled: BalanceResult = ledger.call(
        revoked_signer,
        "settle",
        (SettleRequest {
            account: alice,
            reserved: Nat::from(DOLLAR),
            used: Nat::from(DOLLAR / 2),
        },),
    );
    let balance = balance + (DOLLAR / 2) as i64;
    assert_eq!(settled, Ok(Int::from(balance)));

    let exhausted: BalanceResult = ledger.call(
        revoked_signer,
        "settle",
        (SettleRequest {
            account: alice,
            reserved: Nat::from(1_u64),
            used: Nat::from(0_u64),
        },),
    );
    assert!(matches!(exhausted, Err(Error::Unauthorized(_))));

    let max_fee = 10_000_000_000_u128;
    let deposit_before = anvil.eth_balance(&deposit);
    let treasury_before = anvil.eth_balance(TREASURY);
    let sweep_request = WithdrawEthRequest {
        account: alice,
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(max_fee),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 1,
    };
    let refused: WithdrawResult = ledger.call_seeing_no_outcall(alice, "withdraw_eth", (sweep_request.clone(),));
    assert!(matches!(refused, Err(Error::Unauthorized(_))));

    let swept: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw_eth", (sweep_request,), None)
        .0;
    let swept = swept.unwrap();
    assert_eq!(swept.from, deposit);

    let receipt = anvil.rpc("eth_getTransactionReceipt", json!([swept.tx_hash])).unwrap();
    assert_eq!(receipt["status"], "0x1", "{receipt}");
    assert_eq!(receipt["from"], deposit.to_lowercase());
    assert_eq!(receipt["to"], TREASURY.to_lowercase());
    assert_eq!(receipt["gasUsed"], "0x5208");

    let expected_value = deposit_before - 21_000 * max_fee;
    let transaction = anvil.rpc("eth_getTransactionByHash", json!([swept.tx_hash])).unwrap();
    assert_eq!(transaction["type"], "0x2");
    assert_eq!(transaction["nonce"], "0x1");
    assert_eq!(transaction["input"], "0x");
    assert_eq!(parse_hex_u128(&transaction["value"]), expected_value);
    assert_eq!(anvil.eth_balance(TREASURY), treasury_before + expected_value);

    let second: WithdrawResult = ledger
        .call_answering_outcalls(
            ledger.controller,
            "withdraw_eth",
            (WithdrawEthRequest {
                account: alice,
                to: TREASURY.to_string(),
                max_fee_per_gas: Nat::from(max_fee),
                max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
                nonce: 2,
            },),
            None,
        )
        .0;
    assert!(matches!(second, Err(Error::PaymentFailed(_))));
}
