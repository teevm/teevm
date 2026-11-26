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

use candid::{
    CandidType, Deserialize, Int, Nat, Principal, decode_one, encode_args, encode_one, utils::ArgumentEncoder,
};
use common::{ledger_wasm, principal};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder,
    common::rest::{CanisterHttpReply, CanisterHttpResponse, MockCanisterHttpResponse},
    query_candid, query_candid_as, update_candid_as,
};
use serde_json::{Value, json};
use teevm_ledger_api::{
    BalanceResult, ChargeRequest, ClaimDepositRequest, DOLLAR, DepositAddressResult, Error, EthereumPayments,
    PaymentConfig, Purchase, PurchaseResult, SetPaymentConfigResult, Stablecoin, TEEVM_ID_VAR, WithdrawRequest,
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

fn purchase(credited: u64, balance: u64) -> PurchaseResult {
    Ok(Purchase {
        credited: Nat::from(credited),
        balance: Int::from(balance),
    })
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
        pic.install_canister(id, ledger_wasm(), encode_args(()).unwrap(), Some(controller));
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

    fn credits(&self, account: Principal) -> Option<Int> {
        query_candid::<_, (Option<Int>,)>(&self.pic, self.id, "balance_of", (account,))
            .unwrap()
            .0
    }

    /// Makes an update call and answers each HTTPS outcall it makes by forwarding the request to
    /// the URL it names, which is the local anvil node.
    fn call_answering_outcalls<R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        sender: Principal,
        method: &str,
        arg: impl CandidType,
    ) -> R {
        let message = self
            .pic
            .submit_call(self.id, sender, method, encode_one(arg).unwrap())
            .unwrap();
        let client = reqwest::blocking::Client::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(reply) = self.pic.ingress_status(message.clone()) {
                return decode_one(&reply.unwrap()).unwrap();
            }
            for request in self.pic.get_canister_http() {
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
        let data = format!("0xa9059cbb{:0>64}{amount:064x}", to.trim_start_matches("0x"));
        self.send(json!({ "to": token, "data": data }))
    }

    /// anvil's finalized block trails its head by 64 blocks.
    fn finalize(&self) {
        self.rpc("anvil_mine", json!(["0x40"])).unwrap();
    }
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
    let address: DepositAddressResult = ledger.call(alice, "deposit_address", ());
    assert!(matches!(address, Err(Error::NotAccepted(_))));
    let claim: PurchaseResult = ledger.call(
        alice,
        "claim_deposit",
        (ClaimDepositRequest {
            tx_hash: format!("0x{}", "ab".repeat(32)),
        },),
    );
    assert!(matches!(claim, Err(Error::NotAccepted(_))));

    let mut bad_contract = payments.clone();
    if let Some(ethereum) = &mut bad_contract.ethereum {
        ethereum.usdc_contract = "USDC".to_string();
    }
    let refused: SetPaymentConfigResult = ledger.call(ledger.controller, "set_payment_config", (bad_contract,));
    assert!(matches!(refused, Err(Error::InvalidArgument(_))));

    ledger.configure(payments.clone());
    let stored = query_candid_as::<_, (PaymentConfig,)>(&ledger.pic, ledger.id, alice, "payment_config", ())
        .unwrap()
        .0;
    assert_eq!(stored, payments);
}

#[test]
fn buying_with_usdc_and_usdt_on_an_anvil_devnet() {
    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(ethereum_payments(&anvil.url));
    let (alice, bob) = (principal(1), principal(2));
    let address = |account| -> String {
        let address: DepositAddressResult = ledger.call(account, "deposit_address", ());
        address.unwrap()
    };
    let deposit = address(alice);
    assert!(deposit.starts_with("0x") && deposit.len() == 42, "{deposit}");
    assert_eq!(address(alice), deposit);
    assert_ne!(address(bob), deposit);
    let claim = |account, tx_hash: &str| -> PurchaseResult {
        ledger.call_answering_outcalls(
            account,
            "claim_deposit",
            ClaimDepositRequest {
                tx_hash: tx_hash.to_string(),
            },
        )
    };

    let usdc = anvil.send_tokens(USDC, &deposit, 25_000_000);
    assert!(
        matches!(claim(alice, &usdc), Err(Error::PaymentFailed(reason)) if reason.contains("not finalized")),
        "an unfinalized payment is not credited"
    );
    anvil.finalize();
    assert_eq!(
        claim(bob, &usdc),
        Err(Error::NothingToClaim),
        "the payment is not bob's"
    );
    assert_eq!(
        claim(alice, &usdc),
        purchase(25 * DOLLAR, 25 * DOLLAR),
        "25 USDC: 25,000,000 base units at 100 microcents each"
    );
    assert_eq!(
        claim(alice, &usdc),
        Err(Error::NothingToClaim),
        "a payment is credited once"
    );

    let usdt = anvil.send_tokens(USDT, &deposit, 4_500_001);
    // 0.01 ETH.
    let eth = anvil.send(json!({ "to": deposit, "value": "0x2386f26fc10000" }));
    let unknown = anvil.send_tokens(UNKNOWN_TOKEN, &deposit, 1_000_000);
    anvil.finalize();
    assert_eq!(
        claim(alice, &usdt),
        purchase(450_000_100, 2_950_000_100),
        "4.500001 USDT, exact to the base unit"
    );
    assert_eq!(claim(alice, &eth), Err(Error::NothingToClaim), "ETH is not bought");
    assert_eq!(
        claim(alice, &unknown),
        Err(Error::NothingToClaim),
        "a token the ledger does not take"
    );
    assert!(matches!(
        claim(alice, &format!("0x{}", "00".repeat(32))),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(alice), Some(Int::from(2_950_000_100_u64)));

    // Anyone can open an account by buying a little, so bought credits never go below zero.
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
    assert_eq!(
        charge(30 * DOLLAR),
        Err(Error::InsufficientBalance(Int::from(2_950_000_100_u64)))
    );
    assert_eq!(charge(2_950_000_100), Ok(Int::from(0)));
    assert_eq!(charge(1), Err(Error::InsufficientBalance(Int::from(0))));
}

/// The log topic that holds `address` as an indexed event argument.
fn address_topic(address: &str) -> String {
    format!("0x{:0>64}", address.trim_start_matches("0x").to_lowercase())
}

#[test]
fn only_controllers_withdraw_usdc_and_usdt_from_deposit_addresses() {
    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(ethereum_payments(&anvil.url));
    let (alice, bob) = (principal(1), principal(2));
    let deposit: DepositAddressResult = ledger.call(alice, "deposit_address", ());
    let deposit = deposit.unwrap();
    anvil.send_tokens(USDC, &deposit, 25_000_000);
    anvil.send_tokens(USDT, &deposit, 4_500_000);
    // 1 ETH, which the deposit address spends on gas.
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
        ledger.call_answering_outcalls(sender, "withdraw", request)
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

    // A retry of a withdrawal that was in fact sent reuses its nonce, so it cannot send again.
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
