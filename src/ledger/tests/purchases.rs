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
use common::{ledger_wasm, principal};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder,
    common::rest::{CanisterHttpReject, CanisterHttpReply, CanisterHttpResponse, MockCanisterHttpResponse},
    query_candid_as, update_candid_as,
};
use serde_json::{Value, json};
use teevm_ledger_api::{
    BalanceResult, ChargeRequest, DOLLAR, DepositAddressResult, Error, EthereumPayments, PaymentConfig, Purchase,
    PurchaseResult, SetPaymentConfigResult, Stablecoin, TEEVM_ID_VAR, WithdrawRequest, WithdrawResult,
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
/// The `SYS_FATAL` reject code, which the IC gives an outcall whose reply is too large.
const SYS_FATAL: u64 = 1;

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
            start_block: 0,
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

    fn claim(&self, account: Principal) -> PurchaseResult {
        self.call_answering_outcalls(account, "claim_deposits", ())
    }

    /// Makes an update call and answers each HTTPS outcall it makes by forwarding the request to
    /// the URL it names, which is the local anvil node. Like the IC's outcall adapter, it rejects a
    /// reply larger than the request's `max_response_bytes`.
    fn call_answering_outcalls<R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        sender: Principal,
        method: &str,
        args: impl ArgumentEncoder,
    ) -> R {
        let message = self
            .pic
            .submit_call(self.id, sender, method, encode_args(args).unwrap())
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
                let response = match request.max_response_bytes {
                    Some(limit) if body.len() as u64 > limit => {
                        CanisterHttpResponse::CanisterHttpReject(CanisterHttpReject {
                            reject_code: SYS_FATAL,
                            message: format!("Http body exceeds size limit of {limit} bytes."),
                        })
                    }
                    _ => CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
                        status,
                        headers: Vec::new(),
                        body,
                    }),
                };
                self.pic.mock_canister_http_response(MockCanisterHttpResponse {
                    subnet_id: request.subnet_id,
                    request_id: request.request_id,
                    response,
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
        self.send(json!({ "to": token, "data": transfer_data(to, amount) }))
    }

    /// Sends `count` transfers of one base unit of `token` to `to`, all mined in one block.
    fn flood(&self, token: &str, to: &str, count: usize) {
        self.rpc("evm_setBlockGasLimit", json!(["0x5f5e100"])).unwrap();
        self.rpc("evm_setAutomine", json!([false])).unwrap();
        let transfer = json!({ "from": ANVIL_ACCOUNT, "to": token, "data": transfer_data(to, 1) });
        let batch: Vec<Value> = (0..count)
            .map(|id| json!({ "jsonrpc": "2.0", "id": id, "method": "eth_sendTransaction", "params": [transfer] }))
            .collect();
        let replies: Value = reqwest::blocking::Client::new()
            .post(&self.url)
            .header("Content-Type", "application/json")
            .body(Value::from(batch).to_string())
            .send()
            .and_then(|response| response.bytes())
            .map(|body| serde_json::from_slice(&body).unwrap())
            .unwrap();
        let replies = replies.as_array().unwrap();
        assert!(
            replies.iter().all(|reply| reply["error"].is_null()),
            "{:?}",
            replies.first()
        );
        self.rpc("evm_mine", json!([])).unwrap();
        self.rpc("evm_setAutomine", json!([true])).unwrap();
        let block = self.rpc("eth_getBlockByNumber", json!(["latest", false])).unwrap();
        assert_eq!(block["transactions"].as_array().unwrap().len(), count);
    }

    fn mine(&self, blocks: u64) {
        self.rpc("anvil_mine", json!([format!("{blocks:#x}")])).unwrap();
    }

    /// anvil's finalized block trails its head by 64 blocks.
    fn finalize(&self) {
        self.mine(64);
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
    let claim: PurchaseResult = ledger.call(alice, "claim_deposits", ());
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
    let (anvil, ledger) = ledger_on_devnet();
    let (alice, bob) = (principal(1), principal(2));
    let deposit = ledger.deposit_address(alice);
    assert!(deposit.starts_with("0x") && deposit.len() == 42, "{deposit}");
    assert_eq!(ledger.deposit_address(alice), deposit);
    assert_ne!(ledger.deposit_address(bob), deposit);
    let claim = |account| ledger.claim(account);

    assert_eq!(claim(alice), Err(Error::NothingToClaim));
    anvil.send_tokens(USDC, &deposit, 6_000_000);
    anvil.finalize();
    assert_eq!(
        claim(alice),
        Err(Error::PurchaseTooSmall(Nat::from(6 * DOLLAR))),
        "$6 is below the $10 minimum"
    );
    assert_eq!(ledger.credits(alice), None, "a refused claim credits nothing");

    anvil.send_tokens(USDT, &deposit, 4_500_001);
    // 0.01 ETH.
    anvil.send(json!({ "to": deposit, "value": "0x2386f26fc10000" }));
    anvil.send_tokens(UNKNOWN_TOKEN, &deposit, 50_000_000);
    anvil.finalize();
    anvil.send_tokens(USDC, &deposit, 20_000_000);
    assert_eq!(claim(bob), Err(Error::NothingToClaim), "the deposits are not bob's");
    assert_eq!(
        claim(alice),
        purchase(1_050_000_100, 1_050_000_100),
        "one claim sweeps the refused $6 of USDC and $4.500001 of USDT, exact to the base unit"
    );
    assert_eq!(
        claim(alice),
        Err(Error::NothingToClaim),
        "each deposit is credited once, ETH and other tokens never, and the $20 is not finalized yet"
    );
    anvil.finalize();
    assert_eq!(claim(alice), purchase(20 * DOLLAR, 3_050_000_100));

    // A claim reads the chain 10,000 blocks per eth_getLogs call and sums across calls.
    anvil.send_tokens(USDT, &deposit, 5_000_000);
    anvil.mine(12_000);
    anvil.send_tokens(USDC, &deposit, 5_000_000);
    anvil.finalize();
    assert_eq!(claim(alice), purchase(10 * DOLLAR, 4_050_000_100));

    // Bought credits may be charged below zero once, like granted ones.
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
    assert_eq!(charge(41 * DOLLAR), Ok(Int::from(-49_999_900)));
    assert_eq!(charge(1), Err(Error::BalanceBelowZero(Int::from(-49_999_900))));
}

#[test]
fn a_flood_of_tiny_transfers_cannot_block_claims() {
    let (anvil, ledger) = ledger_on_devnet();
    let alice = principal(1);
    let deposit = ledger.deposit_address(alice);

    // Each transfer log takes about 630 bytes of an eth_getLogs reply, and a reply may take
    // 1,000,000: 1,000 transfers fit, 2,000 do not.
    anvil.flood(USDC, &deposit, 1_000);
    anvil.flood(USDT, &deposit, 1_000);
    anvil.send_tokens(USDC, &deposit, 10_000_000);
    anvil.flood(USDC, &deposit, 2_000);
    anvil.send_tokens(USDT, &deposit, 1_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice),
        purchase(11 * DOLLAR + 2_000 * 100, 11 * DOLLAR + 2_000 * 100),
        "the claim narrows its window to read the 1,000-transfer blocks and skips the 2,000-transfer block"
    );

    anvil.send_tokens(USDC, &deposit, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice),
        purchase(10 * DOLLAR, 21 * DOLLAR + 2_000 * 100),
        "later deposits are still claimed"
    );
}

#[test]
fn a_corrected_payment_config_finds_deposits_the_old_one_missed() {
    let (anvil, ledger) = ledger_on_devnet();
    let alice = principal(1);
    let mut wrong = ethereum_payments(&anvil.url);
    if let Some(ethereum) = &mut wrong.ethereum {
        ethereum.usdc_contract = UNKNOWN_TOKEN.to_string();
    }
    ledger.configure(wrong);
    let deposit = ledger.deposit_address(alice);
    anvil.send_tokens(USDC, &deposit, 10_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(alice),
        Err(Error::NothingToClaim),
        "the config names the wrong USDC contract"
    );

    ledger.configure(ethereum_payments(&anvil.url));
    assert_eq!(ledger.claim(alice), purchase(10 * DOLLAR, 10 * DOLLAR));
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
        ledger.call_answering_outcalls(sender, "withdraw", (request,))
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
