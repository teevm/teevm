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
use common::{ledger_base_wasm, ledger_c15fc01_wasm, ledger_f6c57a6_wasm, ledger_main_wasm, ledger_wasm, principal};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder,
    common::rest::{CanisterHttpReject, CanisterHttpReply, CanisterHttpResponse, MockCanisterHttpResponse},
    query_candid_as, update_candid_as,
};
use serde_json::{Value, json};
use teevm_ledger_api::{
    BASE_CHAIN_ID, BASE_USDC_CONTRACT, BalanceResult, BasePayments, ChargeRequest, ChargerSetResult,
    ClaimDepositsForRequest, ClaimDepositsRequest, ClaimerResult, DOLLAR, DelegatedPurchase, DelegatedPurchaseResult,
    DepositAddressEntry, DepositAddressResult, DepositAddressesResult, Error, EthereumPayments, GrantRequest,
    POINTLESS_CLAIM_FEE, PaymentChain, PaymentConfig, PaymentConfigResult, Purchase, PurchaseResult, SetClaimerResult,
    SetPaymentConfigResult, SetWatcherWebhookResult, SettleRequest, Stablecoin, TEEVM_ID_VAR, WatcherWebhookConfig,
    WatcherWebhookResult, WithdrawEthRequest, WithdrawRequest, WithdrawResult,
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

fn delegated_purchase(credited: u64) -> DelegatedPurchaseResult {
    Ok(DelegatedPurchase {
        credited: Nat::from(credited),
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
        base: None,
    }
}

fn base_payments(rpc_url: &str) -> BasePayments {
    BasePayments {
        rpc_url: rpc_url.to_string(),
        chain_id: BASE_CHAIN_ID,
        ecdsa_key_name: ECDSA_KEY.to_string(),
        usdc_contract: BASE_USDC_CONTRACT.to_string(),
    }
}

fn dual_chain_payments(eth_rpc_url: &str, base_rpc_url: &str) -> PaymentConfig {
    PaymentConfig {
        ethereum: ethereum_payments(eth_rpc_url).ethereum,
        base: Some(base_payments(base_rpc_url)),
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

    fn claim_on(&self, account: Principal, chain: PaymentChain, tx_hashes: &[&str]) -> PurchaseResult {
        let request = ClaimDepositsRequest {
            chain,
            tx_hashes: tx_hashes.iter().map(|hash| (*hash).to_string()).collect(),
        };
        self.call_answering_outcalls(account, "claim_deposits_on", (request,), None)
            .0
    }

    fn set_claimer(&self, sender: Principal, claimer: Option<Principal>) -> SetClaimerResult {
        self.call(sender, "set_claimer", (claimer,))
    }

    fn claimer_as(&self, sender: Principal) -> ClaimerResult {
        query_candid_as::<_, (ClaimerResult,)>(&self.pic, self.id, sender, "claimer", ())
            .unwrap()
            .0
    }

    fn set_watcher_webhook(&self, sender: Principal, config: Option<WatcherWebhookConfig>) -> SetWatcherWebhookResult {
        self.call(sender, "set_watcher_webhook", (config,))
    }

    fn watcher_webhook_as(&self, sender: Principal) -> WatcherWebhookResult {
        query_candid_as::<_, (WatcherWebhookResult,)>(&self.pic, self.id, sender, "watcher_webhook", ())
            .unwrap()
            .0
    }

    fn deposit_addresses_since(&self, sender: Principal, since_seq: u64, limit: u32) -> DepositAddressesResult {
        query_candid_as::<_, (DepositAddressesResult,)>(
            &self.pic,
            self.id,
            sender,
            "deposit_addresses_since",
            (since_seq, limit),
        )
        .unwrap()
        .0
    }

    fn claim_for(&self, sender: Principal, account: Principal, tx_hashes: &[&str]) -> DelegatedPurchaseResult {
        let tx_hashes: Vec<String> = tx_hashes.iter().map(|hash| (*hash).to_string()).collect();
        self.call_answering_outcalls(sender, "claim_deposits_for", (account, tx_hashes), None)
            .0
    }

    fn claim_for_on(
        &self,
        sender: Principal,
        account: Principal,
        chain: PaymentChain,
        tx_hashes: &[&str],
    ) -> DelegatedPurchaseResult {
        let request = ClaimDepositsForRequest {
            account,
            chain,
            tx_hashes: tx_hashes.iter().map(|hash| (*hash).to_string()).collect(),
        };
        self.call_answering_outcalls(sender, "claim_deposits_for_on", (request,), None)
            .0
    }

    fn claim_for_seeing_no_outcall(
        &self,
        sender: Principal,
        account: Principal,
        tx_hashes: &[&str],
    ) -> DelegatedPurchaseResult {
        let tx_hashes: Vec<String> = tx_hashes.iter().map(|hash| (*hash).to_string()).collect();
        self.call_seeing_no_outcall(sender, "claim_deposits_for", (account, tx_hashes))
    }

    fn claim_concurrent_manual_and_delegated(
        &self,
        account: Principal,
        watcher: Principal,
        tx_hashes: &[&str],
    ) -> (PurchaseResult, DelegatedPurchaseResult) {
        let hashes: Vec<String> = tx_hashes.iter().map(|hash| (*hash).to_string()).collect();
        let manual = self
            .pic
            .submit_call(
                self.id,
                account,
                "claim_deposits",
                encode_args((hashes.clone(),)).unwrap(),
            )
            .unwrap();
        let delegated = self
            .pic
            .submit_call(
                self.id,
                watcher,
                "claim_deposits_for",
                encode_args((account, hashes)).unwrap(),
            )
            .unwrap();
        let client = reqwest::blocking::Client::new();
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut manual_reply: Option<PurchaseResult> = None;
        let mut delegated_reply: Option<DelegatedPurchaseResult> = None;
        loop {
            if manual_reply.is_none()
                && let Some(reply) = self.pic.ingress_status(manual.clone())
            {
                manual_reply = Some(decode_one(&reply.unwrap()).unwrap());
            }
            if delegated_reply.is_none()
                && let Some(reply) = self.pic.ingress_status(delegated.clone())
            {
                delegated_reply = Some(decode_one(&reply.unwrap()).unwrap());
            }
            if let (Some(a), Some(b)) = (&manual_reply, &delegated_reply) {
                return (a.clone(), b.clone());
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
            assert!(Instant::now() < deadline, "concurrent claims did not finish");
            self.pic.tick();
        }
    }

    fn claim_on_seeing_no_outcall(
        &self,
        account: Principal,
        chain: PaymentChain,
        tx_hashes: &[&str],
    ) -> PurchaseResult {
        let request = ClaimDepositsRequest {
            chain,
            tx_hashes: tx_hashes.iter().map(|hash| (*hash).to_string()).collect(),
        };
        let message = self
            .pic
            .submit_call(self.id, account, "claim_deposits_on", encode_args((request,)).unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let requests = self.pic.get_canister_http();
            assert!(requests.is_empty(), "the claim made an HTTPS outcall");
            if let Some(reply) = self.pic.ingress_status(message.clone()) {
                return decode_one(&reply.expect("claim_deposits_on trapped")).unwrap();
            }
            assert!(Instant::now() < deadline, "claim_deposits_on did not finish");
            self.pic.tick();
        }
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
        Self::start_on_chain(31337, &[USDC, USDT, UNKNOWN_TOKEN])
    }

    fn start_on_chain(chain_id: u64, tokens: &[&str]) -> Self {
        let port = free_port();
        let child = Command::new(tool("ANVIL_BIN"))
            .args([
                "--port",
                &port.to_string(),
                "--chain-id",
                &chain_id.to_string(),
                "--silent",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let anvil = Self {
            _process: Process(child),
            url: format!("http://localhost:{port}"),
        };
        eventually("anvil", || anvil.rpc("eth_chainId", json!([])).ok());
        for token in tokens {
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
        chain: None,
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

    ledger.pic.advance_time(Duration::from_secs(100));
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
        chain: None,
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

    ledger.configure(PaymentConfig::default());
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
        chain: None,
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
        chain: None,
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
        chain: None,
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

#[test]
fn buying_with_usdc_on_base_and_cross_chain_isolation() {
    let eth_anvil = Anvil::start();
    let base_anvil = Anvil::start_on_chain(BASE_CHAIN_ID, &[BASE_USDC_CONTRACT, USDT, UNKNOWN_TOKEN]);
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    let (alice, bob, charlie) = (principal(1), principal(2), principal(3));

    ledger.configure(ethereum_payments(&eth_anvil.url));
    let eth_deposit = ledger.deposit_address(alice);
    let hash = format!("0x{}", "ab".repeat(32));
    assert_eq!(
        ledger.claim_on_seeing_no_outcall(alice, PaymentChain::Base, &[&hash]),
        Err(Error::NotAccepted("Base payments are not configured".to_string()))
    );

    let mismatched_key: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: ethereum_payments(&eth_anvil.url).ethereum,
            base: Some(BasePayments {
                ecdsa_key_name: "other_key".to_string(),
                ..base_payments(&base_anvil.url)
            }),
        },),
    );
    assert!(matches!(mismatched_key, Err(Error::InvalidArgument(_))));

    let duplicate_chain: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: ethereum_payments(&eth_anvil.url).ethereum,
            base: Some(BasePayments {
                chain_id: 31337,
                ..base_payments(&base_anvil.url)
            }),
        },),
    );
    assert!(matches!(duplicate_chain, Err(Error::InvalidArgument(_))));

    ledger.configure(PaymentConfig {
        ethereum: None,
        base: Some(base_payments(&base_anvil.url)),
    });
    assert_eq!(
        ledger.deposit_address(alice),
        eth_deposit,
        "Base-only config derives the same EVM deposit address"
    );

    ledger.configure(dual_chain_payments(&eth_anvil.url, &base_anvil.url));
    let deposit = ledger.deposit_address(alice);
    let bobs_deposit = ledger.deposit_address(bob);
    let charlies_deposit = ledger.deposit_address(charlie);
    assert_eq!(deposit, eth_deposit);
    assert_ne!(bobs_deposit, deposit);

    assert!(matches!(
        ledger.claim_on_seeing_no_outcall(Principal::anonymous(), PaymentChain::Base, &[]),
        Err(Error::Unauthorized(_))
    ));
    assert_eq!(
        ledger.claim_on_seeing_no_outcall(charlie, PaymentChain::Base, &[]),
        Err(Error::NothingToClaim)
    );
    assert!(matches!(
        ledger.claim_on_seeing_no_outcall(charlie, PaymentChain::Base, &["0x12"]),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.credits(charlie), None);

    assert_eq!(
        ledger.claim_on(charlie, PaymentChain::Base, &[&hash]),
        Err(Error::NothingToClaim)
    );
    assert_eq!(ledger.credits(charlie), None);
    assert!(matches!(
        ledger.claim_on_seeing_no_outcall(charlie, PaymentChain::Base, &[&hash]),
        Err(Error::PaymentFailed(_))
    ));
    ledger.pic.advance_time(Duration::from_secs(60));
    let charlie_tx = base_anvil.send_tokens(BASE_USDC_CONTRACT, &charlies_deposit, 10_000_000);
    base_anvil.finalize();
    assert_eq!(
        ledger.claim_on(charlie, PaymentChain::Base, &[&charlie_tx]),
        purchase(10 * DOLLAR, 10 * DOLLAR as i64)
    );
    assert_eq!(ledger.credits(charlie), Some(Int::from(10 * DOLLAR)));

    ledger.open_at_zero(alice);
    ledger.open_at_zero(bob);

    let base_usdc_6 = base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit, 6_000_000);
    base_anvil.finalize();
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_usdc_6]),
        Err(Error::PurchaseTooSmall(Nat::from(6 * DOLLAR)))
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(-fee())));
    ledger.pic.advance_time(Duration::from_secs(60));

    let base_usdc_4_5 = base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit, 4_500_001);
    let base_usdt = base_anvil.send_tokens(USDT, &deposit, 50_000_000);
    let base_eth = base_anvil.send(json!({ "to": deposit, "value": "0x2386f26fc10000" }));
    let base_unknown = base_anvil.send_tokens(UNKNOWN_TOKEN, &deposit, 50_000_000);
    let base_to_bob = base_anvil.send_tokens(BASE_USDC_CONTRACT, &bobs_deposit, 30_000_000);
    base_anvil.finalize();
    let base_unfinalized = base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit, 15_000_000);

    let alice_before = -fee();
    let mixed: u64 = 1_050_000_100;
    assert_eq!(
        ledger.claim_on(
            alice,
            PaymentChain::Base,
            &[
                &base_usdc_6,
                &base_usdc_4_5,
                &base_usdt,
                &base_eth,
                &base_unknown,
                &base_to_bob,
                &base_unfinalized,
                &base_usdc_6,
            ],
        ),
        purchase(mixed, alice_before + mixed as i64)
    );
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_usdc_6, &base_usdc_4_5]),
        Err(Error::NothingToClaim)
    );

    base_anvil.finalize();
    let alice_after_repeat = alice_before + mixed as i64 - fee();
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_unfinalized]),
        purchase(15 * DOLLAR, alice_after_repeat + 15 * DOLLAR as i64)
    );
    assert_eq!(
        ledger.claim_on(bob, PaymentChain::Base, &[&base_to_bob]),
        purchase(30 * DOLLAR, 30 * DOLLAR as i64)
    );

    let eth_usdc_20 = eth_anvil.send_tokens(USDC, &deposit, 20_000_000);
    let base_usdc_25 = base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit, 25_000_000);
    eth_anvil.finalize();
    base_anvil.finalize();

    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&eth_usdc_20]),
        Err(Error::NothingToClaim),
        "Ethereum tx is not found on Base"
    );
    assert_eq!(
        ledger.claim(alice, &[&base_usdc_25]),
        Err(Error::NothingToClaim),
        "Base tx is not found on Ethereum"
    );
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Ethereum, &[&base_usdc_25]),
        Err(Error::NothingToClaim)
    );

    let alice_after_cross = alice_after_repeat + 15 * DOLLAR as i64 - 3 * fee();
    assert_eq!(
        ledger.claim(alice, &[&eth_usdc_20]),
        purchase(20 * DOLLAR, alice_after_cross + 20 * DOLLAR as i64)
    );
    let alice_after_eth = alice_after_cross + 20 * DOLLAR as i64;
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_usdc_25]),
        purchase(25 * DOLLAR, alice_after_eth + 25 * DOLLAR as i64)
    );
    assert_eq!(ledger.claim(alice, &[&eth_usdc_20]), Err(Error::NothingToClaim));
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_usdc_25]),
        Err(Error::NothingToClaim)
    );

    let wrong_chain_config = PaymentConfig {
        ethereum: ethereum_payments(&eth_anvil.url).ethereum,
        base: Some(BasePayments {
            rpc_url: eth_anvil.url.clone(),
            ..base_payments(&base_anvil.url)
        }),
    };
    ledger.configure(wrong_chain_config);
    assert!(matches!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_usdc_25]),
        Err(Error::PaymentFailed(message)) if message.contains("8453")
    ));
}

#[test]
fn only_controllers_withdraw_usdc_on_base() {
    let eth_anvil = Anvil::start();
    let base_anvil = Anvil::start_on_chain(BASE_CHAIN_ID, &[BASE_USDC_CONTRACT, USDT]);
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(dual_chain_payments(&eth_anvil.url, &base_anvil.url));

    let alice = principal(1);
    let deposit = ledger.deposit_address(alice);
    base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit, 25_000_000);
    base_anvil.send(json!({ "to": deposit, "value": "0xde0b6b3a7640000" }));
    eth_anvil.send_tokens(USDC, &deposit, 15_000_000);
    eth_anvil.send(json!({ "to": deposit, "value": "0xde0b6b3a7640000" }));

    let request = |token, amount: u64, nonce, chain| WithdrawRequest {
        account: alice,
        token,
        amount: Nat::from(amount),
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(10_000_000_000_u64),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce,
        chain,
    };
    let withdraw = |sender, req: WithdrawRequest| -> WithdrawResult {
        ledger.call_answering_outcalls(sender, "withdraw", (req,), None).0
    };

    assert!(matches!(
        withdraw(
            alice,
            request(Stablecoin::Usdc, 25_000_000, 0, Some(PaymentChain::Base))
        ),
        Err(Error::Unauthorized(_))
    ));
    assert!(matches!(
        withdraw(
            ledger.controller,
            request(Stablecoin::Usdt, 1_000_000, 0, Some(PaymentChain::Base))
        ),
        Err(Error::InvalidArgument(_))
    ));

    let base_withdrawal = withdraw(
        ledger.controller,
        request(Stablecoin::Usdc, 25_000_000, 0, Some(PaymentChain::Base)),
    )
    .unwrap();
    assert_eq!(base_withdrawal.from, deposit);

    let receipt = base_anvil
        .rpc("eth_getTransactionReceipt", json!([base_withdrawal.tx_hash]))
        .unwrap();
    assert_eq!(receipt["status"], "0x1", "{receipt}");
    assert_eq!(receipt["from"], deposit.to_lowercase());
    assert_eq!(receipt["to"], BASE_USDC_CONTRACT.to_lowercase());
    let log = &receipt["logs"][0];
    assert_eq!(log["address"], BASE_USDC_CONTRACT.to_lowercase());
    assert_eq!(log["topics"][1], address_topic(&deposit));
    assert_eq!(log["topics"][2], address_topic(TREASURY));
    assert_eq!(log["data"], format!("0x{:064x}", 25_000_000_u64));
    let transaction = base_anvil
        .rpc("eth_getTransactionByHash", json!([base_withdrawal.tx_hash]))
        .unwrap();
    assert_eq!(transaction["type"], "0x2");
    assert_eq!(transaction["chainId"], format!("{BASE_CHAIN_ID:#x}"));
    assert_eq!(transaction["nonce"], "0x0");
    assert_eq!(
        eth_anvil
            .rpc("eth_getTransactionCount", json!([deposit, "latest"]))
            .unwrap(),
        "0x0"
    );

    let eth_withdrawal = withdraw(ledger.controller, request(Stablecoin::Usdc, 15_000_000, 0, None)).unwrap();
    let eth_tx = eth_anvil
        .rpc("eth_getTransactionByHash", json!([eth_withdrawal.tx_hash]))
        .unwrap();
    assert_eq!(eth_tx["chainId"], "0x7a69");
    assert_eq!(
        base_anvil
            .rpc("eth_getTransactionCount", json!([deposit, "latest"]))
            .unwrap(),
        "0x1"
    );

    let max_fee = 10_000_000_000_u128;
    let eth_deposit_before = eth_anvil.eth_balance(&deposit);
    let eth_treasury_before = eth_anvil.eth_balance(TREASURY);
    let base_deposit_before = base_anvil.eth_balance(&deposit);
    let sweep = WithdrawEthRequest {
        account: alice,
        to: TREASURY.to_string(),
        max_fee_per_gas: Nat::from(max_fee),
        max_priority_fee_per_gas: Nat::from(1_000_000_000_u64),
        nonce: 1,
    };
    let swept: WithdrawResult = ledger
        .call_answering_outcalls(ledger.controller, "withdraw_eth", (sweep.clone(),), None)
        .0;
    let swept = swept.unwrap();
    assert_eq!(swept.from, deposit);
    let eth_sweep_receipt = eth_anvil
        .rpc("eth_getTransactionReceipt", json!([swept.tx_hash]))
        .unwrap();
    assert_eq!(eth_sweep_receipt["status"], "0x1", "{eth_sweep_receipt}");
    assert_eq!(
        eth_anvil.eth_balance(TREASURY),
        eth_treasury_before + eth_deposit_before - 21_000 * max_fee
    );
    assert_eq!(base_anvil.eth_balance(&deposit), base_deposit_before);
    assert_eq!(
        base_anvil
            .rpc("eth_getTransactionCount", json!([deposit, "latest"]))
            .unwrap(),
        "0x1"
    );

    ledger.configure(PaymentConfig {
        ethereum: None,
        base: Some(base_payments(&base_anvil.url)),
    });
    let base_only_sweep: WithdrawResult = ledger.call_seeing_no_outcall(ledger.controller, "withdraw_eth", (sweep,));
    assert!(matches!(base_only_sweep, Err(Error::NotAccepted(_))));
}

#[test]
fn base_rpc_outcall_errors_hide_the_rpc_api_key() {
    let key = "b9Rn4mK8xP2qW7vT5zL1";
    let url = format!("https://base-mainnet.g.alchemy.com/v2/{key}");
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    let alice = principal(1);
    ledger.configure(PaymentConfig {
        ethereum: None,
        base: Some(base_payments(&url)),
    });
    ledger.open_at_zero(alice);

    let tx = format!("0x{}", "cd".repeat(32));
    let request = ClaimDepositsRequest {
        chain: PaymentChain::Base,
        tx_hashes: vec![tx],
    };
    let message = ledger
        .pic
        .submit_call(ledger.id, alice, "claim_deposits_on", encode_args((request,)).unwrap())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let result = loop {
        if let Some(reply) = ledger.pic.ingress_status(message.clone()) {
            let bytes = reply.expect("claim_deposits_on trapped");
            break decode_one::<PurchaseResult>(&bytes).unwrap();
        }
        for req in ledger.pic.get_canister_http() {
            assert_eq!(req.url, url);
            ledger.pic.mock_canister_http_response(MockCanisterHttpResponse {
                subnet_id: req.subnet_id,
                request_id: req.request_id,
                response: CanisterHttpResponse::CanisterHttpReject(CanisterHttpReject {
                    reject_code: 2,
                    message: format!("Failed to directly connect to {}: timed out", req.url),
                }),
                additional_responses: Vec::new(),
            });
        }
        assert!(Instant::now() < deadline, "claim_deposits_on did not finish");
        ledger.pic.tick();
    };
    let Err(Error::PaymentFailed(message)) = &result else {
        panic!("expected PaymentFailed, got {result:?}");
    };
    assert!(!message.contains(key), "{message}");
    assert!(message.contains("base-mainnet.g.alchemy.com"), "{message}");

    for record in ledger.pic.fetch_canister_logs(ledger.id, ledger.controller).unwrap() {
        let text = String::from_utf8_lossy(&record.content);
        assert!(!text.contains(key), "a log contains the API key: {text}");
    }
}

#[test]
fn upgrade_from_main_preserves_ethereum_claimed_deposits_and_enables_base() {
    #[derive(CandidType)]
    struct MainPaymentConfig {
        ethereum: Option<EthereumPayments>,
    }

    let eth_anvil = Anvil::start();
    let base_anvil = Anvil::start_on_chain(BASE_CHAIN_ID, &[BASE_USDC_CONTRACT]);
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install_wasm(pic, ledger_main_wasm());
    let alice = principal(1);

    let eth = ethereum_payments(&eth_anvil.url).ethereum.unwrap();
    let configured: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (MainPaymentConfig {
            ethereum: Some(eth.clone()),
        },),
    );
    assert_eq!(configured, Ok(()));

    let deposit = ledger.deposit_address(alice);
    ledger.open_at_zero(alice);
    let eth_tx = eth_anvil.send_tokens(USDC, &deposit, 12_000_000);
    eth_anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&eth_tx]),
        purchase(12 * DOLLAR, 12 * DOLLAR as i64)
    );

    let bogus = format!("0x{}", "ef".repeat(32));
    for tag in 120u8..130u8 {
        assert_eq!(ledger.claim(principal(tag), &[&bogus]), Err(Error::NothingToClaim));
    }
    assert!(matches!(
        ledger.claim_seeing_no_outcall(principal(130), &[&bogus]),
        Err(Error::PaymentFailed(_))
    ));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert!(matches!(
        ledger.claim_on_seeing_no_outcall(principal(131), PaymentChain::Base, &[&bogus]),
        Err(Error::NotAccepted(_))
    ));
    assert!(
        matches!(
            ledger.claim_seeing_no_outcall(principal(131), &[&bogus]),
            Err(Error::PaymentFailed(_))
        ),
        "Memory 7 global rate limit survives upgrade from current main"
    );
    ledger.pic.advance_time(Duration::from_secs(600));

    assert_eq!(ledger.credits(alice), Some(Int::from(12 * DOLLAR as i64)));
    let stored =
        query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, ledger.controller, "payment_config", ())
            .unwrap()
            .0;
    assert_eq!(
        stored,
        Ok(PaymentConfig {
            ethereum: Some(eth.clone()),
            base: None,
        })
    );
    assert_eq!(ledger.deposit_address(alice), deposit);
    assert_eq!(
        ledger.claim(alice, &[&eth_tx]),
        Err(Error::NothingToClaim),
        "Ethereum claimed deposit in Memory 2 survives upgrade"
    );

    let dual = PaymentConfig {
        ethereum: Some(eth),
        base: Some(base_payments(&base_anvil.url)),
    };
    ledger.configure(dual.clone());
    assert_eq!(ledger.deposit_address(alice), deposit);

    let base_tx = base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit, 15_000_000);
    base_anvil.finalize();
    let after_repeat = 12 * DOLLAR as i64 - fee();
    let after_base = after_repeat + 15 * DOLLAR as i64;
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_tx]),
        purchase(15 * DOLLAR, after_base)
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

    assert_eq!(ledger.credits(alice), Some(Int::from(after_base)));
    let stored_after_base_upgrade =
        query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, ledger.controller, "payment_config", ())
            .unwrap()
            .0;
    assert_eq!(stored_after_base_upgrade, Ok(dual));
    assert_eq!(ledger.deposit_address(alice), deposit);
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_tx]),
        Err(Error::NothingToClaim),
        "Base claimed deposit in Memory 8 survives upgrade"
    );
    assert_eq!(
        ledger.claim(alice, &[&eth_tx]),
        Err(Error::NothingToClaim),
        "Ethereum claimed deposit in Memory 2 still survives second upgrade"
    );
}

#[test]
fn moving_a_claimed_chain_between_ethereum_and_base_is_rejected() {
    #[derive(CandidType)]
    struct MainPaymentConfig {
        ethereum: Option<EthereumPayments>,
    }

    let base_anvil = Anvil::start_on_chain(BASE_CHAIN_ID, &[BASE_USDC_CONTRACT, USDT]);
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install_wasm(pic, ledger_main_wasm());
    let alice = principal(1);

    let legacy_base_as_eth = EthereumPayments {
        rpc_url: base_anvil.url.clone(),
        chain_id: BASE_CHAIN_ID,
        ecdsa_key_name: ECDSA_KEY.to_string(),
        usdc_contract: BASE_USDC_CONTRACT.to_string(),
        usdt_contract: USDT.to_string(),
    };
    let configured: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (MainPaymentConfig {
            ethereum: Some(legacy_base_as_eth.clone()),
        },),
    );
    assert_eq!(configured, Ok(()));

    let deposit = ledger.deposit_address(alice);
    ledger.open_at_zero(alice);
    let tx = base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit, 12_000_000);
    base_anvil.finalize();
    assert_eq!(ledger.claim(alice, &[&tx]), purchase(12 * DOLLAR, 12 * DOLLAR as i64));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    let direct_move: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: None,
            base: Some(base_payments(&base_anvil.url)),
        },),
    );
    assert!(matches!(direct_move, Err(Error::InvalidArgument(_))));

    let switch_eth_chain: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: Some(EthereumPayments {
                chain_id: 31337,
                ..legacy_base_as_eth.clone()
            }),
            base: None,
        },),
    );
    assert!(matches!(switch_eth_chain, Err(Error::InvalidArgument(_))));

    ledger.configure(PaymentConfig::default());
    let two_step_move: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: None,
            base: Some(base_payments(&base_anvil.url)),
        },),
    );
    assert!(matches!(two_step_move, Err(Error::InvalidArgument(_))));

    ledger.configure(PaymentConfig {
        ethereum: Some(legacy_base_as_eth),
        base: None,
    });
    assert_eq!(
        ledger.claim(alice, &[&tx]),
        Err(Error::NothingToClaim),
        "re-enabling under ethereum still prevents repeat claims"
    );

    let pic2 = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger2 = Ledger::install(pic2);
    ledger2.configure(PaymentConfig {
        ethereum: None,
        base: Some(base_payments(&base_anvil.url)),
    });
    let deposit2 = ledger2.deposit_address(alice);
    ledger2.open_at_zero(alice);
    let tx2 = base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit2, 12_000_000);
    base_anvil.finalize();
    assert_eq!(
        ledger2.claim_on(alice, PaymentChain::Base, &[&tx2]),
        purchase(12 * DOLLAR, 12 * DOLLAR as i64)
    );

    let reverse_move: SetPaymentConfigResult = ledger2.call(
        ledger2.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: Some(EthereumPayments {
                rpc_url: base_anvil.url.clone(),
                chain_id: BASE_CHAIN_ID,
                ecdsa_key_name: ECDSA_KEY.to_string(),
                usdc_contract: BASE_USDC_CONTRACT.to_string(),
                usdt_contract: USDT.to_string(),
            }),
            base: None,
        },),
    );
    assert!(matches!(reverse_move, Err(Error::InvalidArgument(_))));

    ledger2.configure(PaymentConfig::default());
    let two_step_reverse: SetPaymentConfigResult = ledger2.call(
        ledger2.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: Some(EthereumPayments {
                rpc_url: base_anvil.url.clone(),
                chain_id: BASE_CHAIN_ID,
                ecdsa_key_name: ECDSA_KEY.to_string(),
                usdc_contract: BASE_USDC_CONTRACT.to_string(),
                usdt_contract: USDT.to_string(),
            }),
            base: None,
        },),
    );
    assert!(matches!(two_step_reverse, Err(Error::InvalidArgument(_))));

    ledger2.configure(PaymentConfig {
        ethereum: None,
        base: Some(base_payments(&base_anvil.url)),
    });
    assert_eq!(
        ledger2.claim_on(alice, PaymentChain::Base, &[&tx2]),
        Err(Error::NothingToClaim)
    );
}

#[test]
fn upgrade_after_disabling_ethereum_payments_recovers_via_legacy_chain_attribution() {
    #[derive(CandidType)]
    struct MainPaymentConfig {
        ethereum: Option<EthereumPayments>,
    }

    let eth_anvil = Anvil::start();
    let base_anvil = Anvil::start_on_chain(BASE_CHAIN_ID, &[BASE_USDC_CONTRACT]);
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install_wasm(pic, ledger_main_wasm());
    let alice = principal(1);

    let eth = ethereum_payments(&eth_anvil.url).ethereum.unwrap();
    let configured: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (MainPaymentConfig {
            ethereum: Some(eth.clone()),
        },),
    );
    assert_eq!(configured, Ok(()));

    let deposit = ledger.deposit_address(alice);
    ledger.open_at_zero(alice);
    let eth_tx = eth_anvil.send_tokens(USDC, &deposit, 12_000_000);
    eth_anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&eth_tx]),
        purchase(12 * DOLLAR, 12 * DOLLAR as i64)
    );

    let disabled: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (MainPaymentConfig { ethereum: None },),
    );
    assert_eq!(disabled, Ok(()));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    let blocked: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: Some(eth.clone()),
            base: None,
        },),
    );
    assert!(matches!(blocked, Err(Error::InvalidArgument(_))));

    let blocked_base: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: None,
            base: Some(base_payments(&base_anvil.url)),
        },),
    );
    assert!(matches!(blocked_base, Err(Error::InvalidArgument(_))));

    let non_controller: SetPaymentConfigResult = ledger.call(alice, "set_legacy_ethereum_chain", (eth.chain_id,));
    assert!(matches!(non_controller, Err(Error::Unauthorized(_))));

    let attributed: SetPaymentConfigResult =
        ledger.call(ledger.controller, "set_legacy_ethereum_chain", (eth.chain_id,));
    assert_eq!(attributed, Ok(()));
    let attributed_again: SetPaymentConfigResult =
        ledger.call(ledger.controller, "set_legacy_ethereum_chain", (eth.chain_id,));
    assert_eq!(attributed_again, Ok(()));
    let wrong_overwrite: SetPaymentConfigResult =
        ledger.call(ledger.controller, "set_legacy_ethereum_chain", (BASE_CHAIN_ID,));
    assert!(matches!(wrong_overwrite, Err(Error::InvalidArgument(_))));

    ledger.configure(PaymentConfig {
        ethereum: Some(eth.clone()),
        base: Some(base_payments(&base_anvil.url)),
    });
    assert_eq!(ledger.deposit_address(alice), deposit);
    assert_eq!(
        ledger.claim(alice, &[&eth_tx]),
        Err(Error::NothingToClaim),
        "old Ethereum transfer remains unclaimable after disable, upgrade, and re-enable"
    );

    let forbidden_move: SetPaymentConfigResult = ledger.call(
        ledger.controller,
        "set_payment_config",
        (PaymentConfig {
            ethereum: None,
            base: Some(BasePayments {
                chain_id: eth.chain_id,
                ..base_payments(&base_anvil.url)
            }),
        },),
    );
    assert!(matches!(forbidden_move, Err(Error::InvalidArgument(_))));

    let base_tx = base_anvil.send_tokens(BASE_USDC_CONTRACT, &deposit, 15_000_000);
    base_anvil.finalize();
    let after_repeat = 12 * DOLLAR as i64 - fee();
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_tx]),
        purchase(15 * DOLLAR, after_repeat + 15 * DOLLAR as i64)
    );
}

#[test]
fn deposit_address_index_persists_deduplicates_rotates_and_paginates() {
    let (_anvil, ledger) = ledger_on_devnet();
    let alice = principal(1);
    let bob = principal(2);
    let carol = principal(3);
    let watcher = principal(0x55);
    let stranger = principal(0x44);

    assert_eq!(ledger.set_claimer(ledger.controller, Some(watcher)), Ok(()));
    assert_eq!(ledger.deposit_addresses_since(watcher, 0, 10), Ok(Vec::new()));

    let alice_addr = ledger.deposit_address(alice);
    assert_eq!(ledger.deposit_address(alice), alice_addr);
    let bob_addr = ledger.deposit_address(bob);
    let carol_addr = ledger.deposit_address(carol);
    assert_eq!(ledger.deposit_address(bob), bob_addr);

    let expected = vec![
        DepositAddressEntry {
            seq: 0,
            eth_address: alice_addr.to_ascii_lowercase(),
            account: alice,
        },
        DepositAddressEntry {
            seq: 1,
            eth_address: bob_addr.to_ascii_lowercase(),
            account: bob,
        },
        DepositAddressEntry {
            seq: 2,
            eth_address: carol_addr.to_ascii_lowercase(),
            account: carol,
        },
    ];
    for entry in &expected {
        assert!(entry.eth_address.starts_with("0x") && entry.eth_address.len() == 42);
        assert_eq!(entry.eth_address, entry.eth_address.to_ascii_lowercase());
    }

    assert_eq!(ledger.deposit_addresses_since(watcher, 0, 500), Ok(expected.clone()));
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 0, 500),
        Ok(expected.clone())
    );
    assert!(matches!(
        ledger.deposit_addresses_since(stranger, 0, 500),
        Err(Error::Unauthorized(_))
    ));
    assert!(matches!(
        ledger.deposit_addresses_since(Principal::anonymous(), 0, 500),
        Err(Error::Unauthorized(_))
    ));

    let page1 = ledger.deposit_addresses_since(watcher, 0, 2).unwrap();
    assert_eq!(page1, expected[..2]);
    let page2 = ledger
        .deposit_addresses_since(watcher, page1.last().unwrap().seq + 1, 2)
        .unwrap();
    assert_eq!(page2, expected[2..]);
    let page3 = ledger
        .deposit_addresses_since(watcher, page2.last().unwrap().seq + 1, 2)
        .unwrap();
    assert_eq!(page3, Vec::new());
    assert_eq!(ledger.deposit_addresses_since(watcher, 0, 0), Ok(Vec::new()));

    let mut rotated = ledger
        .call::<PaymentConfigResult>(ledger.controller, "payment_config", ())
        .unwrap();
    rotated.ethereum.as_mut().unwrap().ecdsa_key_name = "test_key_1".to_string();
    ledger.configure(rotated);

    let alice_rotated = ledger.deposit_address(alice);
    assert_ne!(alice_rotated, alice_addr);
    assert_eq!(ledger.deposit_address(alice), alice_rotated);

    let rotated_entries = ledger.deposit_addresses_since(watcher, 3, 10).unwrap();
    assert_eq!(
        rotated_entries,
        vec![DepositAddressEntry {
            seq: 3,
            eth_address: alice_rotated.to_ascii_lowercase(),
            account: alice,
        }]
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

    assert_eq!(ledger.claimer_as(ledger.controller), Ok(Some(watcher)));
    assert_eq!(ledger.deposit_address(alice), alice_rotated);
    let after_upgrade = ledger.deposit_addresses_since(watcher, 0, 500).unwrap();
    assert_eq!(after_upgrade.len(), 4);
    assert_eq!(after_upgrade[..3], expected);
    assert_eq!(after_upgrade[3].seq, 3);
    assert_eq!(after_upgrade[3].eth_address, alice_rotated.to_ascii_lowercase());
    assert_eq!(after_upgrade[3].account, alice);
}

#[test]
fn delegated_claim_credits_ethereum_and_base_without_fees_and_dedups_with_self_serve() {
    let eth_anvil = Anvil::start();
    let base_anvil = Anvil::start_on_chain(BASE_CHAIN_ID, &[BASE_USDC_CONTRACT, USDT]);
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(dual_chain_payments(&eth_anvil.url, &base_anvil.url));

    let watcher = principal(0x55);
    let stranger = principal(0x44);
    let alice = principal(1);
    let bob = principal(2);
    let carol = principal(3);
    assert_eq!(ledger.set_claimer(ledger.controller, Some(watcher)), Ok(()));

    let alice_addr = ledger.deposit_address(alice);
    let bob_addr = ledger.deposit_address(bob);
    let carol_addr = ledger.deposit_address(carol);

    let eth_small = eth_anvil.send_tokens(USDC, &alice_addr, 5_000_000);
    let eth_usdc_12 = eth_anvil.send_tokens(USDC, &alice_addr, 12_000_000);
    let eth_usdt_11 = eth_anvil.send_tokens(USDT, &alice_addr, 11_000_000);
    let eth_manual_10 = eth_anvil.send_tokens(USDC, &alice_addr, 10_000_000);
    let eth_race_15 = eth_anvil.send_tokens(USDC, &carol_addr, 15_000_000);
    eth_anvil.finalize();

    let base_bob_10 = base_anvil.send_tokens(BASE_USDC_CONTRACT, &bob_addr, 10_000_000);
    let base_bob_14 = base_anvil.send_tokens(BASE_USDC_CONTRACT, &bob_addr, 14_000_000);
    let base_alice_13 = base_anvil.send_tokens(BASE_USDC_CONTRACT, &alice_addr, 13_000_000);
    let base_alice_16 = base_anvil.send_tokens(BASE_USDC_CONTRACT, &alice_addr, 16_000_000);
    base_anvil.finalize();

    assert!(matches!(
        ledger.claim_for_seeing_no_outcall(stranger, alice, &[&eth_usdc_12]),
        Err(Error::Unauthorized(_))
    ));
    assert!(matches!(
        ledger.claim_for_seeing_no_outcall(watcher, Principal::anonymous(), &[&eth_usdc_12]),
        Err(Error::InvalidArgument(_))
    ));
    let too_many: Vec<String> = (0..21_u32).map(|i| format!("0x{i:064x}")).collect();
    let too_many_refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
    assert!(matches!(
        ledger.claim_for_seeing_no_outcall(watcher, alice, &too_many_refs),
        Err(Error::InvalidArgument(_))
    ));

    assert_eq!(ledger.credits(alice), None);
    assert_eq!(
        ledger.claim_for(watcher, alice, &[&eth_small]),
        Err(Error::PurchaseTooSmall(Nat::from(5 * DOLLAR)))
    );
    assert_eq!(
        ledger.credits(alice),
        None,
        "below-minimum delegated claim creates no account"
    );

    let bogus = format!("0x{}", "ef".repeat(32));
    assert_eq!(ledger.claim_for(watcher, alice, &[&bogus]), Err(Error::NothingToClaim));
    assert_eq!(
        ledger.credits(alice),
        None,
        "nothing-to-claim delegated claim charges no fee"
    );

    assert_eq!(
        ledger.claim_for(watcher, alice, &[&eth_usdc_12, &eth_usdc_12]),
        delegated_purchase(12 * DOLLAR),
        "brand-new 0-balance account is credited immediately without cooldown or fee, with intra-batch dedup"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(12 * DOLLAR as i64)));
    let watcher_balance_query: BalanceResult =
        query_candid_as::<_, (BalanceResult,)>(&ledger.pic, ledger.id, watcher, "balance_of", (alice,))
            .unwrap()
            .0;
    assert!(
        matches!(watcher_balance_query, Err(Error::Unauthorized(_))),
        "watcher remains denied balance_of and delegated claim omits balance"
    );
    assert_eq!(
        ledger.claim_for_on(ledger.controller, alice, PaymentChain::Ethereum, &[&eth_usdt_11]),
        delegated_purchase(11 * DOLLAR),
        "controller can call claim_deposits_for_on for Ethereum USDT"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(23 * DOLLAR as i64)));

    assert_eq!(ledger.claim_for(watcher, alice, &[&bogus]), Err(Error::NothingToClaim));
    assert_eq!(
        ledger.credits(alice),
        Some(Int::from(23 * DOLLAR as i64)),
        "existing account is never charged POINTLESS_CLAIM_FEE on delegated NothingToClaim"
    );

    assert_eq!(
        ledger.claim(alice, &[&eth_usdc_12]),
        Err(Error::NothingToClaim),
        "self-serve claim cannot double-credit a delegated Ethereum claim"
    );
    let alice_after_eth_retry = 23 * DOLLAR as i64 - fee();
    assert_eq!(ledger.credits(alice), Some(Int::from(alice_after_eth_retry)));

    assert_eq!(
        ledger.claim(alice, &[&eth_manual_10]),
        purchase(10 * DOLLAR, alice_after_eth_retry + 10 * DOLLAR as i64)
    );
    let alice_after_manual_eth = alice_after_eth_retry + 10 * DOLLAR as i64;
    assert_eq!(
        ledger.claim_for(watcher, alice, &[&eth_manual_10]),
        Err(Error::NothingToClaim),
        "delegated claim cannot double-credit a self-serve Ethereum claim"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(alice_after_manual_eth)));

    assert_eq!(ledger.credits(bob), None);
    assert_eq!(
        ledger.claim_for_on(watcher, bob, PaymentChain::Base, &[&base_bob_10]),
        delegated_purchase(10 * DOLLAR),
        "brand-new 0-balance account is credited on Base with no fee"
    );
    assert_eq!(ledger.credits(bob), Some(Int::from(10 * DOLLAR as i64)));
    assert_eq!(
        ledger.claim_for_on(watcher, bob, PaymentChain::Base, &[&base_bob_14]),
        delegated_purchase(14 * DOLLAR),
        "consecutive delegated Base claims bypass cooldown"
    );
    assert_eq!(ledger.credits(bob), Some(Int::from(24 * DOLLAR as i64)));

    assert_eq!(
        ledger.claim_for_on(watcher, alice, PaymentChain::Base, &[&base_alice_13]),
        delegated_purchase(13 * DOLLAR)
    );
    let alice_after_delegated_base = alice_after_manual_eth + 13 * DOLLAR as i64;
    assert_eq!(ledger.credits(alice), Some(Int::from(alice_after_delegated_base)));
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_alice_13]),
        Err(Error::NothingToClaim),
        "self-serve Base claim cannot double-credit a delegated Base claim"
    );
    let alice_after_base_retry = alice_after_delegated_base - fee();
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_alice_16]),
        purchase(16 * DOLLAR, alice_after_base_retry + 16 * DOLLAR as i64)
    );
    let alice_final = alice_after_base_retry + 16 * DOLLAR as i64;
    assert_eq!(
        ledger.claim_for_on(watcher, alice, PaymentChain::Base, &[&base_alice_16]),
        Err(Error::NothingToClaim),
        "delegated Base claim cannot double-credit a self-serve Base claim"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(alice_final)));

    assert_eq!(ledger.credits(carol), None);
    let (manual_res, delegated_res) = ledger.claim_concurrent_manual_and_delegated(carol, watcher, &[&eth_race_15]);
    assert_eq!(
        ledger.credits(carol),
        Some(Int::from(15 * DOLLAR as i64)),
        "interleaved claim_deposits and claim_deposits_for must never double-credit"
    );
    let successes = [manual_res.is_ok(), delegated_res.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    let nothing_to_claim = [
        manual_res == Err(Error::NothingToClaim),
        delegated_res == Err(Error::NothingToClaim),
    ]
    .into_iter()
    .filter(|m| *m)
    .count();
    assert_eq!(successes, 1, "manual={manual_res:?}, delegated={delegated_res:?}");
    assert_eq!(
        nothing_to_claim, 1,
        "manual={manual_res:?}, delegated={delegated_res:?}"
    );
}

#[test]
fn upgrade_from_c15fc01_preserves_dual_chain_claims_and_enables_watcher() {
    let eth_anvil = Anvil::start();
    let base_anvil = Anvil::start_on_chain(BASE_CHAIN_ID, &[BASE_USDC_CONTRACT]);
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install_wasm(pic, ledger_c15fc01_wasm());
    let dual = dual_chain_payments(&eth_anvil.url, &base_anvil.url);
    ledger.configure(dual.clone());

    let alice = principal(1);
    let bob = principal(2);
    let watcher = principal(0x55);

    let alice_addr = ledger.deposit_address(alice);
    ledger.open_at_zero(alice);
    let eth_pre = eth_anvil.send_tokens(USDC, &alice_addr, 12_000_000);
    eth_anvil.finalize();
    let base_pre = base_anvil.send_tokens(BASE_USDC_CONTRACT, &alice_addr, 15_000_000);
    base_anvil.finalize();
    assert_eq!(
        ledger.claim(alice, &[&eth_pre]),
        purchase(12 * DOLLAR, 12 * DOLLAR as i64)
    );
    assert_eq!(
        ledger.claim_on(alice, PaymentChain::Base, &[&base_pre]),
        purchase(15 * DOLLAR, 27 * DOLLAR as i64)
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

    assert_eq!(ledger.credits(alice), Some(Int::from(27 * DOLLAR as i64)));
    let stored =
        query_candid_as::<_, (PaymentConfigResult,)>(&ledger.pic, ledger.id, ledger.controller, "payment_config", ())
            .unwrap()
            .0;
    assert_eq!(stored, Ok(dual.clone()));
    assert_eq!(ledger.claimer_as(ledger.controller), Ok(None));
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 0, 500),
        Ok(Vec::new())
    );

    assert_eq!(ledger.deposit_address(alice), alice_addr);
    let bob_addr = ledger.deposit_address(bob);
    assert_eq!(ledger.set_claimer(ledger.controller, Some(watcher)), Ok(()));
    assert_eq!(
        ledger.deposit_addresses_since(watcher, 0, 500),
        Ok(vec![
            DepositAddressEntry {
                seq: 0,
                eth_address: alice_addr.to_ascii_lowercase(),
                account: alice,
            },
            DepositAddressEntry {
                seq: 1,
                eth_address: bob_addr.to_ascii_lowercase(),
                account: bob,
            },
        ])
    );

    assert_eq!(
        ledger.claim_for(watcher, alice, &[&eth_pre]),
        Err(Error::NothingToClaim),
        "pre-upgrade Ethereum claim in Memory 2 blocks delegated double-credit"
    );
    assert_eq!(
        ledger.claim_for_on(watcher, alice, PaymentChain::Base, &[&base_pre]),
        Err(Error::NothingToClaim),
        "pre-upgrade Base claim in Memory 8 blocks delegated double-credit"
    );

    let eth_post = eth_anvil.send_tokens(USDC, &bob_addr, 10_000_000);
    eth_anvil.finalize();
    let base_post = base_anvil.send_tokens(BASE_USDC_CONTRACT, &bob_addr, 11_000_000);
    base_anvil.finalize();
    assert_eq!(
        ledger.claim_for(watcher, bob, &[&eth_post]),
        delegated_purchase(10 * DOLLAR)
    );
    assert_eq!(
        ledger.claim_for_on(watcher, bob, PaymentChain::Base, &[&base_post]),
        delegated_purchase(11 * DOLLAR)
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

    assert_eq!(ledger.claimer_as(ledger.controller), Ok(Some(watcher)));
    assert_eq!(ledger.deposit_addresses_since(watcher, 0, 500).unwrap().len(), 2);
    assert_eq!(ledger.credits(bob), Some(Int::from(21 * DOLLAR as i64)));
    assert_eq!(ledger.claim_for(watcher, bob, &[&eth_post]), Err(Error::NothingToClaim));
    assert_eq!(
        ledger.claim_for_on(watcher, bob, PaymentChain::Base, &[&base_post]),
        Err(Error::NothingToClaim)
    );
}

#[test]
fn deposit_address_webhook_fires_once_per_new_address_and_degrades_gracefully() {
    use pocket_ic::common::rest::{CanisterHttpHeader, CanisterHttpMethod, CanisterHttpRequest};

    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(ethereum_payments("https://eth.example"));

    let secret = "whsec_test_5nR8vK2mQ9xP3wL7";
    let webhook_url = "https://watcher.example.com/v1/register";
    assert_eq!(
        ledger.set_watcher_webhook(
            ledger.controller,
            Some(WatcherWebhookConfig {
                url: webhook_url.to_string(),
                bearer_token: secret.to_string(),
            }),
        ),
        Ok(())
    );
    assert_eq!(
        ledger.watcher_webhook_as(ledger.controller),
        Ok(Some(webhook_url.to_string()))
    );

    let call_deposit_with_mock =
        |account: Principal, response: CanisterHttpResponse| -> (String, Vec<CanisterHttpRequest>) {
            let message = ledger
                .pic
                .submit_call(ledger.id, account, "deposit_address", encode_args(()).unwrap())
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut seen = Vec::new();
            loop {
                if let Some(reply) = ledger.pic.ingress_status(message.clone()) {
                    let result: DepositAddressResult = decode_one(&reply.unwrap()).unwrap();
                    return (result.unwrap(), seen);
                }
                for req in ledger.pic.get_canister_http() {
                    seen.push(req.clone());
                    ledger.pic.mock_canister_http_response(MockCanisterHttpResponse {
                        subnet_id: req.subnet_id,
                        request_id: req.request_id,
                        response: response.clone(),
                        additional_responses: Vec::new(),
                    });
                }
                assert!(Instant::now() < deadline, "deposit_address did not finish");
                ledger.pic.tick();
            }
        };

    let alice = principal(1);
    let (alice_addr, requests) = call_deposit_with_mock(
        alice,
        CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
            status: 200,
            headers: vec![CanisterHttpHeader {
                name: "x-request-id".to_string(),
                value: "replica-specific".to_string(),
            }],
            body: br#"{"ok":true}"#.to_vec(),
        }),
    );
    assert_eq!(
        requests.len(),
        1,
        "first-time deposit_address fires one webhook outcall"
    );
    let req = &requests[0];
    assert_eq!(req.url, webhook_url);
    assert_eq!(req.http_method, CanisterHttpMethod::POST);
    assert_eq!(req.max_response_bytes, Some(1024));
    let header = |name: &str| {
        req.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    };
    assert_eq!(header("Content-Type"), Some("application/json"));
    assert_eq!(header("Authorization"), Some(format!("Bearer {secret}").as_str()));
    let alice_lower = alice_addr.to_ascii_lowercase();
    assert_eq!(header("Idempotency-Key"), Some(alice_lower.as_str()));
    assert_eq!(
        String::from_utf8(req.body.clone()).unwrap(),
        format!(r#"{{"account":"{}","eth_address":"{alice_lower}"}}"#, alice.to_text())
    );

    let repeat: DepositAddressResult = ledger.call_seeing_no_outcall(alice, "deposit_address", ());
    assert_eq!(
        repeat,
        Ok(alice_addr.clone()),
        "repeat deposit_address does not re-fire webhook"
    );

    let bob = principal(2);
    let (bob_addr, bob_requests) = call_deposit_with_mock(
        bob,
        CanisterHttpResponse::CanisterHttpReject(CanisterHttpReject {
            reject_code: 2,
            message: format!("POST {webhook_url} failed with Bearer {secret}"),
        }),
    );
    assert_eq!(bob_requests.len(), 1);
    assert!(bob_addr.starts_with("0x") && bob_addr.len() == 42);
    let bob_repeat: DepositAddressResult = ledger.call_seeing_no_outcall(bob, "deposit_address", ());
    assert_eq!(bob_repeat, Ok(bob_addr.clone()));

    let carol = principal(3);
    let (carol_addr, carol_requests) = call_deposit_with_mock(
        carol,
        CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
            status: 503,
            headers: Vec::new(),
            body: format!("upstream error echoing {secret}").into_bytes(),
        }),
    );
    assert_eq!(carol_requests.len(), 1);
    assert!(carol_addr.starts_with("0x") && carol_addr.len() == 42);

    let logs = ledger.pic.fetch_canister_logs(ledger.id, ledger.controller).unwrap();
    let combined_logs: String = logs
        .iter()
        .map(|record| String::from_utf8_lossy(&record.content))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        combined_logs.contains("watcher.example.com"),
        "expected failure log mentioning host: {combined_logs}"
    );
    assert!(
        combined_logs.contains("HTTP 503"),
        "expected non-2xx status in failure log: {combined_logs}"
    );
    assert!(
        !combined_logs.contains(secret),
        "canister logs leaked bearer_token: {combined_logs}"
    );

    let mut rotated = ledger
        .call::<PaymentConfigResult>(ledger.controller, "payment_config", ())
        .unwrap();
    rotated.ethereum.as_mut().unwrap().ecdsa_key_name = "test_key_1".to_string();
    ledger.configure(rotated);
    let (alice_rotated, rotated_requests) = call_deposit_with_mock(
        alice,
        CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
            status: 200,
            headers: Vec::new(),
            body: br#"{"ok":true}"#.to_vec(),
        }),
    );
    assert_ne!(alice_rotated, alice_addr);
    assert_eq!(
        rotated_requests.len(),
        1,
        "key rotation derives a new address and fires webhook once"
    );
    let rotated_repeat: DepositAddressResult = ledger.call_seeing_no_outcall(alice, "deposit_address", ());
    assert_eq!(rotated_repeat, Ok(alice_rotated));
}

#[test]
fn deposit_address_spam_is_rate_limited_for_webhook_outcalls_and_index_growth() {
    use pocket_ic::common::rest::CanisterHttpRequest;

    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(ethereum_payments(&anvil.url));

    let secret = "whsec_abuse_test_9kL3mP7vQ2wR8zN5";
    let webhook_url = "https://watcher.example.com/v1/register";
    assert_eq!(
        ledger.set_watcher_webhook(
            ledger.controller,
            Some(WatcherWebhookConfig {
                url: webhook_url.to_string(),
                bearer_token: secret.to_string(),
            }),
        ),
        Ok(())
    );

    let call_deposit_ok = |account: Principal| -> (String, Vec<CanisterHttpRequest>) {
        let message = ledger
            .pic
            .submit_call(ledger.id, account, "deposit_address", encode_args(()).unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut seen = Vec::new();
        loop {
            if let Some(reply) = ledger.pic.ingress_status(message.clone()) {
                let result: DepositAddressResult = decode_one(&reply.unwrap()).unwrap();
                return (result.unwrap(), seen);
            }
            for req in ledger.pic.get_canister_http() {
                seen.push(req.clone());
                ledger.pic.mock_canister_http_response(MockCanisterHttpResponse {
                    subnet_id: req.subnet_id,
                    request_id: req.request_id,
                    response: CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
                        status: 200,
                        headers: Vec::new(),
                        body: br#"{"ok":true}"#.to_vec(),
                    }),
                    additional_responses: Vec::new(),
                });
            }
            assert!(Instant::now() < deadline, "deposit_address did not finish");
            ledger.pic.tick();
        }
    };

    let mut first_addr = String::new();
    for i in 0u8..30 {
        let spammer = Principal::self_authenticating([0xD0, i]);
        let (addr, reqs) = call_deposit_ok(spammer);
        assert_eq!(reqs.len(), 1);
        if i == 0 {
            first_addr = addr;
        }
    }
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 0, 500).unwrap().len(),
        30
    );

    let webhook_throttled = Principal::self_authenticating([0xD0, 30]);
    let webhook_throttled_res: DepositAddressResult =
        ledger.call_seeing_no_outcall(webhook_throttled, "deposit_address", ());
    let webhook_throttled_addr = webhook_throttled_res
        .expect("webhook-throttled deposit_address must still return the address and index it for backfill");
    assert!(webhook_throttled_addr.starts_with("0x") && webhook_throttled_addr.len() == 42);
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 30, 500).unwrap(),
        vec![DepositAddressEntry {
            seq: 30,
            eth_address: webhook_throttled_addr.to_ascii_lowercase(),
            account: webhook_throttled,
        }],
        "webhook-throttled first-time address must remain discoverable via deposit_addresses_since"
    );

    let repeat_first: DepositAddressResult =
        ledger.call_seeing_no_outcall(Principal::self_authenticating([0xD0, 0]), "deposit_address", ());
    assert_eq!(
        repeat_first,
        Ok(first_addr),
        "already-indexed principals are never blocked by the rate limiters"
    );

    let funded = Principal::self_authenticating([0xD1, 1]);
    let granted: BalanceResult = ledger.call(
        ledger.controller,
        "grant",
        (GrantRequest {
            account: funded,
            amount: Nat::from(POINTLESS_CLAIM_FEE),
        },),
    );
    assert_eq!(granted, Ok(Int::from(POINTLESS_CLAIM_FEE)));
    let (funded_addr, funded_reqs) = call_deposit_ok(funded);
    assert_eq!(funded_reqs.len(), 1, "funded account bypasses unpaid webhook throttle");
    let funded_repeat: DepositAddressResult = ledger.call_seeing_no_outcall(funded, "deposit_address", ());
    assert_eq!(funded_repeat, Ok(funded_addr));
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 0, 500).unwrap().len(),
        32
    );

    for i in 31u8..120 {
        let caller = Principal::self_authenticating([0xD0, i]);
        let res: DepositAddressResult = ledger.call_seeing_no_outcall(caller, "deposit_address", ());
        assert!(
            res.is_ok(),
            "unfunded caller #{i} within index burst must succeed without firing a webhook outcall"
        );
    }
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 0, 500).unwrap().len(),
        121
    );

    let index_throttled = Principal::self_authenticating([0xD0, 120]);
    let index_throttled_res: DepositAddressResult =
        ledger.call_seeing_no_outcall(index_throttled, "deposit_address", ());
    assert!(
        matches!(index_throttled_res, Err(Error::PaymentFailed(_))),
        "exceeding index burst must fail retryably instead of silently omitting backfill: {index_throttled_res:?}"
    );
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 0, 500).unwrap().len(),
        121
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
    let throttled_after_upgrade: DepositAddressResult =
        ledger.call_seeing_no_outcall(index_throttled, "deposit_address", ());
    assert!(
        matches!(throttled_after_upgrade, Err(Error::PaymentFailed(_))),
        "index rate limit state survives upgrade"
    );
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 0, 500).unwrap().len(),
        121
    );

    let fallback_tx = anvil.send_tokens(USDC, &webhook_throttled_addr, 12_000_000);
    anvil.finalize();
    assert_eq!(
        ledger.claim(webhook_throttled, &[&fallback_tx]),
        purchase(12 * DOLLAR, 12 * DOLLAR as i64),
        "exhausted deposit_address budgets must not block manual unpaid claim_deposits fallback"
    );

    ledger.pic.advance_time(Duration::from_secs(1));
    let retried_res: DepositAddressResult = ledger.call_seeing_no_outcall(index_throttled, "deposit_address", ());
    let retried_addr = retried_res.expect("retrying after index interval succeeds without firing a webhook outcall");
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 121, 500).unwrap(),
        vec![DepositAddressEntry {
            seq: 121,
            eth_address: retried_addr.to_ascii_lowercase(),
            account: index_throttled,
        }],
        "retried deposit_address call indexes the address for backfill"
    );

    ledger.pic.advance_time(Duration::from_secs(19));
    let webhook_recovered = Principal::self_authenticating([0xD0, 121]);
    let (recovered_addr, recovered_reqs) = call_deposit_ok(webhook_recovered);
    assert_eq!(recovered_reqs.len(), 1, "webhook budget refills independently");
    assert_eq!(
        ledger.deposit_addresses_since(ledger.controller, 122, 500).unwrap(),
        vec![DepositAddressEntry {
            seq: 122,
            eth_address: recovered_addr.to_ascii_lowercase(),
            account: webhook_recovered,
        }]
    );
}
