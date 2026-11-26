//! Buying credits on PocketIC, settled on local chains: the ICP ledger that PocketIC deploys, a
//! regtest `bitcoind` behind PocketIC's Bitcoin canister, and an `anvil` Ethereum devnet that
//! answers the ledger's HTTPS outcalls. USDC and USDT on anvil are mock contracts that only emit
//! ERC-20 `Transfer` logs; ETH, BTC, and ICP move for real on their local chains.
//!
//! They need the ledger build, `bitcoind`, and `anvil`; `scripts/test.sh` provides all three.

mod common;

use std::{
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

use candid::{
    CandidType, Deserialize, Int, Nat, Principal, Reserved, decode_one, encode_args, encode_one, utils::ArgumentEncoder,
};
use common::{ledger_wasm, principal};
use ic_cdk_bitcoin_canister::{GetUtxosRequest, GetUtxosResponse, Network, UtxosFilterInRequest};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder,
    common::rest::{CanisterHttpReply, CanisterHttpResponse, IcpFeatures, IcpFeaturesConfig, MockCanisterHttpResponse},
    query_candid, query_candid_as, update_candid_as,
};
use serde_json::{Value, json};
use teevm_ledger_api::{
    Asset, BalanceResult, BitcoinNetwork, BitcoinPayments, BuyWithIcpRequest, CENT, ChargeRequest, ClaimEthRequest,
    DOLLAR, DepositAddressResult, Error, EthereumPayments, IcpPayments, PaymentConfig, Purchase, PurchaseResult, Rate,
    SetPaymentConfigResult, SetRatesResult, TEEVM_ID_VAR,
};

/// A threshold ECDSA key on PocketIC's test key subnet.
const ECDSA_KEY: &str = "dfx_test_key";
const ICP_LEDGER: &str = "ryjl3-tyaaa-aaaaa-aaaba-cai";
/// Where PocketIC deploys the Bitcoin canister for regtest.
const BITCOIN_CANISTER: &str = "g4xu7-jiaaa-aaaan-aaaaq-cai";
const E8S_PER_ICP: u64 = 100_000_000;
/// Mock token addresses on anvil.
const USDC: &str = "0x1000000000000000000000000000000000000001";
const USDT: &str = "0x1000000000000000000000000000000000000002";
const UNKNOWN_TOKEN: &str = "0x1000000000000000000000000000000000000003";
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

fn rate(asset: Asset, microcents_per_token: u64) -> Rate {
    Rate {
        asset,
        microcents_per_token: Nat::from(microcents_per_token),
    }
}

fn purchase(credited: u64, balance: u64) -> PurchaseResult {
    Ok(Purchase {
        credited: Nat::from(credited),
        balance: Int::from(balance),
    })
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

    fn configure(&self, config: PaymentConfig, rates: Vec<Rate>) {
        let configured: SetPaymentConfigResult = self.call(self.controller, "set_payment_config", (config,));
        assert_eq!(configured, Ok(()));
        let rated: SetRatesResult = self.call(self.controller, "set_rates", (rates,));
        assert_eq!(rated, Ok(()));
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

/// A child process that is killed, and its scratch directory removed, when this is dropped.
struct Process {
    child: Child,
    scratch: Option<PathBuf>,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(scratch) = &self.scratch {
            let _ = std::fs::remove_dir_all(scratch);
        }
    }
}

fn json_rpc(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let response = reqwest::blocking::Client::new()
        .post(url)
        .basic_auth("teevm", Some("teevm"))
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
            _process: Process { child, scratch: None },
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

struct Bitcoind {
    _process: Process,
    rpc_url: String,
    p2p: SocketAddr,
    miner: String,
}

impl Bitcoind {
    fn start() -> Self {
        let (p2p, rpc) = (free_port(), free_port());
        let datadir = std::env::temp_dir().join(format!("teevm-bitcoind-{}-{rpc}", std::process::id()));
        std::fs::create_dir_all(&datadir).unwrap();
        let child = Command::new(tool("BITCOIND_BIN"))
            .args([
                "-regtest".to_string(),
                format!("-datadir={}", datadir.display()),
                format!("-port={p2p}"),
                format!("-rpcport={rpc}"),
                "-bind=127.0.0.1".to_string(),
                "-rpcbind=127.0.0.1".to_string(),
                "-rpcallowip=127.0.0.1".to_string(),
                "-rpcuser=teevm".to_string(),
                "-rpcpassword=teevm".to_string(),
                "-fallbackfee=0.0001".to_string(),
                "-dnsseed=0".to_string(),
                "-listenonion=0".to_string(),
                "-printtoconsole=0".to_string(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let rpc_url = format!("http://127.0.0.1:{rpc}");
        let process = Process {
            child,
            scratch: Some(datadir),
        };
        eventually("bitcoind", || json_rpc(&rpc_url, "getblockchaininfo", json!([])).ok());
        json_rpc(&rpc_url, "createwallet", json!(["miner"])).unwrap();
        let miner = json_rpc(&rpc_url, "getnewaddress", json!([])).unwrap();
        let bitcoind = Self {
            _process: process,
            rpc_url,
            p2p: SocketAddr::from(([127, 0, 0, 1], p2p)),
            miner: miner.as_str().unwrap().to_string(),
        };
        // Coinbase outputs can be spent after 100 blocks.
        bitcoind.mine(101);
        bitcoind
    }

    fn rpc(&self, method: &str, params: Value) -> Value {
        json_rpc(&self.rpc_url, method, params).unwrap()
    }

    fn mine(&self, blocks: u32) {
        self.rpc("generatetoaddress", json!([blocks, self.miner]));
    }

    fn send(&self, address: &str, btc: &str) {
        self.rpc("sendtoaddress", json!([address, btc]));
    }
}

#[test]
fn only_controllers_configure_payments_and_unconfigured_assets_are_refused() {
    let ledger = Ledger::install(PocketIc::new());
    let alice = principal(1);
    let icp = PaymentConfig {
        icp: Some(IcpPayments {
            ledger: Principal::from_text(ICP_LEDGER).unwrap(),
        }),
        ..PaymentConfig::default()
    };

    let refused: SetPaymentConfigResult = ledger.call(alice, "set_payment_config", (icp.clone(),));
    assert!(matches!(refused, Err(Error::Unauthorized(_))));
    let refused: SetRatesResult = ledger.call(alice, "set_rates", (vec![rate(Asset::Icp, DOLLAR)],));
    assert!(matches!(refused, Err(Error::Unauthorized(_))));

    let buy = |sender| -> PurchaseResult {
        ledger.call(
            sender,
            "buy_with_icp",
            (BuyWithIcpRequest {
                amount: Nat::from(E8S_PER_ICP),
            },),
        )
    };
    assert!(matches!(buy(Principal::anonymous()), Err(Error::Unauthorized(_))));
    assert!(
        matches!(buy(alice), Err(Error::NotAccepted(_))),
        "ICP is not configured"
    );
    let configured: SetPaymentConfigResult = ledger.call(ledger.controller, "set_payment_config", (icp.clone(),));
    assert_eq!(configured, Ok(()));
    assert!(matches!(buy(alice), Err(Error::NotAccepted(_))), "ICP has no rate");

    let claim_btc: PurchaseResult = ledger.call(alice, "claim_btc", ());
    assert!(matches!(claim_btc, Err(Error::NotAccepted(_))));
    let btc_address: DepositAddressResult = ledger.call(alice, "btc_deposit_address", ());
    assert!(matches!(btc_address, Err(Error::NotAccepted(_))));
    let claim_eth: PurchaseResult = ledger.call(
        alice,
        "claim_eth",
        (ClaimEthRequest {
            tx_hash: format!("0x{}", "ab".repeat(32)),
        },),
    );
    assert!(matches!(claim_eth, Err(Error::NotAccepted(_))));

    let bad_confirmations = PaymentConfig {
        bitcoin: Some(BitcoinPayments {
            network: BitcoinNetwork::Regtest,
            ecdsa_key_name: ECDSA_KEY.to_string(),
            min_confirmations: 0,
        }),
        ..icp.clone()
    };
    let refused: SetPaymentConfigResult = ledger.call(ledger.controller, "set_payment_config", (bad_confirmations,));
    assert!(matches!(refused, Err(Error::InvalidArgument(_))));
    let bad_contract = PaymentConfig {
        ethereum: Some(EthereumPayments {
            rpc_url: "https://example.com".to_string(),
            chain_id: 1,
            ecdsa_key_name: ECDSA_KEY.to_string(),
            usdc_contract: "USDC".to_string(),
            usdt_contract: USDT.to_string(),
        }),
        ..icp.clone()
    };
    let refused: SetPaymentConfigResult = ledger.call(ledger.controller, "set_payment_config", (bad_contract,));
    assert!(matches!(refused, Err(Error::InvalidArgument(_))));

    let stored = query_candid_as::<_, (PaymentConfig,)>(&ledger.pic, ledger.id, alice, "payment_config", ())
        .unwrap()
        .0;
    assert_eq!(stored, icp);
}

#[derive(CandidType)]
struct Account {
    owner: Principal,
    subaccount: Option<Vec<u8>>,
}

#[derive(CandidType)]
struct TransferArg {
    from_subaccount: Option<Vec<u8>>,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[derive(CandidType)]
struct ApproveArgs {
    from_subaccount: Option<Vec<u8>>,
    spender: Account,
    amount: Nat,
    expected_allowance: Option<Nat>,
    expires_at: Option<u64>,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

fn account(owner: Principal) -> Account {
    Account {
        owner,
        subaccount: None,
    }
}

#[test]
fn buying_with_icp_settles_on_the_icp_ledger() {
    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_application_subnet()
        .with_icp_features(IcpFeatures {
            icp_token: Some(IcpFeaturesConfig::DefaultConfig),
            ..IcpFeatures::default()
        })
        .build();
    let ledger = Ledger::install(pic);
    let icp_ledger = Principal::from_text(ICP_LEDGER).unwrap();
    let alice = principal(1);
    ledger.configure(
        PaymentConfig {
            icp: Some(IcpPayments { ledger: icp_ledger }),
            ..PaymentConfig::default()
        },
        vec![rate(Asset::Icp, 5 * DOLLAR)],
    );
    let icp_balance = |owner| -> u64 {
        let balance = query_candid::<_, (Nat,)>(&ledger.pic, icp_ledger, "icrc1_balance_of", (account(owner),))
            .unwrap()
            .0;
        u64::try_from(balance.0).unwrap()
    };
    let fee = u64::try_from(
        query_candid::<_, (Nat,)>(&ledger.pic, icp_ledger, "icrc1_fee", ())
            .unwrap()
            .0
            .0,
    )
    .unwrap();

    // PocketIC funds the anonymous principal with ICP.
    let transfer = TransferArg {
        from_subaccount: None,
        to: account(alice),
        amount: Nat::from(10 * E8S_PER_ICP),
        fee: None,
        memo: None,
        created_at_time: None,
    };
    update_candid_as::<_, (Result<Nat, Reserved>,)>(
        &ledger.pic,
        icp_ledger,
        Principal::anonymous(),
        "icrc1_transfer",
        (transfer,),
    )
    .unwrap()
    .0
    .unwrap();
    let approval = ApproveArgs {
        from_subaccount: None,
        spender: account(ledger.id),
        amount: Nat::from(3 * E8S_PER_ICP + fee),
        expected_allowance: None,
        expires_at: None,
        fee: None,
        memo: None,
        created_at_time: None,
    };
    update_candid_as::<_, (Result<Nat, Reserved>,)>(&ledger.pic, icp_ledger, alice, "icrc2_approve", (approval,))
        .unwrap()
        .0
        .unwrap();

    let buy = |e8s: u64| -> PurchaseResult {
        ledger.call(alice, "buy_with_icp", (BuyWithIcpRequest { amount: Nat::from(e8s) },))
    };
    assert_eq!(buy(2 * E8S_PER_ICP), purchase(10 * DOLLAR, 10 * DOLLAR), "2 ICP at $5");
    assert_eq!(icp_balance(ledger.id), 2 * E8S_PER_ICP);
    assert_eq!(icp_balance(alice), 10 * E8S_PER_ICP - 2 * E8S_PER_ICP - 2 * fee);

    assert!(
        matches!(buy(5 * E8S_PER_ICP), Err(Error::PaymentFailed(_))),
        "more than the remaining allowance"
    );
    assert_eq!(ledger.credits(alice), Some(Int::from(10 * DOLLAR)));
    assert_eq!(icp_balance(ledger.id), 2 * E8S_PER_ICP);

    assert_eq!(
        buy(E8S_PER_ICP / 2),
        purchase(250 * CENT, 1_250 * CENT),
        "0.5 ICP at $5"
    );
    assert_eq!(icp_balance(ledger.id), 5 * E8S_PER_ICP / 2);

    // A credit, or a balance after it, beyond i64::MAX is refused before any ICP moves.
    assert!(
        matches!(buy(2_000_000_000_000_000_000), Err(Error::InvalidArgument(_))),
        "a credit of 10^19 microcents"
    );
    assert!(
        matches!(buy(i64::MAX as u64 / 5), Err(Error::InvalidArgument(_))),
        "a credit that fits, on top of the $12.50 balance"
    );
    assert_eq!(icp_balance(ledger.id), 5 * E8S_PER_ICP / 2);
    assert_eq!(ledger.credits(alice), Some(Int::from(1_250 * CENT)));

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
        charge(13 * DOLLAR),
        Err(Error::InsufficientBalance(Int::from(1_250 * CENT)))
    );
    assert_eq!(charge(1_250 * CENT), Ok(Int::from(0)));
    assert_eq!(charge(1), Err(Error::InsufficientBalance(Int::from(0))));
}

#[test]
fn buying_with_btc_settles_on_regtest() {
    let bitcoind = Bitcoind::start();
    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_test_threshold_keys_subnet()
        .with_bitcoin_subnet()
        .with_application_subnet()
        .with_bitcoind_addr(bitcoind.p2p)
        .with_icp_features(IcpFeatures {
            bitcoin: Some(IcpFeaturesConfig::DefaultConfig),
            ..IcpFeatures::default()
        })
        .build();
    // bitcoind stamps blocks with the real time.
    pic.set_time(SystemTime::now().into());
    let ledger = Ledger::install(pic);
    ledger.configure(
        PaymentConfig {
            bitcoin: Some(BitcoinPayments {
                network: BitcoinNetwork::Regtest,
                ecdsa_key_name: ECDSA_KEY.to_string(),
                min_confirmations: 2,
            }),
            ..PaymentConfig::default()
        },
        vec![rate(Asset::Btc, 100_000 * DOLLAR)],
    );
    let (alice, bob) = (principal(1), principal(2));
    let address = |account| -> String {
        let address: DepositAddressResult = ledger.call(account, "btc_deposit_address", ());
        address.unwrap()
    };
    let deposit = address(alice);
    assert!(deposit.starts_with("bcrt1q"), "{deposit}");
    assert_eq!(address(alice), deposit);
    assert_ne!(address(bob), deposit);

    let bitcoin_canister = Principal::from_text(BITCOIN_CANISTER).unwrap();
    let wait_for_outputs = |count: usize, min_confirmations: u32| {
        eventually("the Bitcoin canister to see the deposit", || {
            ledger.pic.tick();
            let request = GetUtxosRequest {
                address: deposit.clone(),
                network: Network::Regtest.into(),
                filter: Some(UtxosFilterInRequest::MinConfirmations(min_confirmations)),
            };
            let response = query_candid::<_, (GetUtxosResponse,)>(
                &ledger.pic,
                bitcoin_canister,
                "bitcoin_get_utxos_query",
                (request,),
            )
            .ok()?
            .0;
            (response.utxos.len() == count).then_some(())
        })
    };
    let claim = |account| -> PurchaseResult { ledger.call(account, "claim_btc", ()) };

    bitcoind.send(&deposit, "0.5");
    bitcoind.mine(1);
    wait_for_outputs(1, 1);
    assert_eq!(
        claim(alice),
        Err(Error::NothingToClaim),
        "one confirmation is not enough"
    );

    bitcoind.mine(1);
    wait_for_outputs(1, 2);
    assert_eq!(claim(bob), Err(Error::NothingToClaim), "the deposit is not bob's");
    assert_eq!(
        claim(alice),
        purchase(50_000 * DOLLAR, 50_000 * DOLLAR),
        "0.5 BTC at $100,000"
    );
    assert_eq!(claim(alice), Err(Error::NothingToClaim), "a deposit is credited once");

    bitcoind.send(&deposit, "0.0012345");
    bitcoind.mine(2);
    wait_for_outputs(2, 2);
    assert_eq!(
        claim(alice),
        purchase(12_345 * CENT, 5_012_345 * CENT),
        "only the new output is credited: 123,450 sat at $100,000"
    );
}

#[test]
fn buying_with_eth_usdc_and_usdt_settles_on_an_anvil_devnet() {
    let anvil = Anvil::start();
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let ledger = Ledger::install(pic);
    ledger.configure(
        PaymentConfig {
            ethereum: Some(EthereumPayments {
                rpc_url: anvil.url.clone(),
                chain_id: 31337,
                ecdsa_key_name: ECDSA_KEY.to_string(),
                usdc_contract: USDC.to_string(),
                usdt_contract: USDT.to_string(),
            }),
            ..PaymentConfig::default()
        },
        vec![
            rate(Asset::Eth, 3_000 * DOLLAR),
            rate(Asset::Usdc, DOLLAR),
            rate(Asset::Usdt, DOLLAR),
        ],
    );
    let (alice, bob) = (principal(1), principal(2));
    let address = |account| -> String {
        let address: DepositAddressResult = ledger.call(account, "eth_deposit_address", ());
        address.unwrap()
    };
    let deposit = address(alice);
    assert!(deposit.starts_with("0x") && deposit.len() == 42, "{deposit}");
    assert_eq!(address(alice), deposit);
    assert_ne!(address(bob), deposit);
    let claim = |account, tx_hash: &str| -> PurchaseResult {
        ledger.call_answering_outcalls(
            account,
            "claim_eth",
            ClaimEthRequest {
                tx_hash: tx_hash.to_string(),
            },
        )
    };

    // 0.01 ETH.
    let eth = anvil.send(json!({ "to": deposit, "value": "0x2386f26fc10000" }));
    assert!(
        matches!(claim(alice, &eth), Err(Error::PaymentFailed(reason)) if reason.contains("not finalized")),
        "an unfinalized payment is not credited"
    );
    anvil.finalize();
    assert_eq!(claim(bob, &eth), Err(Error::NothingToClaim), "the payment is not bob's");
    assert_eq!(
        claim(alice, &eth),
        purchase(30 * DOLLAR, 30 * DOLLAR),
        "0.01 ETH at $3,000"
    );
    assert_eq!(
        claim(alice, &eth),
        Err(Error::NothingToClaim),
        "a payment is credited once"
    );

    let usdc = anvil.send_tokens(USDC, &deposit, 25_000_000);
    let usdt = anvil.send_tokens(USDT, &deposit, 4_500_000);
    let unknown = anvil.send_tokens(UNKNOWN_TOKEN, &deposit, 1_000_000);
    anvil.finalize();
    assert_eq!(claim(alice, &usdc), purchase(25 * DOLLAR, 55 * DOLLAR), "25 USDC");
    assert_eq!(claim(alice, &usdt), purchase(450 * CENT, 5_950 * CENT), "4.5 USDT");
    assert_eq!(
        claim(alice, &unknown),
        Err(Error::NothingToClaim),
        "a token the ledger does not take"
    );
    assert!(matches!(
        claim(alice, &format!("0x{}", "00".repeat(32))),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.credits(alice), Some(Int::from(5_950 * CENT)));
}
