//! The ledger canister on PocketIC: who may grant, who may charge, who may read a balance, and what
//! survives an upgrade.
//! teeVM's own tests charge it end to end.
//!
//! They need the canister build; `scripts/test.sh` builds it and runs everything.

mod common;

use std::{
    borrow::Cow,
    time::{Duration, Instant},
};

use candid::{CandidType, Int, Nat, Principal, decode_one, encode_args};
use common::{ledger_base_wasm, ledger_c15fc01_wasm, ledger_main_wasm, ledger_wasm, principal};
use ic_stable_structures::{
    DefaultMemoryImpl, StableBTreeMap, Storable,
    memory_manager::{MemoryId, MemoryManager},
    storable::Bound,
};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, common::rest::BlobCompression, query_candid_as, update_candid_as,
};
use teevm_ledger_api::{
    BASE_CHAIN_ID, BASE_USDC_CONTRACT, BalanceResult, BasePayments, ChargeRequest, ChargerSetResult,
    ClaimDepositsForRequest, ClaimDepositsRequest, ClaimerResult, DOLLAR, DelegatedPurchaseResult,
    DepositAddressesResult, Error, EthereumPayments, GrantRequest, POINTLESS_CLAIM_FEE, PaymentChain, PaymentConfig,
    PaymentConfigResult, PurchaseResult, SetClaimerResult, SetPaymentConfigResult, SetWatcherWebhookResult,
    TEEVM_ID_VAR, WatcherWebhookConfig, WatcherWebhookResult,
};

fn unauthorized<T: std::fmt::Debug>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Unauthorized(_)))
}

struct Ledger {
    pic: PocketIc,
    id: Principal,
    controller: Principal,
}

impl Ledger {
    /// Installs the ledger. `teevm` stands in for the teeVM canister: its calls may charge.
    fn install(teevm: Option<Principal>) -> Self {
        Self::install_wasm(teevm, ledger_wasm())
    }

    fn install_wasm(teevm: Option<Principal>, wasm: Vec<u8>) -> Self {
        let pic = PocketIc::new();
        let controller = principal(0xC0);
        let settings = CanisterSettings {
            environment_variables: teevm.map(|teevm| {
                vec![EnvironmentVariable {
                    name: TEEVM_ID_VAR.to_string(),
                    value: teevm.to_text(),
                }]
            }),
            ..CanisterSettings::default()
        };
        let id = pic.create_canister_with_settings(Some(controller), Some(settings));
        pic.install_canister(id, wasm, encode_args(()).unwrap(), Some(controller));
        Self { pic, id, controller }
    }

    fn grant(&self, sender: Principal, account: Principal, amount: u64) -> BalanceResult {
        let request = GrantRequest {
            account,
            amount: Nat::from(amount),
        };
        update_candid_as::<_, (BalanceResult,)>(&self.pic, self.id, sender, "grant", (request,))
            .unwrap()
            .0
    }

    fn charge(&self, sender: Principal, account: Principal, amount: u64) -> BalanceResult {
        let request = ChargeRequest {
            account,
            amount: Nat::from(amount),
        };
        update_candid_as::<_, (BalanceResult,)>(&self.pic, self.id, sender, "charge", (request,))
            .unwrap()
            .0
    }

    fn settle(&self, sender: Principal, account: Principal, reserved: u64, used: u64) -> BalanceResult {
        let request = teevm_ledger_api::SettleRequest {
            account,
            reserved: Nat::from(reserved),
            used: Nat::from(used),
        };
        update_candid_as::<_, (BalanceResult,)>(&self.pic, self.id, sender, "settle", (request,))
            .unwrap()
            .0
    }

    fn authorize(&self, sender: Principal, charger: Principal) -> ChargerSetResult {
        update_candid_as::<_, (ChargerSetResult,)>(&self.pic, self.id, sender, "authorize_charger", (charger,))
            .unwrap()
            .0
    }

    fn revoke(&self, sender: Principal, charger: Principal) -> ChargerSetResult {
        update_candid_as::<_, (ChargerSetResult,)>(&self.pic, self.id, sender, "revoke_charger", (charger,))
            .unwrap()
            .0
    }

    fn balance_as(&self, sender: Principal, account: Principal) -> BalanceResult {
        query_candid_as::<_, (BalanceResult,)>(&self.pic, self.id, sender, "balance_of", (account,))
            .unwrap()
            .0
    }

    /// The account's balance, read as a controller.
    fn balance(&self, account: Principal) -> Option<Int> {
        match self.balance_as(self.controller, account) {
            Ok(balance) => Some(balance),
            Err(Error::NoAccount) => None,
            Err(error) => panic!("a controller reads every balance: {error:?}"),
        }
    }

    fn claim(&self, sender: Principal, tx_hashes: Vec<String>) -> PurchaseResult {
        update_candid_as::<_, (PurchaseResult,)>(&self.pic, self.id, sender, "claim_deposits", (tx_hashes,))
            .unwrap()
            .0
    }

    /// The claim's result. Fails if the call makes an HTTPS outcall.
    fn claim_seeing_no_outcall(&self, sender: Principal, tx_hashes: Vec<String>) -> PurchaseResult {
        let message = self
            .pic
            .submit_call(self.id, sender, "claim_deposits", encode_args((tx_hashes,)).unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let requests = self.pic.get_canister_http();
            assert!(requests.is_empty(), "the claim made an HTTPS outcall");
            if let Some(reply) = self.pic.ingress_status(message.clone()) {
                return decode_one(&reply.expect("claim_deposits trapped")).unwrap();
            }
            assert!(Instant::now() < deadline, "claim_deposits did not finish");
            self.pic.tick();
        }
    }

    fn config(&self) -> PaymentConfig {
        let config =
            query_candid_as::<_, (PaymentConfigResult,)>(&self.pic, self.id, self.controller, "payment_config", ())
                .unwrap()
                .0;
        config.expect("a controller reads the payment config")
    }

    fn set_claimer(&self, sender: Principal, claimer: Option<Principal>) -> SetClaimerResult {
        update_candid_as::<_, (SetClaimerResult,)>(&self.pic, self.id, sender, "set_claimer", (claimer,))
            .unwrap()
            .0
    }

    fn claimer_as(&self, sender: Principal) -> ClaimerResult {
        query_candid_as::<_, (ClaimerResult,)>(&self.pic, self.id, sender, "claimer", ())
            .unwrap()
            .0
    }

    fn set_watcher_webhook(&self, sender: Principal, config: Option<WatcherWebhookConfig>) -> SetWatcherWebhookResult {
        update_candid_as::<_, (SetWatcherWebhookResult,)>(&self.pic, self.id, sender, "set_watcher_webhook", (config,))
            .unwrap()
            .0
    }

    fn watcher_webhook_as(&self, sender: Principal) -> WatcherWebhookResult {
        query_candid_as::<_, (WatcherWebhookResult,)>(&self.pic, self.id, sender, "watcher_webhook", ())
            .unwrap()
            .0
    }

    fn deposit_addresses_since_as(&self, sender: Principal, since_seq: u64, limit: u32) -> DepositAddressesResult {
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

    fn claim_for_seeing_no_outcall(
        &self,
        sender: Principal,
        account: Principal,
        tx_hashes: Vec<String>,
    ) -> DelegatedPurchaseResult {
        let message = self
            .pic
            .submit_call(
                self.id,
                sender,
                "claim_deposits_for",
                encode_args((account, tx_hashes)).unwrap(),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let requests = self.pic.get_canister_http();
            assert!(requests.is_empty(), "claim_deposits_for made an HTTPS outcall");
            if let Some(reply) = self.pic.ingress_status(message.clone()) {
                return decode_one(&reply.expect("claim_deposits_for trapped")).unwrap();
            }
            assert!(Instant::now() < deadline, "claim_deposits_for did not finish");
            self.pic.tick();
        }
    }

    fn claim_for_on_seeing_no_outcall(
        &self,
        sender: Principal,
        account: Principal,
        chain: PaymentChain,
        tx_hashes: Vec<String>,
    ) -> DelegatedPurchaseResult {
        let request = ClaimDepositsForRequest {
            account,
            chain,
            tx_hashes,
        };
        let message = self
            .pic
            .submit_call(
                self.id,
                sender,
                "claim_deposits_for_on",
                encode_args((request,)).unwrap(),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let requests = self.pic.get_canister_http();
            assert!(requests.is_empty(), "claim_deposits_for_on made an HTTPS outcall");
            if let Some(reply) = self.pic.ingress_status(message.clone()) {
                return decode_one(&reply.expect("claim_deposits_for_on trapped")).unwrap();
            }
            assert!(Instant::now() < deadline, "claim_deposits_for_on did not finish");
            self.pic.tick();
        }
    }
}

fn fee() -> i64 {
    i64::try_from(POINTLESS_CLAIM_FEE).unwrap()
}

fn ethereum_config() -> PaymentConfig {
    PaymentConfig {
        ethereum: Some(EthereumPayments {
            rpc_url: "https://example.com".to_string(),
            chain_id: 1,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: format!("0x{}", "11".repeat(20)),
            usdt_contract: format!("0x{}", "22".repeat(20)),
        }),
        base: None,
    }
}

#[test]
fn only_controllers_can_grant() {
    let teevm = principal(0x7E);
    let (stranger, alice) = (principal(2), principal(3));
    let ledger = Ledger::install(Some(teevm));

    assert!(unauthorized(ledger.grant(stranger, alice, DOLLAR)));
    assert!(unauthorized(ledger.grant(Principal::anonymous(), alice, DOLLAR)));
    assert!(unauthorized(ledger.grant(teevm, alice, DOLLAR)), "teeVM cannot grant");
    assert_eq!(ledger.balance(alice), None);
    assert_eq!(ledger.grant(ledger.controller, alice, DOLLAR), Ok(Int::from(DOLLAR)));
    assert!(
        unauthorized(ledger.grant(alice, alice, DOLLAR)),
        "an account with credits cannot grant itself more"
    );
    assert_eq!(
        ledger.grant(ledger.controller, alice, DOLLAR),
        Ok(Int::from(2 * DOLLAR))
    );
    assert_eq!(ledger.balance(alice), Some(Int::from(2 * DOLLAR)));
}

#[test]
fn only_the_teevm_canister_can_charge() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    ledger.grant(ledger.controller, alice, DOLLAR).unwrap();

    assert!(unauthorized(ledger.charge(alice, alice, 1)));
    assert!(unauthorized(ledger.charge(ledger.controller, alice, 1)));
    assert_eq!(ledger.charge(teevm, alice, 1), Ok(Int::from(DOLLAR - 1)));
    assert_eq!(ledger.charge(teevm, principal(4), 1), Err(Error::NoAccount));

    let unwired = Ledger::install(None);
    unwired.grant(unwired.controller, alice, DOLLAR).unwrap();
    assert!(unauthorized(unwired.charge(teevm, alice, 1)));
    assert_eq!(unwired.balance(alice), Some(Int::from(DOLLAR)));
}

#[test]
fn only_an_authorized_charger_can_settle_and_only_its_reservation() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));

    assert!(unauthorized(ledger.settle(alice, alice, 1, 0)));
    assert!(unauthorized(ledger.settle(ledger.controller, alice, 1, 0)));
    assert!(matches!(
        ledger.settle(teevm, alice, 1, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), None, "settling does not open an account");

    ledger.grant(ledger.controller, alice, DOLLAR).unwrap();
    assert!(matches!(
        ledger.settle(teevm, alice, 5, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        ledger.balance(alice),
        Some(Int::from(DOLLAR)),
        "a settle with no reservation writes nothing"
    );
    assert_eq!(ledger.charge(teevm, alice, 10), Ok(Int::from(DOLLAR - 10)));
    assert_eq!(ledger.settle(teevm, alice, 10, 6), Ok(Int::from(DOLLAR - 6)));
    assert!(matches!(
        ledger.settle(teevm, alice, 7, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(DOLLAR - 6)));
    assert!(matches!(
        ledger.settle(teevm, alice, 0, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(DOLLAR - 6)));

    let unwired = Ledger::install(None);
    unwired.grant(unwired.controller, alice, DOLLAR).unwrap();
    assert!(unauthorized(unwired.settle(teevm, alice, 1, 0)));
    assert_eq!(unwired.balance(alice), Some(Int::from(DOLLAR)));
}

#[test]
fn a_second_charger_shares_one_balance_and_its_own_reservation() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let stranger = principal(2);
    let ledger = Ledger::install(Some(teevm));
    let signer = ledger.pic.create_canister();
    ledger.grant(ledger.controller, alice, 100).unwrap();

    assert!(unauthorized(ledger.charge(stranger, alice, 1)));
    assert!(unauthorized(ledger.charge(signer, alice, 1)));
    assert!(unauthorized(ledger.authorize(alice, signer)));
    assert!(unauthorized(ledger.authorize(teevm, signer)));
    assert!(matches!(
        ledger.authorize(ledger.controller, principal(9)),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.authorize(ledger.controller, Principal::anonymous()),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.authorize(ledger.controller, Principal::management_canister()),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(100)));

    assert_eq!(ledger.authorize(ledger.controller, signer), Ok(()));
    assert_eq!(ledger.authorize(ledger.controller, signer), Ok(()));
    assert!(matches!(
        ledger.charge(signer, alice, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.charge(signer, principal(8), 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(100)));
    assert_eq!(ledger.charge(signer, alice, 40), Ok(Int::from(60)));
    assert_eq!(ledger.charge(teevm, alice, 50), Ok(Int::from(10)));
    assert!(matches!(
        ledger.charge(signer, alice, 11),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        ledger.balance(alice),
        Some(Int::from(10)),
        "a short balance writes nothing"
    );

    assert!(matches!(
        ledger.settle(signer, alice, 41, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(10)));
    assert!(matches!(
        ledger.settle(signer, alice, 50, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        ledger.balance(alice),
        Some(Int::from(10)),
        "the signer cannot settle teeVM's reservation"
    );
    assert_eq!(ledger.settle(teevm, alice, 50, 0), Ok(Int::from(60)));
    assert!(matches!(
        ledger.settle(teevm, alice, 1, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.settle(signer, alice, 40, 0), Ok(Int::from(100)));
    assert_eq!(ledger.balance(alice), Some(Int::from(100)));

    assert_eq!(ledger.charge(signer, alice, 15), Ok(Int::from(85)));
    assert_eq!(ledger.revoke(ledger.controller, signer), Ok(()));
    assert_eq!(ledger.revoke(ledger.controller, signer), Ok(()));
    assert!(unauthorized(ledger.charge(signer, alice, 1)));
    assert_eq!(ledger.balance(alice), Some(Int::from(85)));
    assert_eq!(ledger.settle(signer, alice, 15, 0), Ok(Int::from(100)));

    assert!(
        matches!(
            ledger.authorize(ledger.controller, teevm),
            Err(Error::InvalidArgument(_))
        ),
        "this teeVM stand-in is a self-authenticating principal, so it is not added to the set"
    );
    assert_eq!(ledger.revoke(ledger.controller, teevm), Ok(()));
    assert_eq!(ledger.charge(teevm, alice, 5), Ok(Int::from(95)));
    assert_eq!(ledger.balance(alice), Some(Int::from(95)));
}

#[test]
fn retired_scan_and_admitted_run_records_do_not_authorize_a_charger() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let claimant = principal(9);
    let ledger = Ledger::install(Some(teevm));
    ledger.pic.set_stable_memory(
        ledger.id,
        retired_scan_memory(alice, claimant),
        BlobCompression::NoCompression,
    );

    assert!(unauthorized(ledger.charge(claimant, alice, 1)));
    assert_eq!(ledger.balance(alice), Some(Int::from(DOLLAR)));
    assert_eq!(ledger.charge(teevm, alice, 1), Ok(Int::from(DOLLAR - 1)));
}

#[test]
fn a_revoked_charger_settles_its_reservation_and_cannot_charge() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let stranger = principal(2);
    let ledger = Ledger::install(Some(teevm));
    let signer = ledger.pic.create_canister();
    ledger.grant(ledger.controller, alice, 100).unwrap();

    assert!(unauthorized(ledger.charge(signer, alice, 1)));
    assert!(unauthorized(ledger.settle(stranger, alice, 1, 0)));
    assert!(unauthorized(ledger.settle(signer, alice, 1, 0)));

    assert_eq!(ledger.authorize(ledger.controller, signer), Ok(()));
    assert_eq!(ledger.charge(signer, alice, 40), Ok(Int::from(60)));
    assert_eq!(ledger.revoke(ledger.controller, signer), Ok(()));

    assert!(unauthorized(ledger.charge(signer, alice, 1)));
    assert_eq!(ledger.balance(alice), Some(Int::from(60)));
    assert!(matches!(
        ledger.settle(signer, alice, 41, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.settle(signer, alice, 40, 41),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(60)));
    assert!(unauthorized(ledger.settle(signer, principal(8), 1, 0)));
    assert_eq!(ledger.settle(signer, alice, 10, 0), Ok(Int::from(70)));

    assert_eq!(ledger.authorize(ledger.controller, signer), Ok(()));
    assert_eq!(ledger.charge(signer, alice, 5), Ok(Int::from(65)));
    assert_eq!(
        ledger.balance(alice),
        Some(Int::from(65)),
        "re-authorizing keeps the reserved amount"
    );
    assert!(matches!(
        ledger.settle(signer, alice, 36, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(65)));
    assert_eq!(ledger.revoke(ledger.controller, signer), Ok(()));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert!(unauthorized(ledger.charge(signer, alice, 1)));
    assert!(unauthorized(ledger.settle(stranger, alice, 1, 0)));
    assert!(matches!(
        ledger.settle(signer, alice, 36, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(65)));
    assert_eq!(ledger.settle(signer, alice, 35, 35), Ok(Int::from(65)));
    assert!(unauthorized(ledger.settle(signer, alice, 1, 0)));
    assert_eq!(ledger.balance(alice), Some(Int::from(65)));
}

#[test]
fn an_authorized_charger_and_its_reservation_survive_upgrade() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    let signer = ledger.pic.create_canister();
    assert_eq!(ledger.authorize(ledger.controller, signer), Ok(()));
    ledger.grant(ledger.controller, alice, 50).unwrap();
    assert_eq!(ledger.charge(signer, alice, 20), Ok(Int::from(30)));
    assert_eq!(ledger.charge(teevm, alice, 10), Ok(Int::from(20)));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert!(unauthorized(ledger.charge(principal(2), alice, 1)));
    assert_eq!(ledger.balance(alice), Some(Int::from(20)));
    assert!(matches!(
        ledger.settle(teevm, alice, 11, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(20)));
    assert_eq!(ledger.settle(signer, alice, 20, 0), Ok(Int::from(40)));
    assert_eq!(ledger.settle(teevm, alice, 10, 10), Ok(Int::from(40)));
    assert_eq!(ledger.balance(alice), Some(Int::from(40)));
    assert!(matches!(
        ledger.settle(teevm, alice, 10, 0),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn only_the_account_a_controller_or_teevm_can_read_a_balance() {
    let teevm = principal(0x7E);
    let (alice, bob) = (principal(3), principal(4));
    let ledger = Ledger::install(Some(teevm));
    ledger.grant(ledger.controller, alice, DOLLAR).unwrap();

    for reader in [alice, ledger.controller, teevm] {
        assert_eq!(ledger.balance_as(reader, alice), Ok(Int::from(DOLLAR)), "{reader}");
    }
    assert!(unauthorized(ledger.balance_as(bob, alice)));
    assert!(unauthorized(ledger.balance_as(Principal::anonymous(), alice)));
    assert_eq!(ledger.balance_as(bob, bob), Err(Error::NoAccount));
    assert!(
        unauthorized(ledger.balance_as(bob, principal(5))),
        "nobody else learns whether an account exists"
    );
}

#[test]
fn balances_survive_upgrade() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    let configured: SetPaymentConfigResult = update_candid_as::<_, (SetPaymentConfigResult,)>(
        &ledger.pic,
        ledger.id,
        ledger.controller,
        "set_payment_config",
        (ethereum_config(),),
    )
    .unwrap()
    .0;
    assert_eq!(configured, Ok(()));
    ledger.grant(ledger.controller, alice, 1).unwrap();
    assert_eq!(
        ledger.claim_seeing_no_outcall(alice, Vec::new()),
        Err(Error::NothingToClaim)
    );
    assert_eq!(ledger.balance(alice), Some(Int::from(1)));
    let hash = format!("0x{}", "ab".repeat(32));
    assert!(matches!(ledger.claim(alice, vec![hash]), Err(Error::PaymentFailed(_))));
    let debt = Int::from(1 - fee());

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert_eq!(ledger.balance(alice), Some(debt.clone()));
    assert!(matches!(ledger.charge(teevm, alice, 1), Err(Error::InvalidArgument(_))));
    assert_eq!(ledger.balance(alice), Some(debt));
}

#[test]
fn an_upgrade_from_8719e40_decodes_accounts_and_an_empty_payment_config() {
    let alice = principal(3);
    let ledger = Ledger::install_wasm(Some(principal(0x7E)), ledger_base_wasm());
    assert_eq!(ledger.grant(ledger.controller, alice, DOLLAR), Ok(Int::from(DOLLAR)));
    assert_eq!(ledger.config(), PaymentConfig::default());

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert_eq!(ledger.balance(alice), Some(Int::from(DOLLAR)));
    assert_eq!(ledger.config().ethereum, None, "no payment config was stored");
    assert_eq!(ledger.config().base, None);
    assert!(matches!(ledger.claim(alice, Vec::new()), Err(Error::NotAccepted(_))));
    assert_eq!(
        ledger.balance(alice),
        Some(Int::from(DOLLAR)),
        "payments off do not debit"
    );
}

#[test]
fn an_upgrade_from_main_preserves_ethereum_config_and_balances() {
    #[derive(CandidType)]
    struct MainPaymentConfig {
        ethereum: Option<EthereumPayments>,
    }

    let alice = principal(3);
    let ledger = Ledger::install_wasm(Some(principal(0x7E)), ledger_main_wasm());
    let eth = EthereumPayments {
        rpc_url: "https://eth.example".to_string(),
        chain_id: 1,
        ecdsa_key_name: "key_1".to_string(),
        usdc_contract: format!("0x{}", "11".repeat(20)),
        usdt_contract: format!("0x{}", "22".repeat(20)),
    };
    let configured: SetPaymentConfigResult = update_candid_as::<_, (SetPaymentConfigResult,)>(
        &ledger.pic,
        ledger.id,
        ledger.controller,
        "set_payment_config",
        (MainPaymentConfig {
            ethereum: Some(eth.clone()),
        },),
    )
    .unwrap()
    .0;
    assert_eq!(configured, Ok(()));
    assert_eq!(ledger.grant(ledger.controller, alice, DOLLAR), Ok(Int::from(DOLLAR)));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert_eq!(ledger.balance(alice), Some(Int::from(DOLLAR)));
    assert_eq!(
        ledger.config(),
        PaymentConfig {
            ethereum: Some(eth),
            base: None,
        }
    );
    let base_claim: PurchaseResult = update_candid_as::<_, (PurchaseResult,)>(
        &ledger.pic,
        ledger.id,
        alice,
        "claim_deposits_on",
        (ClaimDepositsRequest {
            chain: PaymentChain::Base,
            tx_hashes: Vec::new(),
        },),
    )
    .unwrap()
    .0;
    assert_eq!(
        base_claim,
        Err(Error::NotAccepted("Base payments are not configured".to_string()))
    );
    assert_eq!(
        ledger.balance(alice),
        Some(Int::from(DOLLAR)),
        "unconfigured Base does not debit"
    );
}

#[test]
fn a_pointless_claim_charges_zero_and_negative_balances() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    let configured: SetPaymentConfigResult = update_candid_as::<_, (SetPaymentConfigResult,)>(
        &ledger.pic,
        ledger.id,
        ledger.controller,
        "set_payment_config",
        (ethereum_config(),),
    )
    .unwrap()
    .0;
    assert_eq!(configured, Ok(()));

    assert_eq!(ledger.balance(alice), None);
    assert_eq!(
        ledger.claim_seeing_no_outcall(alice, Vec::new()),
        Err(Error::NothingToClaim)
    );
    assert!(matches!(
        ledger.claim_seeing_no_outcall(alice, vec!["0x12".to_string()]),
        Err(Error::InvalidArgument(_))
    ));
    let too_many: Vec<String> = (0..21_u32).map(|i| format!("0x{i:064x}")).collect();
    assert!(matches!(
        ledger.claim_seeing_no_outcall(alice, too_many.clone()),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), None);
    assert!(matches!(
        ledger.claim(Principal::anonymous(), Vec::new()),
        Err(Error::Unauthorized(_))
    ));
    assert_eq!(ledger.balance(Principal::anonymous()), None);

    let bob = principal(4);
    assert_eq!(
        ledger.grant(ledger.controller, bob, POINTLESS_CLAIM_FEE),
        Ok(Int::from(POINTLESS_CLAIM_FEE))
    );
    assert_eq!(ledger.charge(teevm, bob, POINTLESS_CLAIM_FEE), Ok(Int::from(0)));
    assert_eq!(
        ledger.claim_seeing_no_outcall(bob, Vec::new()),
        Err(Error::NothingToClaim)
    );
    assert!(matches!(
        ledger.claim_seeing_no_outcall(bob, vec!["0x12".to_string()]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.claim_seeing_no_outcall(bob, too_many),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        ledger.balance(bob),
        Some(Int::from(0)),
        "invalid or empty tx_hashes are rejected before debiting"
    );

    let hash = format!("0x{}", "ab".repeat(32));
    assert!(matches!(
        ledger.claim(bob, vec![hash.clone()]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(ledger.balance(bob), Some(Int::from(-fee())), "a zero balance pays");
    assert!(matches!(
        ledger.claim_seeing_no_outcall(bob, vec![hash.clone()]),
        Err(Error::PaymentFailed(_))
    ));
    assert_eq!(
        ledger.balance(bob),
        Some(Int::from(-fee())),
        "a rate-limited underfunded claim does not debit again"
    );
    ledger.pic.advance_time(Duration::from_secs(60));
    assert!(matches!(ledger.claim(bob, vec![hash]), Err(Error::PaymentFailed(_))));
    assert_eq!(
        ledger.balance(bob),
        Some(Int::from(-2 * fee())),
        "a negative balance pays again after cooldown"
    );
    assert!(matches!(ledger.charge(teevm, bob, 1), Err(Error::InvalidArgument(_))));
    assert_eq!(
        ledger.balance(bob),
        Some(Int::from(-2 * fee())),
        "a charge does not dig a negative balance further"
    );
}

#[test]
fn an_upgrade_keeps_the_balance_and_does_not_block_a_claim() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    let configured: SetPaymentConfigResult = update_candid_as::<_, (SetPaymentConfigResult,)>(
        &ledger.pic,
        ledger.id,
        ledger.controller,
        "set_payment_config",
        (ethereum_config(),),
    )
    .unwrap()
    .0;
    assert_eq!(configured, Ok(()));
    assert_eq!(ledger.grant(ledger.controller, alice, 1), Ok(Int::from(1)));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert_eq!(ledger.balance(alice), Some(Int::from(1)));
    let hash = format!("0x{}", "ab".repeat(32));
    assert!(matches!(ledger.claim(alice, vec![hash]), Err(Error::PaymentFailed(_))));
    assert_eq!(ledger.balance(alice), Some(Int::from(1 - fee())));
}

#[test]
fn set_claimer_claimer_and_watcher_auth_rules() {
    let teevm = principal(0x7E);
    let watcher = principal(0x55);
    let stranger = principal(0x44);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));

    assert_eq!(ledger.claimer_as(ledger.controller), Ok(None));
    assert!(unauthorized(ledger.claimer_as(stranger)));
    assert!(unauthorized(ledger.claimer_as(Principal::anonymous())));
    assert!(unauthorized(ledger.set_claimer(stranger, Some(watcher))));
    assert!(unauthorized(ledger.set_claimer(Principal::anonymous(), Some(watcher))));
    assert!(matches!(
        ledger.set_claimer(ledger.controller, Some(Principal::anonymous())),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.claimer_as(ledger.controller), Ok(None));

    assert_eq!(
        ledger.deposit_addresses_since_as(ledger.controller, 0, 10),
        Ok(Vec::new())
    );
    assert!(unauthorized(ledger.deposit_addresses_since_as(watcher, 0, 10)));
    assert!(unauthorized(ledger.deposit_addresses_since_as(stranger, 0, 10)));
    assert!(unauthorized(ledger.deposit_addresses_since_as(
        Principal::anonymous(),
        0,
        10
    )));

    assert_eq!(ledger.set_claimer(ledger.controller, Some(watcher)), Ok(()));
    assert_eq!(ledger.claimer_as(ledger.controller), Ok(Some(watcher)));
    assert!(
        unauthorized(ledger.claimer_as(watcher)),
        "only controllers can read claimer"
    );
    assert!(
        unauthorized(ledger.set_claimer(watcher, None)),
        "only controllers can clear claimer"
    );
    assert!(matches!(
        ledger.set_claimer(ledger.controller, Some(Principal::anonymous())),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.claimer_as(ledger.controller), Ok(Some(watcher)));

    assert_eq!(ledger.deposit_addresses_since_as(watcher, 0, 10), Ok(Vec::new()));
    assert_eq!(
        ledger.deposit_addresses_since_as(ledger.controller, 0, 10),
        Ok(Vec::new())
    );
    assert!(unauthorized(ledger.deposit_addresses_since_as(stranger, 0, 10)));

    let valid_hash = format!("0x{}", "ab".repeat(32));
    assert!(unauthorized(ledger.claim_for_seeing_no_outcall(
        stranger,
        alice,
        vec![valid_hash.clone()]
    )));
    assert!(unauthorized(ledger.claim_for_seeing_no_outcall(
        Principal::anonymous(),
        alice,
        vec![valid_hash.clone()]
    )));
    assert!(unauthorized(ledger.claim_for_on_seeing_no_outcall(
        stranger,
        alice,
        PaymentChain::Base,
        vec![valid_hash.clone()]
    )));
    assert!(matches!(
        ledger.claim_for_seeing_no_outcall(watcher, Principal::anonymous(), vec![valid_hash.clone()]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.claim_for_on_seeing_no_outcall(
            ledger.controller,
            Principal::anonymous(),
            PaymentChain::Base,
            vec![valid_hash.clone()]
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.claim_for_seeing_no_outcall(watcher, alice, vec![valid_hash.clone()]),
        Err(Error::NotAccepted(_))
    ));
    assert!(matches!(
        ledger.claim_for_on_seeing_no_outcall(watcher, alice, PaymentChain::Base, vec![valid_hash.clone()]),
        Err(Error::NotAccepted(_))
    ));

    let configured: SetPaymentConfigResult = update_candid_as::<_, (SetPaymentConfigResult,)>(
        &ledger.pic,
        ledger.id,
        ledger.controller,
        "set_payment_config",
        (ethereum_config(),),
    )
    .unwrap()
    .0;
    assert_eq!(configured, Ok(()));
    assert_eq!(
        ledger.claim_for_seeing_no_outcall(watcher, alice, Vec::new()),
        Err(Error::NothingToClaim)
    );
    assert!(matches!(
        ledger.claim_for_seeing_no_outcall(watcher, alice, vec!["0x12".to_string()]),
        Err(Error::InvalidArgument(_))
    ));
    let too_many: Vec<String> = (0..21_u32).map(|i| format!("0x{i:064x}")).collect();
    assert!(matches!(
        ledger.claim_for_seeing_no_outcall(watcher, alice, too_many),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), None);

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
    assert_eq!(ledger.deposit_addresses_since_as(watcher, 0, 10), Ok(Vec::new()));

    assert_eq!(ledger.set_claimer(ledger.controller, None), Ok(()));
    assert_eq!(ledger.claimer_as(ledger.controller), Ok(None));
    assert!(unauthorized(ledger.deposit_addresses_since_as(watcher, 0, 10)));
    assert!(unauthorized(ledger.claim_for_seeing_no_outcall(
        watcher,
        alice,
        vec![valid_hash]
    )));
}

#[test]
fn an_upgrade_from_c15fc01_preserves_dual_chain_config_and_balances() {
    let alice = principal(3);
    let ledger = Ledger::install_wasm(Some(principal(0x7E)), ledger_c15fc01_wasm());
    let dual = PaymentConfig {
        ethereum: Some(EthereumPayments {
            rpc_url: "https://eth.example".to_string(),
            chain_id: 1,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: format!("0x{}", "11".repeat(20)),
            usdt_contract: format!("0x{}", "22".repeat(20)),
        }),
        base: Some(BasePayments {
            rpc_url: "https://base.example".to_string(),
            chain_id: BASE_CHAIN_ID,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: BASE_USDC_CONTRACT.to_string(),
        }),
    };
    let configured: SetPaymentConfigResult = update_candid_as::<_, (SetPaymentConfigResult,)>(
        &ledger.pic,
        ledger.id,
        ledger.controller,
        "set_payment_config",
        (dual.clone(),),
    )
    .unwrap()
    .0;
    assert_eq!(configured, Ok(()));
    assert_eq!(ledger.grant(ledger.controller, alice, DOLLAR), Ok(Int::from(DOLLAR)));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert_eq!(ledger.balance(alice), Some(Int::from(DOLLAR)));
    assert_eq!(ledger.config(), dual);
    assert_eq!(ledger.claimer_as(ledger.controller), Ok(None));
    assert_eq!(ledger.watcher_webhook_as(ledger.controller), Ok(None));
    assert_eq!(
        ledger.deposit_addresses_since_as(ledger.controller, 0, 500),
        Ok(Vec::new())
    );
}

#[test]
fn set_watcher_webhook_and_query_enforce_auth_https_and_token_redaction() {
    let teevm = principal(0x7E);
    let watcher = principal(0x55);
    let stranger = principal(0x44);
    let ledger = Ledger::install(Some(teevm));

    let secret = "bearer_secret_x9K3mP7vQ2wR8zL4";
    let valid = WatcherWebhookConfig {
        url: "https://watcher.example.com/deposit-addresses".to_string(),
        bearer_token: secret.to_string(),
    };

    assert_eq!(ledger.watcher_webhook_as(ledger.controller), Ok(None));
    assert!(unauthorized(ledger.watcher_webhook_as(stranger)));
    assert!(unauthorized(ledger.watcher_webhook_as(Principal::anonymous())));
    assert!(unauthorized(ledger.set_watcher_webhook(stranger, Some(valid.clone()))));
    assert!(unauthorized(
        ledger.set_watcher_webhook(Principal::anonymous(), Some(valid.clone()))
    ));

    assert_eq!(ledger.set_claimer(ledger.controller, Some(watcher)), Ok(()));
    assert!(
        unauthorized(ledger.watcher_webhook_as(watcher)),
        "only controllers can read watcher_webhook"
    );
    assert!(
        unauthorized(ledger.set_watcher_webhook(watcher, Some(valid.clone()))),
        "only controllers can set watcher_webhook"
    );

    let http_err = ledger
        .set_watcher_webhook(
            ledger.controller,
            Some(WatcherWebhookConfig {
                url: "http://watcher.example.com/deposit-addresses".to_string(),
                bearer_token: secret.to_string(),
            }),
        )
        .unwrap_err();
    assert!(matches!(http_err, Error::InvalidArgument(_)));
    assert!(!format!("{http_err:?}").contains(secret));

    let empty_token_err = ledger
        .set_watcher_webhook(
            ledger.controller,
            Some(WatcherWebhookConfig {
                url: valid.url.clone(),
                bearer_token: String::new(),
            }),
        )
        .unwrap_err();
    assert!(matches!(empty_token_err, Error::InvalidArgument(_)));

    let bad_port_err = ledger
        .set_watcher_webhook(
            ledger.controller,
            Some(WatcherWebhookConfig {
                url: "https://watcher.example.com:bad/deposit-addresses".to_string(),
                bearer_token: secret.to_string(),
            }),
        )
        .unwrap_err();
    assert!(matches!(bad_port_err, Error::InvalidArgument(_)));
    assert!(!format!("{bad_port_err:?}").contains(secret));

    assert_eq!(
        ledger.set_watcher_webhook(ledger.controller, Some(valid.clone())),
        Ok(())
    );
    let returned = ledger.watcher_webhook_as(ledger.controller).unwrap();
    assert_eq!(returned, Some(valid.url.clone()));
    assert!(!format!("{returned:?}").contains(secret));

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();
    assert_eq!(ledger.watcher_webhook_as(ledger.controller), Ok(Some(valid.url)));

    assert_eq!(ledger.set_watcher_webhook(ledger.controller, None), Ok(()));
    assert_eq!(ledger.watcher_webhook_as(ledger.controller), Ok(None));
}

#[derive(Clone, Copy)]
struct StoredBalance(i64);

impl Storable for StoredBalance {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.0.to_be_bytes().to_vec())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        StoredBalance(i64::from_be_bytes(bytes.as_ref().try_into().unwrap()))
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 8,
        is_fixed_size: true,
    };
}

/// Memory 0 holds Alice's balance. Memories 3 and 4 hold the retired scan and admitted-run maps.
fn retired_scan_memory(alice: Principal, claimant: Principal) -> Vec<u8> {
    let raw = DefaultMemoryImpl::default();
    let manager = MemoryManager::init(raw.clone());
    {
        let mut balances: StableBTreeMap<Principal, StoredBalance, _> =
            StableBTreeMap::init(manager.get(MemoryId::new(0)));
        balances.insert(alice, StoredBalance(i64::try_from(DOLLAR).unwrap()));
        let mut scanned: StableBTreeMap<Principal, u64, _> = StableBTreeMap::init(manager.get(MemoryId::new(3)));
        scanned.insert(claimant, 1);
        let mut admitted: StableBTreeMap<Principal, u64, _> = StableBTreeMap::init(manager.get(MemoryId::new(4)));
        admitted.insert(claimant, 1);
    }
    raw.borrow().clone()
}
