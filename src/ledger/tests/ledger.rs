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

use candid::{Int, Nat, Principal, decode_one, encode_args};
use common::{ledger_base_wasm, ledger_wasm, principal};
use ic_stable_structures::{
    DefaultMemoryImpl, StableBTreeMap, Storable,
    memory_manager::{MemoryId, MemoryManager},
    storable::Bound,
};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, common::rest::BlobCompression, query_candid_as, update_candid_as,
};
use teevm_ledger_api::{
    BalanceResult, ChargeRequest, ChargerSetResult, DOLLAR, Error, EthereumPayments, GrantRequest, POINTLESS_CLAIM_FEE,
    PaymentConfig, PaymentConfigResult, PurchaseResult, SetPaymentConfigResult, TEEVM_ID_VAR,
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
}

#[test]
fn a_full_use_settle_credits_nothing() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    ledger.grant(ledger.controller, alice, 80).unwrap();
    assert_eq!(ledger.charge(teevm, alice, 80), Ok(Int::from(0)));
    assert_eq!(ledger.settle(teevm, alice, 80, 80), Ok(Int::from(0)));
    assert_eq!(ledger.balance(alice), Some(Int::from(0)));
    assert!(matches!(
        ledger.settle(teevm, alice, 80, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(0)));
}

#[test]
fn a_settle_over_the_reserved_amount_writes_nothing() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    ledger.grant(ledger.controller, alice, 30).unwrap();
    assert_eq!(ledger.charge(teevm, alice, 12), Ok(Int::from(18)));
    assert!(matches!(
        ledger.settle(teevm, alice, 13, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(18)));
    assert_eq!(ledger.settle(teevm, alice, 12, 4), Ok(Int::from(26)));
    assert_eq!(ledger.balance(alice), Some(Int::from(26)));
}

#[test]
fn a_settle_whose_used_exceeds_reserved_writes_nothing() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    ledger.grant(ledger.controller, alice, 30).unwrap();
    assert_eq!(ledger.charge(teevm, alice, 12), Ok(Int::from(18)));
    assert!(matches!(
        ledger.settle(teevm, alice, 12, 13),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ledger.settle(teevm, alice, 0, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(18)));
    assert_eq!(ledger.settle(teevm, alice, 12, 12), Ok(Int::from(18)));
}

#[test]
fn a_second_charger_cannot_settle_the_first_reservation() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    let signer = ledger.pic.create_canister();
    ledger.grant(ledger.controller, alice, 90).unwrap();
    assert_eq!(ledger.authorize(ledger.controller, signer), Ok(()));
    assert_eq!(ledger.charge(teevm, alice, 40), Ok(Int::from(50)));
    assert!(matches!(
        ledger.settle(signer, alice, 40, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(unauthorized(ledger.settle(principal(4), alice, 40, 0)));
    assert_eq!(ledger.balance(alice), Some(Int::from(50)));
    assert_eq!(ledger.settle(teevm, alice, 40, 17), Ok(Int::from(73)));
    assert!(matches!(
        ledger.settle(signer, alice, 23, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(73)));
}

#[test]
fn overlapping_charges_from_several_chargers_settle_back() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let bob = principal(4);
    let ledger = Ledger::install(Some(teevm));
    let signer = ledger.pic.create_canister();
    let other = ledger.pic.create_canister();
    assert_eq!(ledger.authorize(ledger.controller, signer), Ok(()));
    assert_eq!(ledger.authorize(ledger.controller, other), Ok(()));
    ledger.grant(ledger.controller, alice, 500).unwrap();
    ledger.grant(ledger.controller, bob, 200).unwrap();

    let mut charged = 0i128;
    let mut used = 0i128;
    let mut credited = 0i128;
    let mut open = Vec::<(Principal, Principal, u64)>::new();
    let mut rng = 0x1234_5678_9abc_def0u64;
    let next = |rng: &mut u64| {
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        *rng
    };
    let chargers = [teevm, signer, other];
    let accounts = [alice, bob];

    for _ in 0..6 {
        let charger = chargers[(next(&mut rng) % 3) as usize];
        let account = accounts[(next(&mut rng) % 2) as usize];
        let amount = (next(&mut rng) % 20) + 1;
        let before = ledger.balance(account).unwrap();
        ledger.charge(charger, account, amount).unwrap();
        open.push((charger, account, amount));
        charged += i128::from(amount);
        assert!(ledger.balance(account).unwrap() >= Int::from(0));
        assert_eq!(ledger.balance(account).unwrap(), before - Int::from(amount));
    }

    while !open.is_empty() {
        let index = (next(&mut rng) as usize) % open.len();
        let (charger, account, amount) = open[index];
        let held: u64 = open
            .iter()
            .filter(|(held_charger, held_account, _)| *held_charger == charger && *held_account == account)
            .map(|(_, _, held_amount)| *held_amount)
            .sum();
        open.remove(index);
        let used_now = if next(&mut rng) % 3 == 0 {
            amount
        } else {
            next(&mut rng) % (amount + 1)
        };
        let before = ledger.balance(account).unwrap();
        let settled = ledger.settle(charger, account, amount, used_now).unwrap();
        let refund = amount - used_now;
        let after = before.clone() + Int::from(refund);
        assert_eq!(settled, after.clone());
        assert!(ledger.settle(charger, account, held, 0).is_err());
        assert_eq!(ledger.balance(account).unwrap(), after);
        used += i128::from(used_now);
        credited += i128::from(refund);
        assert!(credited <= charged - used);
        assert!(ledger.balance(account).unwrap() >= Int::from(0));
    }

    assert_eq!(credited, charged - used);
    assert!(ledger.settle(teevm, alice, 1, 0).is_err());
    assert!(ledger.settle(signer, bob, 1, 0).is_err());
    assert_eq!(
        i128::try_from(ledger.balance(alice).unwrap().0).unwrap()
            + i128::try_from(ledger.balance(bob).unwrap().0).unwrap(),
        700 - used
    );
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
    assert!(matches!(ledger.claim(alice, Vec::new()), Err(Error::NotAccepted(_))));
    assert_eq!(
        ledger.balance(alice),
        Some(Int::from(DOLLAR)),
        "payments off do not debit"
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
    assert!(matches!(ledger.claim(bob, vec![hash]), Err(Error::PaymentFailed(_))));
    assert_eq!(
        ledger.balance(bob),
        Some(Int::from(-2 * fee())),
        "a negative balance pays again"
    );
    assert!(matches!(ledger.charge(teevm, bob, 1), Err(Error::InvalidArgument(_))));
    assert_eq!(
        ledger.balance(bob),
        Some(Int::from(-2 * fee())),
        "a charge does not dig a negative balance further"
    );
}

#[test]
fn a_charge_lands_on_zero_and_refuses_to_go_below() {
    let teevm = principal(0x7E);
    let alice = principal(5);
    let ledger = Ledger::install(Some(teevm));
    assert_eq!(ledger.grant(ledger.controller, alice, 10), Ok(Int::from(10)));
    assert_eq!(ledger.charge(teevm, alice, 10), Ok(Int::from(0)));
    assert_eq!(
        ledger.charge(teevm, alice, 1),
        Err(Error::InvalidArgument("the balance would be below zero".to_string()))
    );
    assert_eq!(ledger.balance(alice), Some(Int::from(0)));
    assert!(unauthorized(ledger.charge(alice, alice, 1)));
}

#[test]
fn a_claim_is_not_blocked_and_a_charge_does_not_follow_it_below_zero() {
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
    let hash = format!("0x{}", "ab".repeat(32));
    assert!(matches!(ledger.claim(alice, vec![hash]), Err(Error::PaymentFailed(_))));
    let after_fee = 1 - fee();
    assert_eq!(ledger.balance(alice), Some(Int::from(after_fee)));
    assert!(matches!(
        ledger.charge(teevm, alice, 100),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.balance(alice), Some(Int::from(after_fee)));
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
fn amounts_beyond_64_bits_are_refused() {
    let teevm = principal(0x7E);
    let alice = principal(3);
    let ledger = Ledger::install(Some(teevm));
    let too_large = i64::MAX as u64 + 1;
    let invalid = |result: BalanceResult| matches!(result, Err(Error::InvalidArgument(_)));

    assert!(invalid(ledger.grant(ledger.controller, alice, too_large)));
    assert_eq!(ledger.balance(alice), None);
    assert_eq!(
        ledger.grant(ledger.controller, alice, i64::MAX as u64 - 1),
        Ok(Int::from(i64::MAX - 1))
    );
    assert!(
        invalid(ledger.grant(ledger.controller, alice, 2)),
        "the balance would pass i64::MAX"
    );

    assert!(invalid(ledger.charge(teevm, alice, too_large)));
    assert_eq!(ledger.balance(alice), Some(Int::from(i64::MAX - 1)));
    assert!(invalid(ledger.charge(teevm, alice, i64::MAX as u64)));
    assert_eq!(ledger.balance(alice), Some(Int::from(i64::MAX - 1)));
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
