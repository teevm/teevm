//! The ledger canister on PocketIC: who may grant, who may charge, who may read a balance, and what
//! survives an upgrade.
//! teeVM's own tests charge it end to end.
//!
//! They need the canister build; `scripts/test.sh` builds it and runs everything.

mod common;

use candid::{Int, Nat, Principal, encode_args};
use common::{ledger_wasm, principal};
use pocket_ic::{CanisterSettings, EnvironmentVariable, PocketIc, query_candid, query_candid_as, update_candid_as};
use teevm_ledger_api::{BalanceResult, ChargeRequest, DOLLAR, Error, GrantRequest, SetGrantersResult, TEEVM_ID_VAR};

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
        pic.install_canister(id, ledger_wasm(), encode_args(()).unwrap(), Some(controller));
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

    fn set_granters(&self, sender: Principal, granters: Vec<Principal>) -> SetGrantersResult {
        update_candid_as::<_, (SetGrantersResult,)>(&self.pic, self.id, sender, "set_granters", (granters,))
            .unwrap()
            .0
    }

    fn granters(&self) -> Vec<Principal> {
        query_candid::<_, (Vec<Principal>,)>(&self.pic, self.id, "granters", ())
            .unwrap()
            .0
    }
}

#[test]
fn only_controllers_and_granters_can_grant() {
    let ledger = Ledger::install(None);
    let (granter, stranger, alice) = (principal(1), principal(2), principal(3));

    assert!(unauthorized(ledger.grant(stranger, alice, DOLLAR)));
    assert!(unauthorized(ledger.grant(Principal::anonymous(), alice, DOLLAR)));
    assert_eq!(ledger.balance(alice), None);
    assert_eq!(ledger.grant(ledger.controller, alice, DOLLAR), Ok(Int::from(DOLLAR)));

    assert!(unauthorized(ledger.set_granters(stranger, vec![stranger])));
    assert!(matches!(
        ledger.set_granters(ledger.controller, vec![Principal::anonymous()]),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(ledger.set_granters(ledger.controller, vec![granter]), Ok(()));
    assert_eq!(ledger.granters(), vec![granter]);

    assert_eq!(ledger.grant(granter, alice, DOLLAR), Ok(Int::from(2 * DOLLAR)));
    assert_eq!(ledger.grant(granter, stranger, 1), Ok(Int::from(1)));
    assert!(unauthorized(ledger.set_granters(granter, vec![granter, stranger])));

    assert_eq!(ledger.set_granters(ledger.controller, vec![]), Ok(()));
    assert!(unauthorized(ledger.grant(granter, alice, DOLLAR)));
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
fn balances_and_granters_survive_upgrade() {
    let teevm = principal(0x7E);
    let (granter, alice) = (principal(1), principal(3));
    let ledger = Ledger::install(Some(teevm));
    ledger.set_granters(ledger.controller, vec![granter]).unwrap();
    ledger.grant(granter, alice, DOLLAR).unwrap();
    ledger.charge(teevm, alice, 3 * DOLLAR).unwrap();

    ledger
        .pic
        .upgrade_canister(
            ledger.id,
            ledger_wasm(),
            encode_args(()).unwrap(),
            Some(ledger.controller),
        )
        .unwrap();

    assert_eq!(ledger.granters(), vec![granter]);
    assert_eq!(ledger.balance(alice), Some(Int::from(-2 * DOLLAR as i64)));
    assert_eq!(
        ledger.charge(teevm, alice, 1),
        Err(Error::BalanceBelowZero(Int::from(-2 * DOLLAR as i64)))
    );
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
    assert_eq!(ledger.charge(teevm, alice, i64::MAX as u64), Ok(Int::from(-1)));
    assert_eq!(ledger.balance(alice), Some(Int::from(-1)));
}
