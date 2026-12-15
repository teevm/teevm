use std::path::PathBuf;
use std::process::Command;

use candid::{CandidType, Decode, Encode, Int, Nat, Principal};
use fn_dsa_vrfy::{DOMAIN_NONE, DomainContext, HASH_ID_RAW, VerifyingKey as _, VerifyingKey1024};
use k256::schnorr::{Signature, VerifyingKey};
use pocket_ic::{CanisterSettings, PocketIc, PocketIcBuilder, RejectResponse};
use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use signer::{HedgeError, HedgeState, HedgeStatus, check_value, seal_provision};

const DERIVATION_ORIGIN: &str = "https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net";
const CREDIT_PRICE: u64 = 25_000_000;

#[derive(CandidType, Deserialize, Clone, Copy, Debug)]
enum Scheme {
    #[serde(rename = "fn-dsa-1024-v0-4-0")]
    FnDsa,
    #[serde(rename = "schnorr-secp256k1")]
    Schnorr,
}

#[derive(CandidType, Deserialize)]
struct SignArgs {
    scheme: Scheme,
    identifier: ByteBuf,
    digest: ByteBuf,
}

#[derive(CandidType, Deserialize, Debug)]
struct SignResult {
    public_key: ByteBuf,
    signature: ByteBuf,
}

#[derive(CandidType, Deserialize)]
struct InitArgs {
    credits_ledger: Principal,
    alternative_origins: Option<Vec<String>>,
}

#[derive(CandidType, Deserialize)]
struct HttpRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: ByteBuf,
    certificate_version: Option<u16>,
}

#[derive(CandidType, Deserialize, Debug)]
struct HttpResponse {
    status_code: u16,
    headers: Vec<(String, String)>,
    body: ByteBuf,
    upgrade: Option<bool>,
}

#[derive(CandidType, Deserialize)]
struct Prices {
    schnorr_sign: u64,
    fn_dsa_sign: u64,
    fn_dsa_public_key: u64,
}

#[derive(CandidType)]
struct ChargeRequest {
    account: Principal,
    amount: Nat,
}

#[derive(CandidType, Deserialize, Debug)]
enum LedgerError {
    Unauthorized(String),
    InvalidArgument(String),
    NoAccount,
    NotAccepted(String),
    PaymentFailed(String),
    NothingToClaim,
    PurchaseTooSmall(Nat),
}

fn wasm(manifest: &str, package: &str, env: &[(&str, &str)]) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target = std::env::temp_dir().join("signer-pocket-wasm");
    let mut command = Command::new(env!("CARGO"));
    command
        .current_dir(&root)
        .arg("build")
        .arg("--release")
        .arg("--target")
        .arg("wasm32-unknown-unknown")
        .arg("--locked")
        .arg("--manifest-path")
        .arg(root.join(manifest))
        .env("CARGO_TARGET_DIR", &target)
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    for (key, value) in env {
        command.env(key, value);
    }
    let status = command.status().expect("cargo build");
    assert!(status.success(), "{package} wasm build failed");
    let file = package.replace('-', "_");
    std::fs::read(target.join(format!("wasm32-unknown-unknown/release/{file}.wasm"))).unwrap()
}

fn pic_with_keys() -> (PocketIc, Principal) {
    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let subnet = pic.topology().get_app_subnets()[0];
    (pic, subnet)
}

fn install_signer(
    pic: &PocketIc,
    subnet: Principal,
    credits: Principal,
    origins: Vec<String>,
    canister_cycles: u128,
) -> Principal {
    let signer = pic
        .create_canister_with_params(
            Some(user(9)),
            pocket_ic::CreateCanisterParams {
                cycles: Some(canister_cycles),
                settings: Some(CanisterSettings {
                    freezing_threshold: Some(Nat::from(0u8)),
                    ..CanisterSettings::default()
                }),
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
            },
        )
        .unwrap();
    let wasm = wasm(
        "Cargo.toml",
        "signer",
        &[("SCHNORR_KEY_NAME", "dfx_test_key"), ("VETKD_KEY_NAME", "test_key_1")],
    );
    let arg = Encode!(&InitArgs {
        credits_ledger: credits,
        alternative_origins: Some(origins),
    })
    .unwrap();
    pic.install_canister(signer, wasm, arg, Some(user(9)));
    signer
}

fn update<T: for<'de> Deserialize<'de> + CandidType>(
    pic: &PocketIc,
    canister: Principal,
    sender: Principal,
    method: &str,
    arg: Vec<u8>,
) -> T {
    let bytes = pic
        .update_call(canister, sender, method, arg)
        .unwrap_or_else(|err| panic!("{method} from {sender}: {}", err.reject_message));
    Decode!(&bytes, T).unwrap()
}

fn query<T: for<'de> Deserialize<'de> + CandidType>(
    pic: &PocketIc,
    canister: Principal,
    sender: Principal,
    method: &str,
    arg: Vec<u8>,
) -> T {
    let bytes = pic
        .query_call(canister, sender, method, arg)
        .unwrap_or_else(|err| panic!("{method}: {}", err.reject_message));
    Decode!(&bytes, T).unwrap()
}

fn rejected(pic: &PocketIc, canister: Principal, sender: Principal, method: &str, arg: Vec<u8>) -> String {
    match pic.update_call(canister, sender, method, arg) {
        Err(RejectResponse { reject_message, .. }) => reject_message,
        Ok(_) => panic!("{method} was accepted"),
    }
}

fn user(byte: u8) -> Principal {
    Principal::self_authenticating([byte; 32])
}

fn sign_args(scheme: Scheme, identifier: &[u8], digest: &[u8]) -> Vec<u8> {
    Encode!(&SignArgs {
        scheme,
        identifier: ByteBuf::from(identifier.to_vec()),
        digest: ByteBuf::from(digest.to_vec()),
    })
    .unwrap()
}

fn credit_balance(value: Int) -> i64 {
    i64::try_from(value.0).unwrap()
}

fn certified_response(
    pic: &PocketIc,
    signer: Principal,
    response: &HttpResponse,
) -> Result<ic_response_verification::types::VerificationInfo, ic_response_verification::ResponseVerificationError> {
    let root = pic.root_key().expect("nns root key");
    let now = u128::from(pic.get_time().as_nanos_since_unix_epoch());
    let request = ic_http_certification::HttpRequest::get("/.well-known/ii-alternative-origins").build();
    let http_response = ic_http_certification::HttpResponse::builder()
        .with_status_code(ic_http_certification::StatusCode::from_u16(response.status_code).unwrap())
        .with_headers(response.headers.clone())
        .with_body(response.body.as_ref().to_vec())
        .build();
    ic_response_verification::verify_request_response_pair(
        request,
        http_response,
        signer.as_slice(),
        now,
        10 * 60 * 1_000_000_000,
        &root,
        2,
    )
}

fn verify_certified_response(pic: &PocketIc, signer: Principal, response: &HttpResponse) {
    let info = certified_response(pic, signer, response).expect("origins certificate");
    let verified = info.response.expect("certified body");
    assert_eq!(verified.body, response.body.as_ref());
}

fn header<'a>(response: &'a HttpResponse, name: &str) -> &'a str {
    response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .unwrap_or_else(|| panic!("missing {name}"))
}

#[test]
fn pocketic_signs_and_serves_the_derivation_origin() {
    let (pic, subnet) = pic_with_keys();
    let credits_wasm = wasm("tests/credits-ledger/Cargo.toml", "credits-ledger", &[]);
    let credits = pic.create_canister_on_subnet(None, None, subnet);
    pic.install_canister(credits, credits_wasm, vec![], None);

    let origins = vec![
        "https://app.example".to_string(),
        "https://www.example:8443".to_string(),
    ];
    let signer = install_signer(&pic, subnet, credits, origins.clone(), 20_000_000_000_000);

    let origin: String = query(&pic, signer, user(1), "derivation_origin", vec![]);
    assert_eq!(origin, DERIVATION_ORIGIN);

    let prices: Prices = query(&pic, signer, Principal::anonymous(), "prices", vec![]);
    assert_eq!(prices.schnorr_sign, CREDIT_PRICE);
    assert_eq!(prices.fn_dsa_sign, CREDIT_PRICE);
    assert_eq!(prices.fn_dsa_public_key, CREDIT_PRICE);

    let response: HttpResponse = query(
        &pic,
        signer,
        Principal::anonymous(),
        "http_request",
        Encode!(&HttpRequest {
            method: "GET".to_string(),
            url: "/.well-known/ii-alternative-origins".to_string(),
            headers: vec![],
            body: ByteBuf::new(),
            certificate_version: Some(2),
        })
        .unwrap(),
    );
    assert_eq!(response.status_code, 200);
    assert_eq!(response.upgrade, None);
    assert_eq!(header(&response, "Content-Type"), "application/json");
    assert_eq!(header(&response, "Access-Control-Allow-Origin"), "*");
    verify_certified_response(&pic, signer, &response);
    let tampered = HttpResponse {
        status_code: response.status_code,
        headers: response.headers.clone(),
        body: ByteBuf::from(b"{}".to_vec()),
        upgrade: response.upgrade,
    };
    assert!(certified_response(&pic, signer, &tampered).is_err());
    assert!(
        !response
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("Location"))
    );
    assert_eq!(
        response.body.as_ref(),
        format!("{{\"alternativeOrigins\":[\"{}\",\"{}\"]}}", origins[0], origins[1]).as_bytes()
    );

    let missing: HttpResponse = query(
        &pic,
        signer,
        Principal::anonymous(),
        "http_request",
        Encode!(&HttpRequest {
            method: "GET".to_string(),
            url: "/.well-known/ii-derivation-origin".to_string(),
            headers: vec![],
            body: ByteBuf::new(),
            certificate_version: Some(2),
        })
        .unwrap(),
    );
    assert_eq!(missing.status_code, 404);

    let alice = user(1);
    let bob = user(2);
    let digest = [9u8; 32];
    update::<Result<Int, LedgerError>>(
        &pic,
        credits,
        alice,
        "grant",
        Encode!(&ChargeRequest {
            account: alice,
            amount: Nat::from(125_000_000u64),
        })
        .unwrap(),
    )
    .unwrap();
    update::<Result<Int, LedgerError>>(
        &pic,
        credits,
        bob,
        "grant",
        Encode!(&ChargeRequest {
            account: bob,
            amount: Nat::from(CREDIT_PRICE),
        })
        .unwrap(),
    )
    .unwrap();

    let anonymous = rejected(
        &pic,
        signer,
        Principal::anonymous(),
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest),
    );
    assert!(anonymous.contains("anonymous"), "{anonymous}");

    let alice_schnorr = update::<SignResult>(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest),
    );
    let alice_again = update::<SignResult>(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest),
    );
    assert_eq!(alice_schnorr.public_key, alice_again.public_key);
    assert_eq!(alice_schnorr.public_key.len(), 32);
    assert_eq!(alice_schnorr.signature.len(), 64);
    VerifyingKey::from_slice(&alice_schnorr.public_key)
        .unwrap()
        .verify_raw(&digest, &Signature::try_from(alice_schnorr.signature.as_ref()).unwrap())
        .unwrap();

    let bob_schnorr = update::<SignResult>(&pic, signer, bob, "sign", sign_args(Scheme::Schnorr, b"alpha", &digest));
    assert_ne!(alice_schnorr.public_key, bob_schnorr.public_key);
    let other_id = update::<ByteBuf>(
        &pic,
        signer,
        alice,
        "schnorr_public_key",
        Encode!(&ByteBuf::from(b"beta".to_vec())).unwrap(),
    );
    assert_ne!(alice_schnorr.public_key.as_slice(), other_id.as_slice());
    let same_id = update::<ByteBuf>(
        &pic,
        signer,
        alice,
        "schnorr_public_key",
        Encode!(&ByteBuf::from(b"alpha".to_vec())).unwrap(),
    );
    assert_eq!(alice_schnorr.public_key.as_slice(), same_id.as_slice());

    let before_falcon: Result<Int, LedgerError> = query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    let before_falcon = credit_balance(before_falcon.unwrap());
    let unprovisioned = rejected(&pic, signer, alice, "sign", sign_args(Scheme::FnDsa, b"alpha", &digest));
    assert!(unprovisioned.contains("not-ready"), "{unprovisioned}");
    let unprovisioned_key = rejected(
        &pic,
        signer,
        alice,
        "fn_dsa_public_key",
        Encode!(&ByteBuf::from(b"alpha".to_vec())).unwrap(),
    );
    assert!(unprovisioned_key.contains("not-ready"), "{unprovisioned_key}");
    let after_refusal: Result<Int, LedgerError> = query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(after_refusal.unwrap()), before_falcon);

    let operator = user(9);
    for sender in [alice, Principal::anonymous()] {
        let denied_status = update::<Result<HedgeStatus, HedgeError>>(&pic, signer, sender, "hedge_status", vec![]);
        assert_eq!(denied_status, Err(HedgeError::Unauthorized), "{sender}");
        let denied_key = update::<Result<ByteBuf, HedgeError>>(&pic, signer, sender, "provisioning_key", vec![]);
        assert_eq!(denied_key, Err(HedgeError::Unauthorized), "{sender}");
        let denied_provision = update::<Result<HedgeStatus, HedgeError>>(
            &pic,
            signer,
            sender,
            "provision",
            Encode!(&ByteBuf::from(vec![1, 2, 3])).unwrap(),
        );
        assert_eq!(denied_provision, Err(HedgeError::Unauthorized), "{sender}");
    }
    let waiting = update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![]).unwrap();
    assert_eq!(waiting.state, HedgeState::WaitingForProvisioningKey);
    assert_eq!(waiting.check_value, None);

    let provisioning =
        update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![]).unwrap();
    assert_eq!(provisioning.len(), 1665);
    let awaiting = update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![]).unwrap();
    assert_eq!(awaiting.state, HedgeState::AwaitingSecret);

    let hedge = [0x11u8; 32];
    let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
    let sealed = seal_provision(provisioning.as_slice(), signer.as_slice(), &hedge, &mut rng).unwrap();
    for sender in [alice, Principal::anonymous()] {
        let denied_key = update::<Result<ByteBuf, HedgeError>>(&pic, signer, sender, "provisioning_key", vec![]);
        assert_eq!(denied_key, Err(HedgeError::Unauthorized), "{sender}");
        let denied_provision = update::<Result<HedgeStatus, HedgeError>>(
            &pic,
            signer,
            sender,
            "provision",
            Encode!(&ByteBuf::from(sealed.clone())).unwrap(),
        );
        assert_eq!(denied_provision, Err(HedgeError::Unauthorized), "{sender}");
    }
    let still_awaiting =
        update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![]).unwrap();
    assert_eq!(still_awaiting.state, HedgeState::AwaitingSecret);
    let same_key = update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![]).unwrap();
    assert_eq!(same_key, provisioning);
    let short = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(sealed[..sealed.len() - 1].to_vec())).unwrap(),
    );
    assert!(matches!(short, Err(HedgeError::InvalidArgument(_))));
    let mut tampered = sealed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let flipped = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(tampered)).unwrap(),
    );
    assert_eq!(flipped, Err(HedgeError::DecryptionFailed));
    let ready = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(sealed.clone())).unwrap(),
    )
    .unwrap();
    assert_eq!(ready.state, HedgeState::Ready);
    assert_eq!(ready.check_value.unwrap().as_slice(), check_value(&hedge).as_slice());
    let dropped_key = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(sealed)).unwrap(),
    );
    assert_eq!(dropped_key, Err(HedgeError::NotReady));

    let next_key = update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![]).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x44; 32]);
    let resealed = seal_provision(next_key.as_slice(), signer.as_slice(), &hedge, &mut rng).unwrap();
    let same = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(resealed)).unwrap(),
    )
    .unwrap();
    assert_eq!(same.state, HedgeState::Ready);
    assert_eq!(same.check_value.unwrap().as_slice(), check_value(&hedge).as_slice());

    let mismatch_key =
        update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![]).unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
    let other = seal_provision(mismatch_key.as_slice(), signer.as_slice(), &[0x12; 32], &mut rng).unwrap();
    let mismatch = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(other)).unwrap(),
    );
    assert!(matches!(mismatch, Err(HedgeError::InvalidArgument(_))));
    let still = update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![]).unwrap();
    assert_eq!(still.state, HedgeState::Ready);
    assert_eq!(still.check_value.unwrap().as_slice(), check_value(&hedge).as_slice());

    let falcon = update::<SignResult>(&pic, signer, alice, "sign", sign_args(Scheme::FnDsa, b"alpha", &digest));
    assert_eq!(falcon.public_key.len(), 1793);
    assert_ne!(falcon.public_key.len(), alice_schnorr.public_key.len());
    let falcon_again = update::<SignResult>(&pic, signer, alice, "sign", sign_args(Scheme::FnDsa, b"alpha", &digest));
    assert_eq!(falcon.public_key, falcon_again.public_key);
    assert_ne!(falcon.signature, falcon_again.signature);
    let again_key = VerifyingKey1024::decode(&falcon_again.public_key).unwrap();
    assert!(again_key.verify(&falcon_again.signature, &DOMAIN_NONE, &HASH_ID_RAW, &digest));
    let key = VerifyingKey1024::decode(&falcon.public_key).unwrap();
    assert!(key.verify(&falcon.signature, &DOMAIN_NONE, &HASH_ID_RAW, &digest));
    assert!(!key.verify(
        &falcon.signature,
        &DomainContext(b"teevm/v0/public-keys"),
        &HASH_ID_RAW,
        &digest
    ));
    let falcon_key = update::<ByteBuf>(
        &pic,
        signer,
        alice,
        "fn_dsa_public_key",
        Encode!(&ByteBuf::from(b"alpha".to_vec())).unwrap(),
    );
    assert_eq!(falcon.public_key.as_slice(), falcon_key.as_slice());

    let left: Result<Int, LedgerError> = query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(left.unwrap()), 0);
    let reserved: Int = query(&pic, credits, alice, "reserved_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(reserved), 0);

    let poor = rejected(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest),
    );
    assert!(poor.contains("payment"), "{poor}");

    let low = install_signer(&pic, subnet, credits, vec![], 500_000_000_000);
    update::<Result<Int, LedgerError>>(
        &pic,
        credits,
        alice,
        "grant",
        Encode!(&ChargeRequest {
            account: alice,
            amount: Nat::from(CREDIT_PRICE),
        })
        .unwrap(),
    )
    .unwrap();
    let floor = rejected(&pic, low, alice, "sign", sign_args(Scheme::Schnorr, b"alpha", &digest));
    assert!(floor.contains("floor"), "{floor}");
    let untouched: Result<Int, LedgerError> = query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(untouched.unwrap()), CREDIT_PRICE as i64);
}

#[test]
fn pocketic_upgrade_keeps_the_secret_the_ledger_and_the_origins() {
    let (pic, subnet) = pic_with_keys();
    let credits_wasm = wasm("tests/credits-ledger/Cargo.toml", "credits-ledger", &[]);
    let credits = pic.create_canister_on_subnet(None, None, subnet);
    pic.install_canister(credits, credits_wasm, vec![], None);
    let origins = vec![
        "https://app.example".to_string(),
        "https://www.example:8443".to_string(),
    ];
    let signer = install_signer(&pic, subnet, credits, origins.clone(), 20_000_000_000_000);
    let alice = user(1);
    let operator = user(9);
    update::<Result<Int, LedgerError>>(
        &pic,
        credits,
        alice,
        "grant",
        Encode!(&ChargeRequest {
            account: alice,
            amount: Nat::from(100_000_000u64),
        })
        .unwrap(),
    )
    .unwrap();

    let provisioning =
        update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![]).unwrap();
    let hedge = [0x11u8; 32];
    let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
    let sealed = seal_provision(provisioning.as_slice(), signer.as_slice(), &hedge, &mut rng).unwrap();
    let ready = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(sealed)).unwrap(),
    )
    .unwrap();
    assert_eq!(ready.state, HedgeState::Ready);

    let digest = [9u8; 32];
    let signed = update::<SignResult>(&pic, signer, alice, "sign", sign_args(Scheme::FnDsa, b"alpha", &digest));
    let balance_before: Result<Int, LedgerError> = query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    let reserved_before: Int = query(&pic, credits, alice, "reserved_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(balance_before.unwrap()), 75_000_000);
    assert_eq!(credit_balance(reserved_before), 0);
    let origins_before: HttpResponse = query(
        &pic,
        signer,
        Principal::anonymous(),
        "http_request",
        Encode!(&HttpRequest {
            method: "GET".to_string(),
            url: "/.well-known/ii-alternative-origins".to_string(),
            headers: vec![],
            body: ByteBuf::new(),
            certificate_version: Some(2),
        })
        .unwrap(),
    );
    verify_certified_response(&pic, signer, &origins_before);

    let module = wasm(
        "Cargo.toml",
        "signer",
        &[("SCHNORR_KEY_NAME", "dfx_test_key"), ("VETKD_KEY_NAME", "test_key_1")],
    );
    pic.upgrade_canister(signer, module, vec![], Some(operator)).unwrap();

    let status = update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![]).unwrap();
    assert_eq!(status.state, HedgeState::Ready);
    assert_eq!(status.check_value.unwrap().as_slice(), check_value(&hedge).as_slice());
    let again = update::<SignResult>(&pic, signer, alice, "sign", sign_args(Scheme::FnDsa, b"alpha", &digest));
    assert_eq!(again.public_key, signed.public_key);
    let balance_after: Result<Int, LedgerError> = query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    let reserved_after: Int = query(&pic, credits, alice, "reserved_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(balance_after.unwrap()), 50_000_000);
    assert_eq!(credit_balance(reserved_after), 0);
    let origins_after: HttpResponse = query(
        &pic,
        signer,
        Principal::anonymous(),
        "http_request",
        Encode!(&HttpRequest {
            method: "GET".to_string(),
            url: "/.well-known/ii-alternative-origins".to_string(),
            headers: vec![],
            body: ByteBuf::new(),
            certificate_version: Some(2),
        })
        .unwrap(),
    );
    assert_eq!(origins_after.body, origins_before.body);
    assert_eq!(
        origins_after.body.as_ref(),
        format!("{{\"alternativeOrigins\":[\"{}\",\"{}\"]}}", origins[0], origins[1]).as_bytes()
    );
    verify_certified_response(&pic, signer, &origins_after);
}
