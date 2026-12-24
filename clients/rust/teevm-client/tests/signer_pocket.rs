#![cfg(feature = "test-overrides")]

use std::path::PathBuf;
use std::process::Command;

use candid::{CandidType, Decode, Encode, Int, Nat, Principal};
use ic_agent::Identity as _;
use pocket_ic::{CanisterSettings, PocketIc, PocketIcBuilder};
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_client::{
    RootKey, SignatureScheme, SignerClient, identity_ed25519, module_hash, signed_message, updatable_vk, verify_deploy,
};
use teevm_hedge::seal_provision;

const CREDIT_PRICE: u64 = 25_000_000;

#[derive(CandidType, Deserialize)]
struct SignerInitArgs {
    credits_ledger: Principal,
    alternative_origins: Option<Vec<String>>,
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

#[derive(CandidType, Deserialize, Debug, PartialEq, Eq)]
enum HedgeError {
    NotReady,
    Unauthorized,
    InvalidArgument(String),
    DecryptionFailed,
}

#[derive(CandidType, Deserialize, Debug, PartialEq, Eq)]
enum HedgeState {
    WaitingForProvisioningKey,
    AwaitingSecret,
    Ready,
}

#[derive(CandidType, Deserialize, Debug)]
struct HedgeStatus {
    state: HedgeState,
    #[allow(dead_code)]
    check_value: Option<ByteBuf>,
}

fn build_signer_wasm(manifest: &str, package: &str, env: &[(&str, &str)]) -> Vec<u8> {
    let signer_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../src/signer");
    let target = std::env::temp_dir().join("teevm-client-signer-pocket-wasm");
    let mut command = Command::new(env!("CARGO"));
    command
        .current_dir(&signer_dir)
        .args([
            "build",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "--locked",
            "--manifest-path",
        ])
        .arg(signer_dir.join(manifest))
        .env("CARGO_TARGET_DIR", &target)
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    for (key, value) in env {
        command.env(key, value);
    }
    let status = command.status().expect("cargo build signer");
    assert!(status.success(), "{package} wasm build failed");
    let file = package.replace('-', "_");
    std::fs::read(target.join(format!("wasm32-unknown-unknown/release/{file}.wasm"))).unwrap()
}

fn credit_balance(pic: &PocketIc, credits: Principal, account: Principal) -> i64 {
    let bytes = pic
        .query_call(credits, account, "balance_of", Encode!(&account).unwrap())
        .unwrap();
    let result: Result<Int, LedgerError> = Decode!(&bytes, Result<Int, LedgerError>).unwrap();
    i64::try_from(result.unwrap().0).unwrap()
}

#[test]
fn pocketic_signer_client_signs_deploy_and_passes_verify_deploy() {
    let mut pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let subnet = pic.topology().get_app_subnets()[0];
    let operator = Principal::self_authenticating([0xc9; 32]);

    let credits_wasm = build_signer_wasm("tests/credits-ledger/Cargo.toml", "credits-ledger", &[]);
    let credits = pic.create_canister_on_subnet(None, None, subnet);
    pic.install_canister(credits, credits_wasm, vec![], None);

    let signer_wasm = build_signer_wasm(
        "Cargo.toml",
        "signer",
        &[("SCHNORR_KEY_NAME", "dfx_test_key"), ("VETKD_KEY_NAME", "test_key_1")],
    );
    let signer = pic
        .create_canister_with_params(
            Some(operator),
            pocket_ic::CreateCanisterParams {
                cycles: Some(20_000_000_000_000),
                settings: Some(CanisterSettings {
                    freezing_threshold: Some(Nat::from(0u8)),
                    ..CanisterSettings::default()
                }),
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
            },
        )
        .unwrap();
    pic.install_canister(
        signer,
        signer_wasm,
        Encode!(&SignerInitArgs {
            credits_ledger: credits,
            alternative_origins: None,
        })
        .unwrap(),
        Some(operator),
    );

    let prov_bytes = pic.update_call(signer, operator, "provisioning_key", vec![]).unwrap();
    let provisioning: ByteBuf = Decode!(&prov_bytes, Result<ByteBuf, HedgeError>).unwrap().unwrap();
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x33; 32]);
    let sealed = seal_provision(provisioning.as_slice(), signer.as_slice(), &[0x11; 32], &mut rng).unwrap();
    let ready_bytes = pic
        .update_call(signer, operator, "provision", Encode!(&ByteBuf::from(sealed)).unwrap())
        .unwrap();
    let ready = Decode!(&ready_bytes, Result<HedgeStatus, HedgeError>).unwrap().unwrap();
    assert_eq!(ready.state, HedgeState::Ready);

    let identity = identity_ed25519([0x61; 32]);
    let user = identity.sender().unwrap();
    let initial_credits = 5 * CREDIT_PRICE;
    let grant_bytes = pic
        .update_call(
            credits,
            user,
            "grant",
            Encode!(&ChargeRequest {
                account: user,
                amount: Nat::from(initial_credits),
            })
            .unwrap(),
        )
        .unwrap();
    Decode!(&grant_bytes, Result<Int, LedgerError>).unwrap().unwrap();

    let root = RootKey::from_der(pic.root_key().expect("nns root key")).unwrap();
    let url = pic.make_live(None);

    let client = SignerClient::custom(url.as_str(), signer, root, identity).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let wasm_v1 = b"\0asm\x01\0\0\0guest-v1";
    let wasm_v2 = b"\0asm\x01\0\0\0guest-v2";
    let hash_v1 = module_hash(wasm_v1);
    let hash_v2 = module_hash(wasm_v2);

    let before = credit_balance(&pic, credits, user);
    let built_v1 = runtime
        .block_on(client.sign_updatable_deploy(wasm_v1, b"deploy-id", 1, None))
        .unwrap();
    let after_v1 = credit_balance(&pic, credits, user);
    assert_eq!(before - after_v1, i64::try_from(CREDIT_PRICE).unwrap());

    let signed_v1 = built_v1.request().signed.as_ref().unwrap();
    let digest_v1 = signed_message(1, &hash_v1, None);
    assert_eq!(signed_v1.public_key.len(), 1793);
    assert_eq!(signed_v1.signature.len(), 1280);
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &signed_v1.public_key,
        &digest_v1,
        &signed_v1.signature,
    ));

    let built_v2 = runtime
        .block_on(client.sign_updatable_deploy(wasm_v2, b"deploy-id", 2, Some(hash_v1)))
        .unwrap();
    let after_v2 = credit_balance(&pic, credits, user);
    assert_eq!(after_v1 - after_v2, i64::try_from(CREDIT_PRICE).unwrap());
    assert_eq!(built_v2.vk(), built_v1.vk());
    let signed_v2 = built_v2.request().signed.as_ref().unwrap();
    let digest_v2 = signed_message(2, &hash_v2, Some(&hash_v1));
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &signed_v2.public_key,
        &digest_v2,
        &signed_v2.signature,
    ));

    let fetched_pk = runtime.block_on(client.fn_dsa_public_key(b"deploy-id")).unwrap();
    assert_eq!(fetched_pk.as_slice(), signed_v1.public_key.as_slice());
    assert_eq!(
        built_v1.vk().as_bytes(),
        &updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &fetched_pk)
    );
    let other_pk = runtime.block_on(client.fn_dsa_public_key(b"other-id")).unwrap();
    assert_ne!(other_pk, fetched_pk);

    let mut wrong_digest = digest_v2;
    wrong_digest[0] ^= 0x01;
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &signed_v2.public_key,
        &wrong_digest,
        &signed_v2.signature,
    ));
    let mut tampered_sig = signed_v2.signature.to_vec();
    tampered_sig[15] ^= 0x01;
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &signed_v2.public_key,
        &digest_v2,
        &tampered_sig,
    ));
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &other_pk,
        &digest_v2,
        &signed_v2.signature,
    ));
}
