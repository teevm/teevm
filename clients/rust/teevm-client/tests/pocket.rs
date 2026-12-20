#![cfg(feature = "test-overrides")]

use std::path::PathBuf;
use std::process::Command;

use candid::{CandidType, Nat, Principal, encode_args, encode_one};
use ic_agent::Identity as _;
use pocket_ic::{CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, query_candid_as, update_candid_as};
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_client::{
    CanisterError, ClientError, MAINNET_ATTESTATION_KEY, PINNED_ATTESTATION_KEY, RootKey, SignatureScheme,
    SigningNonce, TeevmClient, VerificationFailure, identity_ed25519,
};
use teevm_core::{AttestationKeyResponse, CERTIFICATE_MAX_AGE, verify_attestation_key};
use teevm_hedge::seal_provision;
use teevm_ledger_api::{BalanceResult, DOLLAR, GrantRequest, LEDGER_ID_VAR, TEEVM_ID_VAR};

#[derive(CandidType)]
struct InitArgs {
    vetkd_key_name: String,
}

#[derive(CandidType, Deserialize, Debug)]
enum HedgeState {
    WaitingForProvisioningKey,
    AwaitingSecret,
    Ready,
}

#[derive(CandidType, Deserialize, Debug)]
struct HedgeStatus {
    state: HedgeState,
    check_value: Option<ByteBuf>,
}

fn artifact(env: &str, relative: &str) -> Vec<u8> {
    let path = std::env::var_os(env).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(relative)
    });
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn principal(byte: u8) -> Principal {
    Principal::self_authenticating([byte; 32])
}

#[test]
fn pocketic_deploys_runs_and_verifies_offline() {
    let mut pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let subnet = pic.topology().get_app_subnets()[0];
    let controller = principal(0xc0);
    let cycles = Some(100_000_000_000_000u128);
    let teevm = pic
        .create_canister_with_params(
            Some(controller),
            pocket_ic::CreateCanisterParams {
                cycles,
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
                ..Default::default()
            },
        )
        .unwrap();
    let ledger = pic
        .create_canister_with_params(
            Some(controller),
            pocket_ic::CreateCanisterParams {
                cycles,
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
                ..Default::default()
            },
        )
        .unwrap();
    let identity = identity_ed25519([0x51; 32]);
    let user = identity.sender().unwrap();
    set_env(&pic, controller, teevm, LEDGER_ID_VAR, ledger);
    set_env(&pic, controller, ledger, TEEVM_ID_VAR, teevm);
    let ledger_wasm = artifact("TEEVM_LEDGER_WASM", "wasm32-unknown-unknown/release/teevm_ledger.wasm");
    let teevm_wasm = artifact("TEEVM_WASM", "wasm32-unknown-unknown/release/teevm.wasm");
    let guest = artifact("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm");
    pic.install_canister(ledger, ledger_wasm, encode_args(()).unwrap(), Some(controller));
    pic.install_canister(
        teevm,
        teevm_wasm,
        encode_one(InitArgs {
            vetkd_key_name: "test_key_1".to_string(),
        })
        .unwrap(),
        Some(controller),
    );
    let grant = GrantRequest {
        account: user,
        amount: Nat::from(1_000 * DOLLAR),
    };
    let (granted,): (BalanceResult,) = update_candid_as(&pic, ledger, controller, "grant", (grant,)).unwrap();
    assert!(granted.is_ok());

    let provisioning_key = wait_provisioning_key(&pic, teevm, controller);
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([3u8; 32]);
    let sealed = seal_provision(&provisioning_key, teevm.as_slice(), &[0x11; 32], &mut rng).unwrap();
    let (provisioned,): (Result<HedgeStatus, CanisterError>,) =
        update_candid_as(&pic, teevm, controller, "provision", (ByteBuf::from(sealed),)).unwrap();
    assert!(matches!(provisioned.unwrap().state, HedgeState::Ready));

    let root = RootKey::from_der(pic.root_key().expect("nns root key")).unwrap();
    let verified_key = wait_and_verify_attestation(&pic, teevm, user, &root);

    // Pre-compile the PocketIC test client with the verified attestation key baked in
    // BEFORE calling make_live so PocketIC's HTTP gateway never sits idle during compilation.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let verified_key_hex = hex(&verified_key);
    let build_status = Command::new("cargo")
        .current_dir(&repo_root)
        .args([
            "test",
            "--locked",
            "--no-run",
            "-p",
            "teevm-client",
            "--features",
            "test-overrides",
            "--test",
            "pocket_live",
        ])
        .env("TEEVM_ATTESTATION_KEY", &verified_key_hex)
        .status()
        .expect("compile pocket_live");
    assert!(build_status.success(), "pocket_live compile failed with {build_status}");

    let url = pic.make_live(None);

    // 1. A client built with MAINNET_ATTESTATION_KEY rejects PocketIC's attestation.
    assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
    let mainnet_pinned_client = TeevmClient::custom(url.as_str(), teevm, ledger, root.clone(), identity).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let vk = runtime.block_on(mainnet_pinned_client.deploy(&guest)).unwrap();
    let err = runtime
        .block_on(mainnet_pinned_client.public_keys(vk, SigningNonce::new([0x51; 32]), &[SignatureScheme::Ed25519]))
        .unwrap_err();
    assert_eq!(err, ClientError::Verification(VerificationFailure::Attestation));

    // 2. Run the already-compiled PocketIC test client with the verified key baked in.
    let status = Command::new("cargo")
        .current_dir(&repo_root)
        .args([
            "test",
            "--locked",
            "-p",
            "teevm-client",
            "--features",
            "test-overrides",
            "--test",
            "pocket_live",
            "--",
            "--ignored",
            "--nocapture",
        ])
        .env("TEEVM_ATTESTATION_KEY", &verified_key_hex)
        .env("TEEVM_URL", url.as_str())
        .env("TEEVM_CANISTER", teevm.to_text())
        .env("TEEVM_LEDGER", ledger.to_text())
        .env("TEEVM_ROOT_KEY", hex(root.as_bytes()))
        .status()
        .expect("spawn pocket_live");
    assert!(status.success(), "pocket_live failed with {status}");
}

fn set_env(pic: &PocketIc, controller: Principal, canister: Principal, name: &str, value: Principal) {
    let settings = CanisterSettings {
        environment_variables: Some(vec![EnvironmentVariable {
            name: name.to_string(),
            value: value.to_text(),
        }]),
        ..CanisterSettings::default()
    };
    pic.update_canister_settings(canister, Some(controller), settings)
        .unwrap();
}

fn wait_provisioning_key(pic: &PocketIc, teevm: Principal, controller: Principal) -> Vec<u8> {
    for _ in 0..100 {
        let (result,): (Result<ByteBuf, CanisterError>,) =
            update_candid_as(pic, teevm, controller, "provisioning_key", ()).unwrap();
        match result {
            Ok(key) => return key.into_vec(),
            Err(CanisterError::NotReady) => pic.tick(),
            Err(error) => panic!("provisioning_key: {error:?}"),
        }
    }
    panic!("provisioning key was not drawn");
}

fn wait_and_verify_attestation(pic: &PocketIc, teevm: Principal, user: Principal, root: &RootKey) -> Vec<u8> {
    for _ in 0..100 {
        let (result,): (Result<AttestationKeyResponse, CanisterError>,) =
            query_candid_as(pic, teevm, user, "attestation_key", ()).unwrap();
        match result {
            Ok(response) => {
                let now_ns = u128::from(pic.get_time().as_nanos_since_unix_epoch());
                let verified = verify_attestation_key(
                    &response.public_key,
                    &response.certificate,
                    &teevm,
                    root,
                    now_ns,
                    CERTIFICATE_MAX_AGE,
                )
                .expect("PocketIC attestation_key certificate must verify once during setup");
                return verified.public_key().to_vec();
            }
            Err(CanisterError::NotReady) => pic.tick(),
            Err(error) => panic!("attestation_key: {error:?}"),
        }
    }
    panic!("attestation key was not certified");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
