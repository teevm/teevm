use std::io::{self, Read};
use std::path::PathBuf;

use candid::{CandidType, Nat, Principal, encode_args, encode_one};
use pocket_ic::{CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, query_candid_as, update_candid_as};
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_core::{CERTIFICATE_MAX_AGE, RootKey, verify_attestation_key};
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

#[derive(CandidType, Deserialize, Debug)]
enum CanisterError {
    InvalidArgument(String),
    InvalidModule(String),
    ModuleNotFound,
    NotReady,
    KeyDerivationFailed(String),
    DecryptionFailed,
    GuestFailed(String),
    OutputTooLarge,
    InvalidOutput(String),
    Unauthorized(String),
    NoCreditAccount,
    BillingFailed(String),
}

fn artifact(env: &str, relative: &str) -> Vec<u8> {
    let path = std::env::var_os(env).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(relative)
    });
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn guest_wasm_path() -> PathBuf {
    std::env::var_os("SHA256_PREIMAGE_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/wasm32-wasip1/release/sha256-preimage.wasm")
        })
}

fn principal(byte: u8) -> Principal {
    Principal::self_authenticating([byte; 32])
}

fn main() {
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
    let seed = [0x51u8; 32];
    let user = teevm_core_identity_principal(seed);
    set_env(&pic, controller, teevm, LEDGER_ID_VAR, ledger);
    set_env(&pic, controller, ledger, TEEVM_ID_VAR, teevm);
    let ledger_wasm = artifact("TEEVM_LEDGER_WASM", "wasm32-unknown-unknown/release/teevm_ledger.wasm");
    let teevm_wasm = artifact("TEEVM_WASM", "wasm32-unknown-unknown/release/teevm.wasm");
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
    let (attestation_key, attestation_cert, attestation_time_ns) =
        wait_and_verify_attestation(&pic, teevm, user, &root);

    let url = pic.make_live(None);
    let guest = guest_wasm_path();
    let payload = serde_json::json!({
        "url": url.as_str(),
        "teevm": teevm.to_text(),
        "ledger": ledger.to_text(),
        "root_key_hex": hex_encode(root.as_bytes()),
        "attestation_key_hex": hex_encode(&attestation_key),
        "attestation_certificate_hex": hex_encode(&attestation_cert),
        "attestation_time_ns": attestation_time_ns.to_string(),
        "identity_seed_hex": hex_encode(&seed),
        "guest_wasm": guest.display().to_string(),
    });
    println!("{payload}");
    let mut sink = Vec::new();
    let _ = io::stdin().read_to_end(&mut sink);
    drop(pic);
}

fn teevm_core_identity_principal(seed: [u8; 32]) -> Principal {
    use ed25519_dalek::SigningKey;
    let key = SigningKey::from_bytes(&seed);
    let mut der = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00".to_vec();
    der.extend_from_slice(key.verifying_key().as_bytes());
    Principal::self_authenticating(der)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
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

fn wait_and_verify_attestation(
    pic: &PocketIc,
    teevm: Principal,
    user: Principal,
    root: &RootKey,
) -> (Vec<u8>, Vec<u8>, u128) {
    for _ in 0..100 {
        let (result,): (Result<teevm_core::AttestationKeyResponse, CanisterError>,) =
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
                return (
                    verified.public_key().to_vec(),
                    verified.certificate().to_vec(),
                    now_ns,
                );
            }
            Err(CanisterError::NotReady) => pic.tick(),
            Err(error) => panic!("attestation_key: {error:?}"),
        }
    }
    panic!("attestation key was not certified");
}
