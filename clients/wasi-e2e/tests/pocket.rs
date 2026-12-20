use std::path::PathBuf;
use std::process::Command;

use candid::{CandidType, Nat, Principal, encode_args, encode_one};
use pocket_ic::{CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, query_candid_as, update_candid_as};
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_core::{CERTIFICATE_MAX_AGE, Error as CanisterError, RootKey, verify_attestation_key};
use teevm_hedge::seal_provision;
use teevm_ledger_api::{BalanceResult, DOLLAR, GrantRequest, LEDGER_ID_VAR, TEEVM_ID_VAR};
use teevm_wasi_p3::Identity;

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

#[derive(CandidType, Deserialize)]
struct AttestationKeyResponse {
    public_key: ByteBuf,
    certificate: ByteBuf,
}

fn artifact(env: &str, relative: &str) -> Vec<u8> {
    let path = std::env::var_os(env).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(relative)
    });
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn principal(byte: u8) -> Principal {
    Principal::self_authenticating([byte; 32])
}

fn required_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("{name} is required")))
}

#[test]
fn wasi_clients_deploy_run_and_verify_against_pocketic() {
    if std::env::var_os("TEEVM_WASI_E2E").is_none() {
        eprintln!("skipping WASI e2e; set TEEVM_WASI_E2E=1");
        return;
    }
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
    let user = Identity::ed25519([0x51; 32]).sender();
    set_env(&pic, controller, teevm, LEDGER_ID_VAR, ledger);
    set_env(&pic, controller, ledger, TEEVM_ID_VAR, teevm);
    pic.install_canister(
        ledger,
        artifact("TEEVM_LEDGER_WASM", "wasm32-unknown-unknown/release/teevm_ledger.wasm"),
        encode_args(()).unwrap(),
        Some(controller),
    );
    pic.install_canister(
        teevm,
        artifact("TEEVM_WASM", "wasm32-unknown-unknown/release/teevm.wasm"),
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
    let root = pic.root_key().expect("nns root key");
    let parsed_root = RootKey::from_der(root.clone()).unwrap();
    let (attestation_key, attestation_cert, attestation_time_ns) =
        wait_and_verify_attestation(&pic, teevm, user, &parsed_root);

    let url = pic.make_live(None);
    let guest = artifact_path("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm");
    let fixture = Fixture {
        url: url.to_string(),
        canister: teevm.to_text(),
        ledger: ledger.to_text(),
        root_hex: hex(&root),
        attestation_key_hex: hex(&attestation_key),
        attestation_cert_hex: hex(&attestation_cert),
        attestation_time_ns: attestation_time_ns.to_string(),
        guest,
    };
    run_node(&fixture);
    run_cli(&fixture);
}

struct Fixture {
    url: String,
    canister: String,
    ledger: String,
    root_hex: String,
    attestation_key_hex: String,
    attestation_cert_hex: String,
    attestation_time_ns: String,
    guest: PathBuf,
}

fn run_node(fixture: &Fixture) {
    let node = required_path("TEEVM_NODE");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../wasi-p3/tests/node-e2e.mjs");
    let status = Command::new(node)
        .arg(script)
        .env("TEEVM_URL", &fixture.url)
        .env("TEEVM_CANISTER", &fixture.canister)
        .env("TEEVM_LEDGER", &fixture.ledger)
        .env("TEEVM_ROOT_KEY", &fixture.root_hex)
        .env("TEEVM_ATTESTATION_KEY", &fixture.attestation_key_hex)
        .env("TEEVM_ATTESTATION_CERT", &fixture.attestation_cert_hex)
        .env("TEEVM_ATTESTATION_TIME_NS", &fixture.attestation_time_ns)
        .env("TEEVM_GUEST", &fixture.guest)
        .env("TEEVM_JCO_DIR", required_path("TEEVM_JCO_DIR"))
        .status()
        .expect("node e2e");
    assert!(status.success(), "node e2e failed");
}

fn run_cli(fixture: &Fixture) {
    let wasmtime = required_path("TEEVM_WASMTIME");
    let wasm = required_path("TEEVM_CLI_WASM");
    let guest_dir = fixture.guest.parent().unwrap();
    let identity = guest_dir.join("identity.pem");
    std::fs::write(&identity, ed25519_pem([0x51u8; 32])).unwrap();
    let identity_arg = identity.display().to_string();
    let output = Command::new(&wasmtime)
        .args([
            "run",
            "-S",
            "http=y",
            "--dir",
            guest_dir.to_str().unwrap(),
            wasm.to_str().unwrap(),
            "--",
            "--url",
            &fixture.url,
            "--canister-id",
            &fixture.canister,
            "--ledger-id",
            &fixture.ledger,
            "--identity",
            &identity_arg,
            "--root-key",
            &fixture.root_hex,
            "--attestation-key",
            &fixture.attestation_key_hex,
            "prices",
        ])
        .output()
        .expect("cli prices");
    assert!(
        output.status.success(),
        "cli prices: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let prices = String::from_utf8(output.stdout).unwrap();
    assert!(prices.contains("deploy-base 70000000"), "{prices}");

    let deploy = Command::new(&wasmtime)
        .args([
            "run",
            "-S",
            "http=y",
            "--dir",
            guest_dir.to_str().unwrap(),
            wasm.to_str().unwrap(),
            "--",
            "--url",
            &fixture.url,
            "--canister-id",
            &fixture.canister,
            "--ledger-id",
            &fixture.ledger,
            "--identity",
            &identity_arg,
            "--root-key",
            &fixture.root_hex,
            "--attestation-key",
            &fixture.attestation_key_hex,
            "deploy",
            "--wasm",
            fixture.guest.to_str().unwrap(),
        ])
        .output()
        .expect("cli deploy");
    assert!(
        deploy.status.success(),
        "cli deploy: {}",
        String::from_utf8_lossy(&deploy.stderr)
    );
    let deploy_out = String::from_utf8(deploy.stdout).unwrap();
    let vk = field(&deploy_out, "vk");

    let nonce = "09".repeat(32);
    let signing = "51".repeat(32);
    let prepare = Command::new(&wasmtime)
        .args([
            "run",
            "-S",
            "http=y",
            "--dir",
            guest_dir.to_str().unwrap(),
            wasm.to_str().unwrap(),
            "--",
            "--url",
            &fixture.url,
            "--canister-id",
            &fixture.canister,
            "--ledger-id",
            &fixture.ledger,
            "--identity",
            &identity_arg,
            "--root-key",
            &fixture.root_hex,
            "--attestation-key",
            &fixture.attestation_key_hex,
            "prepare",
            "--vk",
            &vk,
            "--nonce",
            &nonce,
        ])
        .output()
        .expect("cli prepare");
    assert!(
        prepare.status.success(),
        "cli prepare: {}",
        String::from_utf8_lossy(&prepare.stderr)
    );

    let plaintext = b"hello teevm";
    let expected = sha2_hex(plaintext);
    let input = guest_dir.join("run-input.bin");
    std::fs::write(&input, plaintext).unwrap();
    let ran = Command::new(&wasmtime)
        .args([
            "run",
            "-S",
            "http=y",
            "--dir",
            guest_dir.to_str().unwrap(),
            wasm.to_str().unwrap(),
            "--",
            "--url",
            &fixture.url,
            "--canister-id",
            &fixture.canister,
            "--ledger-id",
            &fixture.ledger,
            "--identity",
            &identity_arg,
            "--root-key",
            &fixture.root_hex,
            "--attestation-key",
            &fixture.attestation_key_hex,
            "run",
            "--vk",
            &vk,
            "--nonce",
            &nonce,
            "--signing-nonce",
            &signing,
            "--scheme",
            "all",
            "--input",
            input.to_str().unwrap(),
            "--expected-stdout",
            &expected,
        ])
        .output()
        .expect("cli run");
    assert!(
        ran.status.success(),
        "cli run: {}\n{}",
        String::from_utf8_lossy(&ran.stderr),
        String::from_utf8_lossy(&ran.stdout)
    );
    let run_out = String::from_utf8(ran.stdout).unwrap();
    assert_eq!(field(&run_out, "committed"), expected);

    // Offline verify command checks the attestation key+certificate captured during setup.
    let verified = Command::new(&wasmtime)
        .args([
            "run",
            "-S",
            "http=y",
            wasm.to_str().unwrap(),
            "--",
            "verify",
            "attestation-key",
            "--public-key",
            &fixture.attestation_key_hex,
            "--certificate",
            &fixture.attestation_cert_hex,
            "--canister-id",
            &fixture.canister,
            "--root-key",
            &fixture.root_hex,
            "--now-ns",
            &fixture.attestation_time_ns,
        ])
        .output()
        .expect("cli verify");
    assert!(
        verified.status.success(),
        "cli verify: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

fn ed25519_pem(seed: [u8; 32]) -> String {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    der.extend_from_slice(&seed);
    let body = base64(&der);
    format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n")
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn field(output: &str, name: &str) -> String {
    output
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .unwrap_or_else(|| panic!("missing {name} in {output}"))
        .to_string()
}

fn sha2_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn artifact_path(env: &str, relative: &str) -> PathBuf {
    std::env::var_os(env).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(relative)
    })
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
                return (verified.public_key().to_vec(), verified.certificate().to_vec(), now_ns);
            }
            Err(CanisterError::NotReady) => pic.tick(),
            Err(error) => panic!("attestation_key: {error:?}"),
        }
    }
    panic!("attestation key was not certified");
}
