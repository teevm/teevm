use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

use candid::{CandidType, Nat, Principal, decode_one, encode_args, encode_one};
use pocket_ic::{CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, query_candid_as, update_candid_as};
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_core::{
    CERTIFICATE_MAX_AGE, DeployRequest, DeployResult, Error as CanisterError, RootKey, SignatureScheme, module_hash,
    signed_message, verify_attestation_key, verify_deploy,
};
use teevm_hedge::seal_provision;
use teevm_ledger_api::{
    BalanceResult, DOLLAR, EthereumPayments, GrantRequest, LEDGER_ID_VAR, PaymentConfig, SetPaymentConfigResult,
    TEEVM_ID_VAR,
};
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

fn setup_pocket_ic() -> (PocketIc, Principal, Principal, Principal, Principal, Vec<u8>, Vec<u8>) {
    let pic = PocketIcBuilder::new()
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
    let unconfigured_ledger = pic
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
    let ledger_wasm = artifact("TEEVM_LEDGER_WASM", "wasm32-unknown-unknown/release/teevm_ledger.wasm");
    pic.install_canister(ledger, ledger_wasm.clone(), encode_args(()).unwrap(), Some(controller));
    pic.install_canister(
        unconfigured_ledger,
        ledger_wasm,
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
    let payment_config = PaymentConfig {
        ethereum: Some(EthereumPayments {
            rpc_url: "https://example.invalid".to_string(),
            chain_id: 31337,
            ecdsa_key_name: "dfx_test_key".to_string(),
            usdc_contract: "0x1000000000000000000000000000000000000001".to_string(),
            usdt_contract: "0x1000000000000000000000000000000000000002".to_string(),
        }),
        base: None,
    };
    let (configured,): (SetPaymentConfigResult,) =
        update_candid_as(&pic, ledger, controller, "set_payment_config", (payment_config,)).unwrap();
    assert_eq!(configured, Ok(()));
    let provisioning_key = wait_provisioning_key(&pic, teevm, controller);
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([3u8; 32]);
    let sealed = seal_provision(&provisioning_key, teevm.as_slice(), &[0x11; 32], &mut rng).unwrap();
    let (provisioned,): (Result<HedgeStatus, CanisterError>,) =
        update_candid_as(&pic, teevm, controller, "provision", (ByteBuf::from(sealed),)).unwrap();
    assert!(matches!(provisioned.unwrap().state, HedgeState::Ready));
    let root = pic.root_key().expect("nns root key");
    let parsed_root = RootKey::from_der(root.clone()).unwrap();
    let attestation_key = wait_and_verify_attestation(&pic, teevm, user, &parsed_root);
    (pic, teevm, ledger, unconfigured_ledger, user, root, attestation_key)
}

static WASI_ARTIFACT_LOCK: RwLock<()> = RwLock::new(());

#[test]
fn wasi_clients_deploy_run_and_verify_against_pocketic() {
    if std::env::var_os("TEEVM_WASI_E2E").is_none() {
        eprintln!("skipping WASI e2e; set TEEVM_WASI_E2E=1");
        return;
    }
    let (mut pic, teevm, ledger, unconfigured_ledger, user, root, attestation_key) = setup_pocket_ic();
    let attestation_key_hex = hex(&attestation_key);
    let mock_watcher = MockWatcherServer::start();

    {
        let _guard = WASI_ARTIFACT_LOCK.write().unwrap_or_else(|e| e.into_inner());
        build_wasi_test_components(&attestation_key_hex, &mock_watcher.url);
    }

    let url = pic.make_live(None);
    let guest = artifact_path("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm");
    let fixture = Fixture {
        url: url.to_string(),
        canister: teevm.to_text(),
        ledger: ledger.to_text(),
        unconfigured_ledger: unconfigured_ledger.to_text(),
        root_hex: hex(&root),
        attestation_key_hex,
        guest,
    };
    let _guard = WASI_ARTIFACT_LOCK.read().unwrap_or_else(|e| e.into_inner());
    run_node(&fixture);
    run_cli(&fixture);

    let watched_requests = mock_watcher.stop();
    let expected_body = format!(r#"{{"principal":"{}"}}"#, user.to_text());
    assert_eq!(
        watched_requests,
        vec![
            ("POST /watch".to_string(), expected_body.clone()),
            ("POST /watch".to_string(), expected_body.clone()),
            ("POST /watch".to_string(), expected_body),
        ],
        "Node WASI SDK (2 calls, second hitting HTTP 500) and WASI CLI (1 call) must POST /watch best-effort"
    );
}

#[test]
fn wasi_cli_offline_deploy_against_pocketic() {
    if std::env::var_os("TEEVM_WASI_E2E").is_none() {
        eprintln!("skipping WASI e2e; set TEEVM_WASI_E2E=1");
        return;
    }
    let (pic, teevm, _ledger, _unconfigured_ledger, user, _root, _attestation_key) = setup_pocket_ic();
    let guest = artifact_path("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm");
    let _guard = WASI_ARTIFACT_LOCK.read().unwrap_or_else(|e| e.into_inner());
    run_cli_offline_deploy_against_canister(&pic, teevm, user, &guest);
}

#[test]
fn wasi_cli_remote_signer_against_pocketic() {
    if std::env::var_os("TEEVM_WASI_E2E").is_none() {
        eprintln!("skipping WASI e2e; set TEEVM_WASI_E2E=1");
        return;
    }
    let _guard = WASI_ARTIFACT_LOCK.read().unwrap_or_else(|e| e.into_inner());
    run_cli_remote_signer_against_pocketic();
}

fn build_wasi_test_components(attestation_key_hex: &str, deposit_watcher_url: &str) {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target_dir = repo_root.join("target/wasi-test");
    for package in ["teevm-wasi-p3", "teevm-cli"] {
        let status = Command::new("cargo")
            .current_dir(&repo_root)
            .args([
                "build",
                "--release",
                "--locked",
                "-p",
                package,
                "--target",
                "wasm32-wasip3",
                "--features",
                "test-overrides",
                "--target-dir",
            ])
            .arg(&target_dir)
            .env("TEEVM_ATTESTATION_KEY", attestation_key_hex)
            .env("TEEVM_DEPOSIT_WATCHER_URL", deposit_watcher_url)
            .status()
            .unwrap_or_else(|error| panic!("build {package}: {error}"));
        assert!(status.success(), "build {package} with PocketIC pin failed");
    }

    let jco_dir = required_path("TEEVM_JCO_DIR");
    let _ = std::fs::remove_dir_all(&jco_dir);
    let node = required_path("TEEVM_NODE");
    let jco = repo_root.join("clients/wasi-p3/node_modules/.bin/jco");
    let wasm = target_dir.join("wasm32-wasip3/release/teevm_wasi_p3.wasm");
    let status = Command::new(&node)
        .current_dir(&repo_root)
        .arg(&jco)
        .arg("transpile")
        .arg(&wasm)
        .arg("-o")
        .arg(&jco_dir)
        .args(["--name", "teevm"])
        .status()
        .expect("jco transpile PocketIC component");
    assert!(status.success(), "jco transpile PocketIC component failed");
}

struct Fixture {
    url: String,
    canister: String,
    ledger: String,
    unconfigured_ledger: String,
    root_hex: String,
    attestation_key_hex: String,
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
        .env("TEEVM_UNCONFIGURED_LEDGER", &fixture.unconfigured_ledger)
        .env("TEEVM_ROOT_KEY", &fixture.root_hex)
        .env("TEEVM_ATTESTATION_KEY", &fixture.attestation_key_hex)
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
    assert!(prices.contains("prepare 0"), "{prices}");
    assert!(prices.contains("run-included-instructions 400000000"), "{prices}");
    assert!(prices.contains("run-reservation 100000000"), "{prices}");

    let deposit_out = Command::new(&wasmtime)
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
            "deposit-address",
        ])
        .output()
        .expect("cli deposit-address");
    assert!(
        deposit_out.status.success(),
        "cli deposit-address: {}",
        String::from_utf8_lossy(&deposit_out.stderr)
    );
    let deposit_address = field(&String::from_utf8(deposit_out.stdout).unwrap(), "deposit-address");
    assert!(
        deposit_address.starts_with("0x") && deposit_address.len() == 42,
        "{deposit_address}"
    );

    let tx_hash = format!("0x{}", "ab".repeat(32));
    let removed_claim = Command::new(&wasmtime)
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
            "claim",
            &tx_hash,
        ])
        .output()
        .expect("cli removed claim");
    assert!(!removed_claim.status.success());
    assert!(
        String::from_utf8_lossy(&removed_claim.stderr).contains("unknown command claim"),
        "{}",
        String::from_utf8_lossy(&removed_claim.stderr)
    );

    let empty_icp_home = guest_dir.join("empty-icp-home");
    let _ = std::fs::remove_dir_all(&empty_icp_home);
    std::fs::create_dir_all(empty_icp_home.join("identity")).unwrap();
    for cli_cmd in [vec!["balance"], vec!["deposit-address"]] {
        let missing_id = Command::new(&wasmtime)
            .args([
                "run",
                "-S",
                "http=y",
                "--env",
                &format!("ICP_HOME={}", empty_icp_home.display()),
                "--dir",
                empty_icp_home.to_str().unwrap(),
                wasm.to_str().unwrap(),
                "--",
                "--url",
                &fixture.url,
                "--canister-id",
                &fixture.canister,
                "--ledger-id",
                &fixture.ledger,
                "--root-key",
                &fixture.root_hex,
            ])
            .args(&cli_cmd)
            .output()
            .expect("cli missing identity");
        assert!(!missing_id.status.success(), "{cli_cmd:?} should fail without identity");
        let stderr = String::from_utf8_lossy(&missing_id.stderr);
        assert!(
            stderr.contains("icp identity new <name> --storage plaintext && icp identity default <name>"),
            "{cli_cmd:?}: {stderr}"
        );

        let anon_id = Command::new(&wasmtime)
            .args([
                "run",
                "-S",
                "http=y",
                wasm.to_str().unwrap(),
                "--",
                "--url",
                &fixture.url,
                "--canister-id",
                &fixture.canister,
                "--ledger-id",
                &fixture.ledger,
                "--identity",
                "anonymous",
                "--root-key",
                &fixture.root_hex,
            ])
            .args(&cli_cmd)
            .output()
            .expect("cli anonymous identity");
        assert!(!anon_id.status.success(), "{cli_cmd:?} should reject anonymous");
        let anon_stderr = String::from_utf8_lossy(&anon_id.stderr);
        assert!(
            anon_stderr.contains("icp identity new <name> --storage plaintext && icp identity default <name>"),
            "{cli_cmd:?}: {anon_stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&empty_icp_home);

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

    // Offline verify public-keys checks the attestation against the baked-in PocketIC pin.
    let attestation = field(&run_out, "attestation");
    let mut verify_args = vec![
        "run".to_string(),
        "-S".to_string(),
        "http=y".to_string(),
        wasm.to_str().unwrap().to_string(),
        "--".to_string(),
        "verify".to_string(),
        "public-keys".to_string(),
        "--vk".to_string(),
        vk.clone(),
        "--signing-nonce".to_string(),
        signing.clone(),
        "--canister-id".to_string(),
        fixture.canister.clone(),
        "--attestation".to_string(),
        attestation,
    ];
    for line in run_out.lines() {
        if let Some(rest) = line.strip_prefix("public-key ") {
            let (scheme, key_hex) = rest.split_once(' ').expect("scheme hex");
            verify_args.push("--key".to_string());
            verify_args.push(format!("{scheme}:{key_hex}"));
        }
    }
    let verified = Command::new(&wasmtime)
        .args(&verify_args)
        .output()
        .expect("cli verify public-keys");
    assert!(
        verified.status.success(),
        "cli verify public-keys: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

fn with_custom_section(wasm: &[u8], tag: &[u8; 2]) -> Vec<u8> {
    let mut out = wasm.to_vec();
    out.extend_from_slice(&[0x00, 0x04, 0x02, tag[0], tag[1], 0x00]);
    out
}

fn run_cli_offline_deploy_against_canister(pic: &PocketIc, teevm: Principal, user: Principal, guest: &std::path::Path) {
    let wasmtime = required_path("TEEVM_WASMTIME");
    let wasm = artifact_path("TEEVM_CLI_WASM", "wasm32-wasip3/release/teevm_cli.wasm");
    let work = guest.parent().unwrap().join("offline-deploy-e2e");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();

    let base_wasm = std::fs::read(guest).unwrap();
    let imm_wasm = work.join("imm.wasm");
    let v1_wasm = work.join("v1.wasm");
    let v2_wasm = work.join("v2.wasm");
    let v3_wasm = work.join("v3.wasm");
    std::fs::write(&imm_wasm, with_custom_section(&base_wasm, b"im")).unwrap();
    std::fs::write(&v1_wasm, with_custom_section(&base_wasm, b"v1")).unwrap();
    std::fs::write(&v2_wasm, with_custom_section(&base_wasm, b"v2")).unwrap();
    std::fs::write(&v3_wasm, with_custom_section(&base_wasm, b"v3")).unwrap();

    let run = |cli_args: &[&str]| -> String {
        let output = Command::new(&wasmtime)
            .args([
                "run",
                "-S",
                "http=y",
                "--dir",
                work.to_str().unwrap(),
                wasm.to_str().unwrap(),
                "--",
            ])
            .args(cli_args)
            .output()
            .unwrap_or_else(|error| panic!("run cli {cli_args:?}: {error}"));
        assert!(
            output.status.success(),
            "cli {cli_args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let dev_key = work.join("dev.json");
    let keygen_out = run(&["keygen", "--out", dev_key.to_str().unwrap()]);
    let dev_vk = field(&keygen_out, "vk");
    let pubkey_vk = run(&["vk", "--pubkey", dev_key.to_str().unwrap()]).trim().to_string();
    assert_eq!(pubkey_vk, dev_vk);

    let imm_vk = run(&["vk", "--wasm", imm_wasm.to_str().unwrap()]).trim().to_string();
    let v2_hash = run(&["vk", "--wasm", v2_wasm.to_str().unwrap()]).trim().to_string();

    let deploy_raw = |candid_path: &std::path::Path, expected_vk: &str| {
        let payload = std::fs::read(candid_path).unwrap();
        let reply = pic
            .update_call(teevm, user, "deploy", payload)
            .unwrap_or_else(|error| panic!("canister deploy {}: {error:?}", candid_path.display()));
        let decoded: DeployResult = decode_one(&reply).expect("decode DeployResult");
        let response = decoded.unwrap_or_else(|error| panic!("deploy {} rejected: {error:?}", candid_path.display()));
        assert_eq!(hex(&response.vk), expected_vk);
    };

    let imm_bin = work.join("imm.deploy.bin");
    let imm_out = run(&[
        "sign",
        "--wasm",
        imm_wasm.to_str().unwrap(),
        "--out",
        imm_bin.to_str().unwrap(),
    ]);
    assert_eq!(field(&imm_out, "vk"), imm_vk);
    deploy_raw(&imm_bin, &imm_vk);

    let v1_bin = work.join("v1.deploy.bin");
    let v1_out = run(&[
        "sign",
        "--wasm",
        v1_wasm.to_str().unwrap(),
        "--key",
        dev_key.to_str().unwrap(),
        "--version",
        "1",
        "--out",
        v1_bin.to_str().unwrap(),
    ]);
    assert_eq!(field(&v1_out, "vk"), dev_vk);
    deploy_raw(&v1_bin, &dev_vk);

    let v2_bin = work.join("v2.deploy.bin");
    let v2_out = run(&[
        "sign",
        "--wasm",
        v2_wasm.to_str().unwrap(),
        "--key",
        dev_key.to_str().unwrap(),
        "--version",
        "2",
        "--previous-wasm",
        v1_wasm.to_str().unwrap(),
        "--out",
        v2_bin.to_str().unwrap(),
    ]);
    assert_eq!(field(&v2_out, "vk"), dev_vk);
    deploy_raw(&v2_bin, &dev_vk);

    let v3_bin = work.join("v3.deploy.bin");
    let v3_out = run(&[
        "sign",
        "--wasm",
        v3_wasm.to_str().unwrap(),
        "--key",
        dev_key.to_str().unwrap(),
        "--version",
        "3",
        "--previous-hash",
        &v2_hash,
        "--out",
        v3_bin.to_str().unwrap(),
    ]);
    assert_eq!(field(&v3_out, "vk"), dev_vk);
    deploy_raw(&v3_bin, &dev_vk);

    let _ = std::fs::remove_dir_all(&work);
}

fn build_signer_wasm(manifest: &str, package: &str, env: &[(&str, &str)]) -> Vec<u8> {
    let signer_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../src/signer");
    let target = std::env::temp_dir().join("teevm-wasi-e2e-signer-pocket-wasm");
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

fn run_cli_remote_signer_against_pocketic() {
    #[derive(CandidType)]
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
    enum SignerHedgeError {
        NotReady,
        Unauthorized,
        InvalidArgument(String),
        DecryptionFailed,
    }

    #[derive(CandidType, Deserialize, Debug)]
    enum SignerLedgerError {
        Unauthorized(String),
        InvalidArgument(String),
        NoAccount,
        NotAccepted(String),
        PaymentFailed(String),
        NothingToClaim,
        PurchaseTooSmall(Nat),
    }

    const CREDIT_PRICE: u64 = 25_000_000;

    let mut pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let subnet = pic.topology().get_app_subnets()[0];
    let operator = principal(0xc9);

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
        encode_one(SignerInitArgs {
            credits_ledger: credits,
            alternative_origins: None,
        })
        .unwrap(),
        Some(operator),
    );

    let prov_bytes = pic.update_call(signer, operator, "provisioning_key", vec![]).unwrap();
    let provisioning: ByteBuf = decode_one::<Result<ByteBuf, SignerHedgeError>>(&prov_bytes)
        .unwrap()
        .unwrap();
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x33; 32]);
    let sealed = seal_provision(provisioning.as_slice(), signer.as_slice(), &[0x11; 32], &mut rng).unwrap();
    let ready_bytes = pic
        .update_call(
            signer,
            operator,
            "provision",
            encode_one(ByteBuf::from(sealed)).unwrap(),
        )
        .unwrap();
    let ready: HedgeStatus = decode_one::<Result<HedgeStatus, SignerHedgeError>>(&ready_bytes)
        .unwrap()
        .unwrap();
    assert!(matches!(ready.state, HedgeState::Ready));

    let user = Identity::ed25519([0x51; 32]).sender();
    let grant_bytes = pic
        .update_call(
            credits,
            user,
            "grant",
            encode_one(ChargeRequest {
                account: user,
                amount: Nat::from(5 * CREDIT_PRICE),
            })
            .unwrap(),
        )
        .unwrap();
    decode_one::<Result<candid::Int, SignerLedgerError>>(&grant_bytes)
        .unwrap()
        .unwrap();

    let balance_of = |pic: &PocketIc| -> i64 {
        let bytes = pic
            .query_call(credits, user, "balance_of", encode_one(user).unwrap())
            .unwrap();
        let res = decode_one::<Result<candid::Int, SignerLedgerError>>(&bytes)
            .unwrap()
            .unwrap();
        i64::try_from(res.0).unwrap()
    };

    let root = pic.root_key().expect("nns root key");
    let url = pic.make_live(None);
    let root_hex = hex(&root);
    let signer_text = signer.to_text();

    let wasmtime = required_path("TEEVM_WASMTIME");
    let cli_wasm = required_path("TEEVM_CLI_WASM");
    let work = std::env::temp_dir().join(format!("teevm-cli-remote-signer-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();

    let identity_pem_bytes = ed25519_pem([0x51u8; 32]);
    let identity_path = work.join("identity.pem");
    std::fs::write(&identity_path, &identity_pem_bytes).unwrap();
    let identity_arg = identity_path.display().to_string();

    let run = |cli_args: &[&str]| -> String {
        let output = Command::new(&wasmtime)
            .args([
                "run",
                "-S",
                "http=y",
                "--dir",
                work.to_str().unwrap(),
                cli_wasm.to_str().unwrap(),
                "--",
                "--url",
                url.as_str(),
                "--signer-id",
                &signer_text,
                "--identity",
                &identity_arg,
                "--root-key",
                &root_hex,
            ])
            .args(cli_args)
            .output()
            .unwrap_or_else(|error| panic!("run cli {cli_args:?}: {error}"));
        assert!(
            output.status.success(),
            "cli {cli_args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let pk_out = run(&["signer", "public-key", "--identifier", "cli-app"]);
    let pk_hex = field(&pk_out, "public-key");
    let pk_vk = field(&pk_out, "vk");
    assert_eq!(pk_hex.len(), 1793 * 2);
    assert_eq!(pk_vk.len(), 64);

    let v1_bytes = b"\0asm\x01\0\0\0cli-v1";
    let v2_bytes = b"\0asm\x01\0\0\0cli-v2";
    let v1_path = work.join("v1.wasm");
    let v2_path = work.join("v2.wasm");
    std::fs::write(&v1_path, v1_bytes).unwrap();
    std::fs::write(&v2_path, v2_bytes).unwrap();

    let before_rejected = balance_of(&pic);
    let rejected_overwrite = Command::new(&wasmtime)
        .args([
            "run",
            "-S",
            "http=y",
            "--dir",
            work.to_str().unwrap(),
            cli_wasm.to_str().unwrap(),
            "--",
            "--url",
            url.as_str(),
            "--signer-id",
            &signer_text,
            "--identity",
            &identity_arg,
            "--root-key",
            &root_hex,
            "sign",
            "--wasm",
            v1_path.to_str().unwrap(),
            "--remote-signer",
            "cli-app",
            "--version",
            "1",
            "--out",
            &identity_arg,
        ])
        .output()
        .expect("run cli overwrite check");
    assert!(!rejected_overwrite.status.success());
    assert!(
        String::from_utf8_lossy(&rejected_overwrite.stderr).contains("refusing to overwrite --identity"),
        "stderr: {}",
        String::from_utf8_lossy(&rejected_overwrite.stderr)
    );
    assert_eq!(std::fs::read(&identity_path).unwrap(), identity_pem_bytes.as_bytes());
    assert_eq!(balance_of(&pic), before_rejected);

    let before_v1 = balance_of(&pic);
    let v1_bin = work.join("v1.deploy.bin");
    let v1_out = run(&[
        "sign",
        "--wasm",
        v1_path.to_str().unwrap(),
        "--remote-signer",
        "cli-app",
        "--version",
        "1",
        "--out",
        v1_bin.to_str().unwrap(),
    ]);
    assert_eq!(field(&v1_out, "vk"), pk_vk);
    assert_eq!(before_v1 - balance_of(&pic), i64::try_from(CREDIT_PRICE).unwrap());
    let (v1_req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&v1_bin).unwrap()).unwrap();
    let v1_signed = v1_req.signed.as_ref().unwrap();
    assert_eq!(hex(&v1_signed.public_key), pk_hex);
    let digest_v1 = signed_message(1, &module_hash(v1_bytes), None);
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &v1_signed.public_key,
        &digest_v1,
        &v1_signed.signature,
    ));

    let before_v2 = balance_of(&pic);
    let v2_bin = work.join("v2.deploy.bin");
    let v2_out = run(&[
        "sign",
        "--wasm",
        v2_path.to_str().unwrap(),
        "--remote-signer",
        "cli-app",
        "--version",
        "2",
        "--previous-wasm",
        v1_path.to_str().unwrap(),
        "--out",
        v2_bin.to_str().unwrap(),
    ]);
    assert_eq!(field(&v2_out, "vk"), pk_vk);
    assert_eq!(before_v2 - balance_of(&pic), i64::try_from(CREDIT_PRICE).unwrap());
    let (v2_req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&v2_bin).unwrap()).unwrap();
    let v2_signed = v2_req.signed.as_ref().unwrap();
    let digest_v2 = signed_message(2, &module_hash(v2_bytes), Some(&module_hash(v1_bytes)));
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &v2_signed.public_key,
        &digest_v2,
        &v2_signed.signature,
    ));

    let sign_out = run(&[
        "signer",
        "sign",
        "--identifier",
        "cli-app",
        "--digest",
        &hex(&digest_v2),
    ]);
    assert_eq!(field(&sign_out, "public-key"), pk_hex);
    assert_eq!(field(&sign_out, "vk"), pk_vk);
    let sig_hex = field(&sign_out, "signature");
    assert_eq!(sig_hex.len(), 1280 * 2);
    let sig_bytes: Vec<u8> = (0..sig_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap())
        .collect();
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &v2_signed.public_key,
        &digest_v2,
        &sig_bytes,
    ));

    let _ = std::fs::remove_dir_all(&work);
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

struct MockWatcherServer {
    url: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<(String, String)>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockWatcherServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock watcher");
        listener.set_nonblocking(true).expect("set nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop_thread = Arc::clone(&stop);
        let requests_thread = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            let mut seen = 0usize;
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let status = match read_http_request(&mut stream) {
                            Some((request_line, _)) if request_line == "HEAD /" => "200 OK",
                            Some((request_line, body)) => {
                                requests_thread.lock().unwrap().push((request_line, body));
                                seen += 1;
                                if seen == 2 {
                                    "500 Internal Server Error"
                                } else {
                                    "200 OK"
                                }
                            }
                            None => continue,
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                        );
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{addr}"),
            stop,
            requests,
            handle: Some(handle),
        }
    }

    fn stop(mut self) -> Vec<(String, String)> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.requests.lock().unwrap().clone()
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = headers.lines();
    let first_line = lines.next()?.trim();
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        }
    }
    let body_bytes = if is_chunked {
        read_chunked_body(stream, &mut buf, header_end)?
    } else {
        let expected = content_length.unwrap_or(0);
        while buf.len() < header_end + expected {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        buf[header_end..buf.len().min(header_end + expected)].to_vec()
    };
    let body = String::from_utf8_lossy(&body_bytes).to_string();
    Some((format!("{method} {path}"), body))
}

fn read_chunked_body(stream: &mut std::net::TcpStream, buf: &mut Vec<u8>, mut cursor: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let line_end = loop {
            if let Some(rel) = buf[cursor..].windows(2).position(|window| window == b"\r\n") {
                break cursor + rel;
            }
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                return Some(out);
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&buf[cursor..line_end]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        cursor = line_end + 2;
        if size == 0 {
            loop {
                if let Some(rel) = buf[cursor..].windows(2).position(|window| window == b"\r\n") {
                    if rel == 0 {
                        return Some(out);
                    }
                    cursor += rel + 2;
                    continue;
                }
                let n = stream.read(&mut tmp).ok()?;
                if n == 0 {
                    return Some(out);
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }
        while buf.len() < cursor + size + 2 {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let end = buf.len().min(cursor + size);
        out.extend_from_slice(&buf[cursor..end]);
        cursor = buf.len().min(cursor + size + 2);
    }
}

#[test]
fn mock_watcher_decodes_chunked_and_content_length_requests() {
    let server = MockWatcherServer::start();
    let addr = server.url.strip_prefix("http://").unwrap();

    let mut s1 = std::net::TcpStream::connect(addr).unwrap();
    s1.write_all(b"POST /watch HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    s1.write_all(b"d\r\n{\"principal\":\r\n8\r\n\"aaaaa\"}\r\n0\r\n\r\n")
        .unwrap();
    let mut resp1 = String::new();
    let _ = s1.read_to_string(&mut resp1);
    assert!(resp1.starts_with("HTTP/1.1 200 OK"));

    let mut s2 = std::net::TcpStream::connect(addr).unwrap();
    let body = r#"{"principal":"bbbbb"}"#;
    write!(
        s2,
        "POST /watch HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
    .unwrap();
    let mut resp2 = String::new();
    let _ = s2.read_to_string(&mut resp2);
    assert!(resp2.starts_with("HTTP/1.1 500 Internal Server Error"));

    assert_eq!(
        server.stop(),
        vec![
            ("POST /watch".to_string(), r#"{"principal":"aaaaa"}"#.to_string()),
            ("POST /watch".to_string(), r#"{"principal":"bbbbb"}"#.to_string()),
        ]
    );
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
