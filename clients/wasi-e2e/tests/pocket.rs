use std::path::PathBuf;
use std::process::Command;

use candid::{CandidType, Nat, Principal, decode_one, encode_args, encode_one};
use pocket_ic::{CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, query_candid_as, update_candid_as};
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_core::{CERTIFICATE_MAX_AGE, DeployResult, Error as CanisterError, RootKey, verify_attestation_key};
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

fn setup_pocket_ic() -> (PocketIc, Principal, Principal, Principal, Vec<u8>, Vec<u8>) {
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
    let attestation_key = wait_and_verify_attestation(&pic, teevm, user, &parsed_root);
    (pic, teevm, ledger, user, root, attestation_key)
}

#[test]
fn wasi_clients_deploy_run_and_verify_against_pocketic() {
    if std::env::var_os("TEEVM_WASI_E2E").is_none() {
        eprintln!("skipping WASI e2e; set TEEVM_WASI_E2E=1");
        return;
    }
    let (mut pic, teevm, ledger, _user, root, attestation_key) = setup_pocket_ic();
    let attestation_key_hex = hex(&attestation_key);

    // Rebuild the test WASI and CLI components with PocketIC's verified attestation key
    // baked into PINNED_ATTESTATION_KEY before calling make_live.
    build_wasi_test_components(&attestation_key_hex);

    let url = pic.make_live(None);
    let guest = artifact_path("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm");
    let fixture = Fixture {
        url: url.to_string(),
        canister: teevm.to_text(),
        ledger: ledger.to_text(),
        root_hex: hex(&root),
        attestation_key_hex,
        guest,
    };
    run_node(&fixture);
    run_cli(&fixture);
}

#[test]
fn wasi_cli_offline_deploy_against_pocketic() {
    if std::env::var_os("TEEVM_WASI_E2E").is_none() {
        eprintln!("skipping WASI e2e; set TEEVM_WASI_E2E=1");
        return;
    }
    let (pic, teevm, _ledger, user, _root, _attestation_key) = setup_pocket_ic();
    let guest = artifact_path("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm");
    run_cli_offline_deploy_against_canister(&pic, teevm, user, &guest);
}

fn build_wasi_test_components(attestation_key_hex: &str) {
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
        "sign-deploy",
        "--wasm",
        imm_wasm.to_str().unwrap(),
        "--out",
        imm_bin.to_str().unwrap(),
    ]);
    assert_eq!(field(&imm_out, "vk"), imm_vk);
    deploy_raw(&imm_bin, &imm_vk);

    let v1_bin = work.join("v1.deploy.bin");
    let v1_out = run(&[
        "sign-deploy",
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
        "sign-deploy",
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
        "sign-deploy",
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
