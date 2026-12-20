#![cfg(feature = "test-overrides")]

use std::collections::BTreeSet;
use std::path::PathBuf;

use candid::{CandidType, Nat, Principal, encode_args, encode_one};
use ed25519_dalek::Signer as _;
use ic_agent::Identity as _;
use pocket_ic::{CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, query_candid_as, update_candid_as};
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use sha2::{Digest as _, Sha256};
use teevm_client::{
    AttestationKey, AttestationKeyResponse, CERTIFICATE_MAX_AGE, CanisterError, ClientError, ModuleMetadata, Nonce,
    PinnedRun, RootKey, RunOptions, SignatureScheme, SigningNonce, TeevmClient, VerificationFailure,
    VerifiedAttestationKey, identity_ed25519, module_hash, signed_message, updatable_first, updatable_replace,
    verify_attestation_key, verify_pinned_proof, verify_public_keys, verify_stdout,
};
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
    let (verified_attestation, attestation_time_ns) = wait_and_verify_attestation(&pic, teevm, user, &root);
    let pinned_key = AttestationKey::from_bytes(verified_attestation.public_key().to_vec()).unwrap();

    let url = pic.make_live(None);
    let client = TeevmClient::custom(url.as_str(), teevm, ledger, root.clone(), pinned_key, identity.clone()).unwrap();
    let wrong_pin_client = TeevmClient::custom(
        url.as_str(),
        teevm,
        ledger,
        root.clone(),
        AttestationKey::mainnet(),
        identity,
    )
    .unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        exercise(
            &client,
            &wrong_pin_client,
            &guest,
            teevm,
            &root,
            &verified_attestation,
            attestation_time_ns,
        )
        .await;
    });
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
) -> (VerifiedAttestationKey, u128) {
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
                return (verified, now_ns);
            }
            Err(CanisterError::NotReady) => pic.tick(),
            Err(error) => panic!("attestation_key: {error:?}"),
        }
    }
    panic!("attestation key was not certified");
}

async fn exercise(
    client: &TeevmClient,
    wrong_pin_client: &TeevmClient,
    guest: &[u8],
    teevm: Principal,
    root: &RootKey,
    attestation: &VerifiedAttestationKey,
    attestation_time_ns: u128,
) {
    assert_eq!(
        client.ledger_balance().await.unwrap(),
        i64::try_from(1_000 * DOLLAR).unwrap()
    );
    let prices = client.prices().await.unwrap();
    assert_eq!(prices.deploy_base, 70 * DOLLAR / 100);
    assert_eq!(prices.deploy_per_byte, DOLLAR / 1_000_000);
    assert_eq!(prices.prepare, DOLLAR / 100);
    assert_eq!(prices.public_key, DOLLAR / 100);
    assert_eq!(prices.run_base, 10 * DOLLAR / 100);
    assert_eq!(prices.run_instruction_numerator, 25_000);
    assert_eq!(prices.run_instruction_denominator, 1_000_000);

    let vk = client.deploy(guest).await.unwrap();
    assert_eq!(vk.as_bytes(), &module_hash(guest));
    assert!(matches!(
        client.module_metadata(vk).await.unwrap(),
        ModuleMetadata::Immutable
    ));
    assert_eq!(client.deploy_gzip(guest).await.unwrap(), vk);

    let developer = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
    let public = developer.verifying_key().to_bytes().to_vec();
    let hash = module_hash(guest);
    let first_sig = developer.sign(&signed_message(2, &hash, None)).to_bytes().to_vec();
    let first = updatable_first(guest, 2, SignatureScheme::Ed25519, &public, &first_sig, false).unwrap();
    let updatable = client.deploy_built(&first).await.unwrap();
    let lower_sig = developer
        .sign(&signed_message(1, &hash, Some(&hash)))
        .to_bytes()
        .to_vec();
    let lower = updatable_replace(guest, 1, SignatureScheme::Ed25519, &public, &lower_sig, hash, false).unwrap();
    let rejected = client.deploy_built(&lower).await.unwrap_err();
    assert!(matches!(
        rejected,
        ClientError::Argument(teevm_client::ArgumentError::VersionLower { current: 2, version: 1 })
    ));
    let replace_sig = developer
        .sign(&signed_message(2, &hash, Some(&hash)))
        .to_bytes()
        .to_vec();
    let replace = updatable_replace(guest, 2, SignatureScheme::Ed25519, &public, &replace_sig, hash, false).unwrap();
    assert_eq!(client.deploy_built(&replace).await.unwrap(), updatable);
    match client.module_metadata(updatable).await.unwrap() {
        ModuleMetadata::Updatable {
            version,
            signature_scheme,
            previous_hash,
            ..
        } => {
            assert_eq!(version, 2);
            assert_eq!(signature_scheme, SignatureScheme::Ed25519);
            assert_eq!(previous_hash.unwrap().as_slice(), hash.as_slice());
        }
        ModuleMetadata::Immutable => panic!("updatable module"),
    }

    // Offline certificate verification checks against the key+certificate verified during setup.
    assert_eq!(attestation.public_key().len(), 1793);
    assert!(!attestation.certificate().is_empty());
    verify_attestation_key(
        attestation.public_key(),
        attestation.certificate(),
        &teevm,
        root,
        attestation_time_ns,
        CERTIFICATE_MAX_AGE,
    )
    .unwrap();
    let mut tampered_key = attestation.public_key().to_vec();
    tampered_key[10] ^= 1;
    assert!(matches!(
        verify_attestation_key(
            &tampered_key,
            attestation.certificate(),
            &teevm,
            root,
            attestation_time_ns,
            CERTIFICATE_MAX_AGE
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::AttestationBinding)
    ));
    let mut bad_cert = attestation.certificate().to_vec();
    let middle = bad_cert.len() / 2;
    bad_cert[middle] ^= 1;
    assert!(matches!(
        verify_attestation_key(
            attestation.public_key(),
            &bad_cert,
            &teevm,
            root,
            attestation_time_ns,
            CERTIFICATE_MAX_AGE
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Certificate)
    ));

    let signing_nonce = SigningNonce::new([0x51; 32]);
    let schemes = BTreeSet::from(SignatureScheme::ALL);
    let scheme_list: Vec<_> = schemes.iter().copied().collect();
    let keys = client.public_keys(vk, signing_nonce, &scheme_list).await.unwrap();
    // A client pinned to a different key rejects the canister's public_keys reply.
    assert_eq!(
        wrong_pin_client
            .public_keys(vk, signing_nonce, &scheme_list)
            .await
            .unwrap_err(),
        ClientError::Verification(VerificationFailure::Attestation)
    );
    assert!(verify_public_keys(
        attestation.public_key(),
        &vk,
        &signing_nonce,
        teevm.as_slice(),
        keys.keys(),
        keys.attestation()
    ));
    assert!(!verify_public_keys(
        attestation.public_key(),
        &vk,
        &SigningNonce::new([0x52; 32]),
        teevm.as_slice(),
        keys.keys(),
        keys.attestation()
    ));
    let mut bad_attestation = keys.attestation().to_vec();
    bad_attestation[6] ^= 1;
    assert!(!verify_public_keys(
        attestation.public_key(),
        &vk,
        &signing_nonce,
        teevm.as_slice(),
        keys.keys(),
        &bad_attestation
    ));

    let plaintext = b"hello teevm";
    let expected = Sha256::digest(plaintext).to_vec();
    let ran = client
        .run_with(
            vk,
            plaintext,
            RunOptions {
                nonce: Some(Nonce::new([0x09; 32])),
                signing_nonce: Some(signing_nonce),
                schemes: Some(schemes.clone()),
                expected_stdout: Some(expected.clone()),
            },
        )
        .await
        .unwrap();
    assert_eq!(ran.committed(), expected.as_slice());
    for scheme in SignatureScheme::ALL {
        assert!(verify_stdout(
            scheme,
            &ran.public_keys()[&scheme],
            ran.committed(),
            &ran.signatures()[&scheme]
        ));
        let mut flipped = ran.signatures()[&scheme].clone();
        flipped[0] ^= 1;
        assert!(!verify_stdout(
            scheme,
            &ran.public_keys()[&scheme],
            ran.committed(),
            &flipped
        ));
    }
    let mut flipped_digest = expected.clone();
    flipped_digest[0] ^= 1;
    assert!(!verify_stdout(
        SignatureScheme::Ecdsa_Secp256k1,
        &ran.public_keys()[&SignatureScheme::Ecdsa_Secp256k1],
        &flipped_digest,
        &ran.signatures()[&SignatureScheme::Ecdsa_Secp256k1]
    ));

    let omitted = client
        .run_with(
            vk,
            plaintext,
            RunOptions {
                nonce: Some(Nonce::new([0x0a; 32])),
                signing_nonce: Some(signing_nonce),
                schemes: Some(BTreeSet::from([SignatureScheme::Ed25519])),
                expected_stdout: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(omitted.committed(), expected.as_slice());
    assert!(verify_stdout(
        SignatureScheme::Ed25519,
        &omitted.public_keys()[&SignatureScheme::Ed25519],
        omitted.committed(),
        &omitted.signatures()[&SignatureScheme::Ed25519]
    ));
    let rejected = client
        .run_with(
            vk,
            plaintext,
            RunOptions {
                nonce: Some(Nonce::new([0x0b; 32])),
                signing_nonce: Some(signing_nonce),
                schemes: Some(BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1])),
                expected_stdout: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        rejected,
        ClientError::Argument(teevm_client::ArgumentError::EcdsaRequired)
    );

    let pinned_keys = [attestation.public_key()];
    let verified_pinned = verify_pinned_proof(&PinnedRun {
        canister_id: Some(teevm),
        attestation_keys: Some(&pinned_keys),
        vk,
        signing_nonce,
        public_keys: ran.public_keys(),
        attestation: ran.attestation(),
        committed: ran.committed(),
        signatures: ran.signatures(),
    })
    .unwrap();
    assert_eq!(verified_pinned.committed(), expected.as_slice());

    let balance = client.ledger_balance().await.unwrap();
    assert!(balance > 0 && balance < i64::try_from(1_000 * DOLLAR).unwrap());
}
