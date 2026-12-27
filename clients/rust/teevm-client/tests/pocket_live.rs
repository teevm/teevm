#![cfg(feature = "test-overrides")]

use std::collections::BTreeSet;
use std::path::PathBuf;

use candid::Principal;
use ed25519_dalek::Signer as _;
use sha2::{Digest as _, Sha256};
use teevm_client::{
    ArgumentError, ClientError, LedgerError, ModuleMetadata, Nonce, PinnedRun, RootKey, RunOptions, SignatureScheme,
    SigningNonce, TeevmClient, identity_ed25519, module_hash, signed_message, updatable_first, updatable_replace,
    verify_pinned_proof, verify_public_keys, verify_stdout,
};
use teevm_ledger_api::DOLLAR;

fn artifact(env: &str, relative: &str) -> Vec<u8> {
    let path = std::env::var_os(env).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(relative)
    });
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Invoked by `tests/pocket.rs` after compiling with `TEEVM_ATTESTATION_KEY` baked into
/// `PINNED_ATTESTATION_KEY`.
#[test]
#[ignore]
fn exercise_pocketic_with_baked_attestation_key() {
    let url = std::env::var("TEEVM_URL").expect("TEEVM_URL");
    let teevm = Principal::from_text(std::env::var("TEEVM_CANISTER").expect("TEEVM_CANISTER")).unwrap();
    let ledger = Principal::from_text(std::env::var("TEEVM_LEDGER").expect("TEEVM_LEDGER")).unwrap();
    let unconfigured_ledger =
        Principal::from_text(std::env::var("TEEVM_UNCONFIGURED_LEDGER").expect("TEEVM_UNCONFIGURED_LEDGER")).unwrap();
    let root = RootKey::from_der(decode_hex(&std::env::var("TEEVM_ROOT_KEY").expect("TEEVM_ROOT_KEY"))).unwrap();
    let identity = identity_ed25519([0x51; 32]);
    let guest = artifact("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm");

    let client = TeevmClient::custom(&url, teevm, ledger, root.clone(), identity.clone()).unwrap();
    let unconfigured_client = TeevmClient::custom(&url, teevm, unconfigured_ledger, root, identity).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(exercise(&client, &unconfigured_client, &guest, teevm));
}

async fn exercise(client: &TeevmClient, unconfigured_client: &TeevmClient, guest: &[u8], teevm: Principal) {
    let balance = client.ledger_balance().await.unwrap();
    assert!(balance > 0 && balance < i64::try_from(1_000 * DOLLAR).unwrap());
    let deposit_address = client.deposit_address().await.unwrap();
    assert!(
        deposit_address.starts_with("0x") && deposit_address.len() == 42,
        "{deposit_address}"
    );
    assert_eq!(client.deposit_address().await.unwrap(), deposit_address);
    assert_eq!(
        client.claim_deposits(&["0x12"]).await.unwrap_err(),
        ClientError::Argument(ArgumentError::InvalidTxHash)
    );
    let tx_hash = format!("0x{}", "ab".repeat(32));
    assert!(matches!(
        unconfigured_client.claim_deposits(&[&tx_hash]).await.unwrap_err(),
        ClientError::Ledger(LedgerError::NotAccepted(_))
    ));
    let prices = client.prices().await.unwrap();
    assert_eq!(prices.deploy_base, 70 * DOLLAR / 100);
    assert_eq!(prices.deploy_per_byte, DOLLAR / 1_000_000);
    assert_eq!(prices.prepare, 0);
    assert_eq!(prices.public_key, DOLLAR / 100);
    assert_eq!(prices.run_base, 10 * DOLLAR / 100);
    assert_eq!(prices.run_included_instructions, 400_000_000);
    assert_eq!(prices.run_instruction_numerator, 25_000);
    assert_eq!(prices.run_instruction_denominator, 1_000_000);
    assert_eq!(prices.run_reservation, DOLLAR);

    let vk = client.deploy(guest).await.unwrap();
    assert_eq!(vk.as_bytes(), &module_hash(guest));
    assert!(matches!(
        client.module_metadata(vk).await.unwrap(),
        ModuleMetadata::Immutable
    ));
    assert_eq!(client.deploy_gzip(guest).await.unwrap(), vk);
    assert_eq!(client.deploy_xz(guest).await.unwrap(), vk);
    assert_eq!(client.deploy_auto(guest).await.unwrap(), vk);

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

    let signing_nonce = SigningNonce::new([0x51; 32]);
    let schemes = BTreeSet::from(SignatureScheme::ALL);
    let scheme_list: Vec<_> = schemes.iter().copied().collect();
    let keys = client.public_keys(vk, signing_nonce, &scheme_list).await.unwrap();
    assert!(verify_public_keys(
        &vk,
        &signing_nonce,
        teevm.as_slice(),
        keys.keys(),
        keys.attestation()
    ));
    assert!(!verify_public_keys(
        &vk,
        &SigningNonce::new([0x52; 32]),
        teevm.as_slice(),
        keys.keys(),
        keys.attestation()
    ));
    let mut bad_attestation = keys.attestation().to_vec();
    bad_attestation[6] ^= 1;
    assert!(!verify_public_keys(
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

    let verified_pinned = verify_pinned_proof(&PinnedRun {
        canister_id: Some(teevm),
        vk,
        signing_nonce,
        public_keys: ran.public_keys(),
        attestation: ran.attestation(),
        committed: ran.committed(),
        signatures: ran.signatures(),
    })
    .unwrap();
    assert_eq!(verified_pinned.committed(), expected.as_slice());

    let end_balance = client.ledger_balance().await.unwrap();
    assert!(end_balance > 0 && end_balance < balance);
}
