use teevm_client::{
    MAINNET_SIGNER, MAINNET_SIGNER_PRINCIPAL, SignatureScheme, SignerClient, identity_ed25519, mainnet_signer,
    module_hash, signed_message, updatable_first, updatable_replace, verify_deploy,
};
use teevm_hedge::falcon;

const SIGNING_SEED_PREFIX: &str = "teevm/signer/v0";

#[test]
fn signer_fndsa_deploy_signature_cross_checks_with_teevm_core_verify_deploy() {
    let seed = [0x11u8; 32];
    let other_seed = [0x22u8; 32];
    let nonce = [0x33u8; 32];
    let pair = falcon::keygen(&seed);
    let other_pair = falcon::keygen(&other_seed);

    let wasm_v1 = b"\0asm\x01\0\0\0guest-v1";
    let wasm_v2 = b"\0asm\x01\0\0\0guest-v2";
    let hash_v1 = module_hash(wasm_v1);
    let hash_v2 = module_hash(wasm_v2);

    let digest_v1 = signed_message(1, &hash_v1, None);
    let sig_v1 = falcon::sign(SIGNING_SEED_PREFIX, &pair.secret_key, &[], &digest_v1, &nonce).unwrap();
    assert_eq!(pair.public_key.len(), 1793);
    assert_eq!(sig_v1.len(), 1280);
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &pair.public_key,
        &digest_v1,
        &sig_v1,
    ));
    let built_v1 = updatable_first(
        wasm_v1,
        1,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &pair.public_key,
        &sig_v1,
        false,
    )
    .unwrap();

    let digest_v2 = signed_message(2, &hash_v2, Some(&hash_v1));
    let sig_v2 = falcon::sign(SIGNING_SEED_PREFIX, &pair.secret_key, &[], &digest_v2, &nonce).unwrap();
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &pair.public_key,
        &digest_v2,
        &sig_v2,
    ));
    let built_v2 = updatable_replace(
        wasm_v2,
        2,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &pair.public_key,
        &sig_v2,
        hash_v1,
        false,
    )
    .unwrap();
    assert_eq!(built_v1.vk(), built_v2.vk());

    let mut wrong_digest = digest_v2;
    wrong_digest[0] ^= 0x01;
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &pair.public_key,
        &wrong_digest,
        &sig_v2,
    ));

    let mut tampered_sig = sig_v2.clone();
    tampered_sig[10] ^= 0x80;
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &pair.public_key,
        &digest_v2,
        &tampered_sig,
    ));

    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &other_pair.public_key,
        &digest_v2,
        &sig_v2,
    ));
}

#[test]
fn signer_client_mainnet_uses_mainnet_signer_principal() {
    let client = SignerClient::mainnet(identity_ed25519([0x42; 32])).unwrap();
    assert_eq!(MAINNET_SIGNER, "7rqb7-fqaaa-aaaay-aafsa-cai");
    assert_eq!(client.signer(), MAINNET_SIGNER_PRINCIPAL);
    assert_eq!(client.signer(), mainnet_signer());
}
