#![cfg(feature = "sign")]

use rand_chacha_03::ChaCha20Rng;
use rand_chacha_03::rand_core::SeedableRng as _;
use teevm_core::{
    ArgumentError, FALCON_SECRET_KEY_LEN, SignatureScheme, falcon_public_key_from_secret, generate_falcon_keypair,
    public_key_decodes, public_key_len, sign_deploy_falcon, signature_len, signed_message, updatable_vk, verify_deploy,
};

#[test]
fn generate_keypair_derives_matching_pk_and_vk_and_redacts_debug() {
    let mut rng = ChaCha20Rng::from_seed([0x11; 32]);
    let pair = generate_falcon_keypair(&mut rng);
    assert_eq!(
        pair.public_key().len(),
        public_key_len(SignatureScheme::Fn_Dsa_1024_V0_4_0)
    );
    assert_eq!(pair.secret_key().len(), FALCON_SECRET_KEY_LEN);
    assert!(public_key_decodes(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        pair.public_key()
    ));
    assert_eq!(
        pair.vk().as_bytes(),
        &updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, pair.public_key())
    );
    assert_eq!(
        falcon_public_key_from_secret(pair.secret_key()).unwrap(),
        pair.public_key()
    );

    let debug = format!("{pair:?}");
    assert!(debug.contains("<redacted>"), "{debug}");
    let secret_hex: String = pair.secret_key().iter().map(|b| format!("{b:02x}")).collect();
    assert!(!debug.contains(&secret_hex[..32]), "debug must not leak secret bytes");
}

#[test]
fn sign_deploy_falcon_verifies_v1_and_v2_and_rejects_bad_inputs() {
    let mut rng = ChaCha20Rng::from_seed([0x22; 32]);
    let pair = generate_falcon_keypair(&mut rng);
    let hash_v1 = [0xaa; 32];
    let hash_v2 = [0xbb; 32];

    let sig_v1 = sign_deploy_falcon(pair.secret_key(), 1, &hash_v1, None, &mut rng).unwrap();
    assert_eq!(sig_v1.len(), signature_len(SignatureScheme::Fn_Dsa_1024_V0_4_0));
    let msg_v1 = signed_message(1, &hash_v1, None);
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        pair.public_key(),
        &msg_v1,
        &sig_v1
    ));
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        pair.public_key(),
        &signed_message(2, &hash_v1, None),
        &sig_v1
    ));

    let sig_v2 = sign_deploy_falcon(pair.secret_key(), 2, &hash_v2, Some(&hash_v1), &mut rng).unwrap();
    let msg_v2 = signed_message(2, &hash_v2, Some(&hash_v1));
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        pair.public_key(),
        &msg_v2,
        &sig_v2
    ));
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        pair.public_key(),
        &signed_message(2, &hash_v2, None),
        &sig_v2
    ));

    assert_eq!(
        sign_deploy_falcon(pair.secret_key(), 0, &hash_v1, None, &mut rng).unwrap_err(),
        ArgumentError::VersionTooLow { version: 0 }
    );
    assert_eq!(
        sign_deploy_falcon(&[0u8; 16], 1, &hash_v1, None, &mut rng).unwrap_err(),
        ArgumentError::SecretKey {
            scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0
        }
    );

    let mut corrupted = pair.secret_key().to_vec();
    *corrupted.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        sign_deploy_falcon(&corrupted, 1, &hash_v1, None, &mut rng).unwrap_err(),
        ArgumentError::DeploySignature
    );
}
