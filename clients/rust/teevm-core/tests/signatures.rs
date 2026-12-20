#[path = "common/schemes.rs"]
mod schemes;

use std::collections::BTreeMap;

#[cfg(feature = "ed25519")]
use ed25519_dalek::Signer as _;
use fn_dsa::DomainContext;
#[cfg(feature = "prove")]
use hpke::{
    Deserializable as _, Kem as _, OpModeR, Serializable as _, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::MlKem1024P384,
};
#[cfg(feature = "secp256k1")]
use k256::ecdsa::signature::hazmat::PrehashSigner as _;
#[cfg(feature = "prove")]
use rand_chacha_010::ChaCha20Rng;
#[cfg(feature = "prove")]
use rand_chacha_010::rand_core::SeedableRng as _;
use schemes::{falcon_pair, falcon_sign, hex, stdout_signature};
use sha2::{Digest as _, Sha256};
use teevm_core::{
    CERTIFIED_ATTESTATION_KEY_DOMAIN, PINNED_ATTESTATION_KEY, PUBLIC_KEYS_CONTEXT, Principal, SignatureScheme,
    SigningNonce, Vk, attestation_key_hash, ecdsa_prehash_is_zero, module_hash, public_keys_message, verify_deploy,
    verify_public_keys, verify_stdout,
};
#[cfg(feature = "prove")]
use teevm_core::{Nonce, PRIVATE_INPUT_INFO, seal};

#[cfg(feature = "prove")]
type Kem = MlKem1024P384;

#[cfg(feature = "prove")]
fn info(vk: &[u8; 32], nonce: &[u8; 32], caller: &[u8]) -> Vec<u8> {
    let mut out = PRIVATE_INPUT_INFO.to_vec();
    out.extend_from_slice(vk);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&u32::try_from(caller.len()).unwrap().to_be_bytes());
    out.extend_from_slice(caller);
    out
}

#[cfg(feature = "prove")]
fn hpke_pair(seed: [u8; 32]) -> (Vec<u8>, <Kem as hpke::Kem>::PrivateKey) {
    let secret = <Kem as hpke::Kem>::PrivateKey::from_bytes(&seed).unwrap();
    let public = Kem::sk_to_pk(&secret).to_bytes().to_vec();
    (public, secret)
}

#[cfg(feature = "prove")]
fn open(secret: &<Kem as hpke::Kem>::PrivateKey, sealed: &[u8], bound: &[u8]) -> Option<Vec<u8>> {
    let (enc, ciphertext) = sealed.split_at_checked(1665)?;
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).ok()?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(&OpModeR::Base, secret, &enc, bound, ciphertext, &[])
        .ok()
}

#[cfg(feature = "prove")]
#[test]
fn seal_opens_only_for_the_same_vk_nonce_and_caller() {
    let (public, secret) = hpke_pair([9u8; 32]);
    assert_eq!(public.len(), 1665);
    let vk = Vk::new([2u8; 32]);
    let nonce = Nonce::new([3u8; 32]);
    let caller = Principal::self_authenticating([4u8; 32]);
    let mut rng = ChaCha20Rng::from_seed([5u8; 32]);
    let sealed = seal(&public, &vk, &nonce, &caller, b"secret input", &mut rng).unwrap();
    let bound = info(vk.as_bytes(), nonce.as_bytes(), caller.as_slice());
    assert_eq!(
        open(&secret, &sealed, &bound).as_deref(),
        Some(b"secret input".as_slice())
    );

    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert!(open(&secret, &flipped, &bound).is_none());

    let mut enc_flipped = sealed.clone();
    enc_flipped[0] ^= 1;
    assert!(open(&secret, &enc_flipped, &bound).is_none());

    let other = Principal::self_authenticating([6u8; 32]);
    assert!(
        open(
            &secret,
            &sealed,
            &info(vk.as_bytes(), nonce.as_bytes(), other.as_slice())
        )
        .is_none()
    );
    assert!(open(&secret, &sealed, &info(&[7u8; 32], nonce.as_bytes(), caller.as_slice())).is_none());
    assert!(open(&secret, &sealed, &info(vk.as_bytes(), &[8u8; 32], caller.as_slice())).is_none());
    assert!(seal(&[0u8; 32], &vk, &nonce, &caller, b"x", &mut rng).is_err());
    assert!(seal(&public[..1664], &vk, &nonce, &caller, b"x", &mut rng).is_err());
}

#[cfg(feature = "secp256k1")]
fn ecdsa_key() -> k256::ecdsa::SigningKey {
    let scalar = Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::from_repr([0x22u8; 32].into())).unwrap();
    k256::ecdsa::SigningKey::from(scalar)
}

#[cfg(feature = "secp256k1")]
fn schnorr_key() -> k256::schnorr::SigningKey {
    k256::schnorr::SigningKey::from_bytes(&ecdsa_key().to_bytes()).unwrap()
}

#[test]
fn attestation_hash_is_domain_separated_and_changes_when_a_bit_flips() {
    let (_, key) = falcon_pair(4);
    let mut expected = Sha256::new();
    expected.update(CERTIFIED_ATTESTATION_KEY_DOMAIN);
    expected.update(&key);
    assert_eq!(attestation_key_hash(&key), expected.finalize().as_slice());
    let mut flipped = key.clone();
    flipped[20] ^= 1;
    assert_ne!(attestation_key_hash(&key), attestation_key_hash(&flipped));
}

#[test]
fn the_ecdsa_zero_scalar_is_the_zero_digest_or_the_group_order() {
    let order = hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    assert!(ecdsa_prehash_is_zero(&[0u8; 32]));
    assert!(ecdsa_prehash_is_zero(&order));
    let mut below = order.clone();
    below[31] -= 1;
    assert!(!ecdsa_prehash_is_zero(&below));
    let mut above = order.clone();
    above[31] += 1;
    assert!(!ecdsa_prehash_is_zero(&above));
    let mut one = [0u8; 32];
    one[31] = 1;
    assert!(!ecdsa_prehash_is_zero(&one));
    assert!(!ecdsa_prehash_is_zero(&[0u8; 31]));
    assert!(!ecdsa_prehash_is_zero(&[0u8; 33]));
}

#[cfg(feature = "secp256k1")]
#[test]
fn secp256k1_stdout_signatures_verify_the_raw_message_and_reject_tampering() {
    let digest: [u8; 32] = Sha256::digest(b"preimage").into();
    let ecdsa = ecdsa_key();
    let ecdsa_sig: k256::ecdsa::Signature = ecdsa.sign_prehash(&digest).unwrap();
    let ecdsa_sig = ecdsa_sig.normalize_s().to_bytes().to_vec();
    let ecdsa_pk = ecdsa.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    assert!(verify_stdout(
        SignatureScheme::Ecdsa_Secp256k1,
        &ecdsa_pk,
        &digest,
        &ecdsa_sig
    ));
    let hashed = Sha256::digest(digest);
    assert!(!verify_stdout(
        SignatureScheme::Ecdsa_Secp256k1,
        &ecdsa_pk,
        hashed.as_slice(),
        &ecdsa_sig
    ));
    let mut flipped_digest = digest;
    flipped_digest[0] ^= 1;
    assert!(!verify_stdout(
        SignatureScheme::Ecdsa_Secp256k1,
        &ecdsa_pk,
        &flipped_digest,
        &ecdsa_sig
    ));
    let mut flipped_sig = ecdsa_sig.clone();
    flipped_sig[10] ^= 1;
    assert!(!verify_stdout(
        SignatureScheme::Ecdsa_Secp256k1,
        &ecdsa_pk,
        &digest,
        &flipped_sig
    ));
    assert!(!verify_stdout(
        SignatureScheme::Ecdsa_Secp256k1,
        &ecdsa_pk,
        &digest[..31],
        &ecdsa_sig
    ));
    assert!(!verify_stdout(
        SignatureScheme::Ecdsa_Secp256k1,
        &ecdsa_pk,
        &[0u8; 33],
        &ecdsa_sig
    ));

    let zero: k256::ecdsa::Signature = ecdsa.sign_prehash(&[0u8; 32]).unwrap();
    let zero = zero.normalize_s().to_bytes();
    assert!(!verify_stdout(
        SignatureScheme::Ecdsa_Secp256k1,
        &ecdsa_pk,
        &[0u8; 32],
        &zero
    ));

    let schnorr = schnorr_key();
    let aux = [0u8; 32];
    let schnorr_sig = schnorr.sign_raw(b"any length", &aux).unwrap().to_bytes().to_vec();
    let schnorr_pk = schnorr.verifying_key().to_bytes().to_vec();
    assert!(verify_stdout(
        SignatureScheme::Schnorr_Secp256k1,
        &schnorr_pk,
        b"any length",
        &schnorr_sig
    ));
    assert!(!verify_stdout(
        SignatureScheme::Schnorr_Secp256k1,
        &schnorr_pk,
        b"any lengtH",
        &schnorr_sig
    ));
}

#[cfg(feature = "ed25519")]
#[test]
fn ed25519_stdout_and_deploy_signatures_verify_the_raw_message() {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let ed_sig = ed.sign(b"stdout").to_bytes().to_vec();
    let ed_pk = ed.verifying_key().to_bytes().to_vec();
    assert!(verify_stdout(SignatureScheme::Ed25519, &ed_pk, b"stdout", &ed_sig));
    assert!(!verify_stdout(SignatureScheme::Ed25519, &ed_pk, b"stdout!", &ed_sig));
    assert!(verify_deploy(
        SignatureScheme::Ed25519,
        &ed_pk,
        &module_hash(b"wasm"),
        &ed.sign(&module_hash(b"wasm")).to_bytes()
    ));
}

#[test]
fn falcon_stdout_and_deploy_signatures_verify_the_raw_message() {
    let (falcon_sk, falcon_pk) = falcon_pair(1);
    let falcon_sig = falcon_sign(&falcon_sk, &fn_dsa::DOMAIN_NONE, b"stdout");
    assert!(verify_stdout(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &falcon_pk,
        b"stdout",
        &falcon_sig
    ));
    assert!(!verify_stdout(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &falcon_pk,
        b"stdout!",
        &falcon_sig
    ));
    let mut bad = falcon_sig.clone();
    bad[3] ^= 1;
    assert!(!verify_stdout(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &falcon_pk,
        b"stdout",
        &bad
    ));
    let deploy = module_hash(b"wasm");
    let deploy_sig = falcon_sign(&falcon_sk, &fn_dsa::DOMAIN_NONE, &deploy);
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &falcon_pk,
        &deploy,
        &deploy_sig
    ));
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &falcon_pk,
        &module_hash(b"wasm!"),
        &deploy_sig
    ));
}

#[test]
fn public_keys_attestation_binds_nonce_canister_and_keys() {
    let vk = Vk::new([0x11; 32]);
    let nonce = SigningNonce::new([0x22; 32]);
    let canister = Principal::from_slice(&[0x01, 0x02]);
    let (ed_pk, _) = stdout_signature(SignatureScheme::Ed25519);
    let mut keys = BTreeMap::new();
    keys.insert(SignatureScheme::Ed25519, ed_pk.clone());
    let message = public_keys_message(&vk, &nonce, canister.as_slice(), &keys).unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(vk.as_bytes());
    expected.extend_from_slice(nonce.as_bytes());
    expected.push(2);
    expected.extend_from_slice(canister.as_slice());
    expected.push(1);
    expected.push(7);
    expected.extend_from_slice(b"ed25519");
    expected.extend_from_slice(&32u16.to_be_bytes());
    expected.extend_from_slice(&ed_pk);
    assert_eq!(message, expected);

    let (secret, public) = falcon_pair(2);
    let attestation = falcon_sign(&secret, &DomainContext(PUBLIC_KEYS_CONTEXT), &message);
    if PINNED_ATTESTATION_KEY.as_slice() != public.as_slice() {
        // Production/mainnet build: pinned constant rejects attestations from non-mainnet keys.
        assert!(!verify_public_keys(
            &vk,
            &nonce,
            canister.as_slice(),
            &keys,
            &attestation
        ));
        return;
    }

    assert!(verify_public_keys(
        &vk,
        &nonce,
        canister.as_slice(),
        &keys,
        &attestation
    ));

    let other_nonce = SigningNonce::new([0x23; 32]);
    assert!(!verify_public_keys(
        &vk,
        &other_nonce,
        canister.as_slice(),
        &keys,
        &attestation
    ));
    assert!(!verify_public_keys(&vk, &nonce, &[0x01, 0x03], &keys, &attestation));
    let mut tampered_keys = keys.clone();
    tampered_keys.get_mut(&SignatureScheme::Ed25519).unwrap()[0] ^= 1;
    assert!(!verify_public_keys(
        &vk,
        &nonce,
        canister.as_slice(),
        &tampered_keys,
        &attestation
    ));
    let mut bad = attestation.clone();
    bad[4] ^= 1;
    assert!(!verify_public_keys(&vk, &nonce, canister.as_slice(), &keys, &bad));

    let stdout_sig = falcon_sign(&secret, &fn_dsa::DOMAIN_NONE, &message);
    assert!(!verify_public_keys(
        &vk,
        &nonce,
        canister.as_slice(),
        &keys,
        &stdout_sig
    ));
    assert!(!verify_stdout(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &public,
        &message,
        &attestation
    ));
    assert!(!verify_public_keys(
        &vk,
        &nonce,
        canister.as_slice(),
        &BTreeMap::<_, Vec<u8>>::new(),
        &attestation
    ));
}
