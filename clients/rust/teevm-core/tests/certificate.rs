#![cfg(feature = "ic-cert")]

mod common;

use common::{Cbor, Ic, NOW, SELF_DESCRIBED_TAG, falcon_pair, leb128, ranges_bytes};
use ic_certification::hash_tree::{fork, label, leaf, pruned};
use sha2::{Digest as _, Sha256};
use teevm_core::{
    ATTESTATION_KEY_LEN, AttestationKey, CERTIFICATE_MAX_AGE, ClientError, MAINNET_ATTESTATION_KEY, MAINNET_ROOT_KEY,
    MAINNET_TEEVM, Principal, ROOT_KEY_LEN, RootKey, VerificationFailure, attestation_key_hash, mainnet_teevm,
    verify_attestation_key, verify_certificate,
};

fn certificate_error(result: Result<(), ClientError>) -> bool {
    matches!(result, Err(ClientError::Verification(VerificationFailure::Certificate)))
}

fn check(ic: &Ic, certificate: &[u8]) -> Result<(), ClientError> {
    verify_certificate(certificate, &ic.canister, &ic.root, NOW, CERTIFICATE_MAX_AGE)
}

#[test]
fn root_keys_must_be_der_length() {
    assert_eq!(MAINNET_ROOT_KEY.len(), ROOT_KEY_LEN);
    assert!(RootKey::from_der(vec![0; 10]).is_err());
}

#[test]
fn certificate_binds_the_key_and_rejects_a_bad_signature_or_a_tampered_key() {
    let (_, public) = falcon_pair(5);
    let ic = Ic::new();
    let certificate = ic.direct(&public, NOW);
    let verified =
        verify_attestation_key(&public, &certificate, &ic.canister, &ic.root, NOW, CERTIFICATE_MAX_AGE).unwrap();
    assert_eq!(verified.public_key(), public.as_slice());
    assert_eq!(verified.certificate(), certificate.as_slice());

    let mut tampered = public.clone();
    tampered[8] ^= 1;
    assert!(matches!(
        verify_attestation_key(
            &tampered,
            &certificate,
            &ic.canister,
            &ic.root,
            NOW,
            CERTIFICATE_MAX_AGE
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::AttestationBinding)
    ));

    let mut bad_cert = certificate.clone();
    let sig_at = bad_cert.iter().rposition(|byte| *byte != 0).unwrap();
    bad_cert[sig_at] ^= 1;
    assert!(certificate_error(check(&ic, &bad_cert)));
    assert!(certificate_error(verify_certificate(
        &certificate,
        &ic.canister,
        &RootKey::mainnet(),
        NOW,
        CERTIFICATE_MAX_AGE
    )));
    assert!(matches!(
        verify_attestation_key(
            &public,
            &certificate,
            &ic.canister,
            &ic.root,
            NOW + CERTIFICATE_MAX_AGE + 1,
            CERTIFICATE_MAX_AGE
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Certificate)
    ));
    assert!(matches!(
        verify_attestation_key(
            &public,
            &certificate,
            &Principal::from_slice(&[0x0a, 0x0c]),
            &ic.root,
            NOW,
            CERTIFICATE_MAX_AGE
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Certificate)
    ));
    assert!(matches!(
        verify_attestation_key(b"short", &certificate, &ic.canister, &ic.root, NOW, CERTIFICATE_MAX_AGE).unwrap_err(),
        ClientError::Verification(VerificationFailure::AttestationBinding)
    ));

    let mut not_falcon = public.clone();
    not_falcon[1..].fill(0xff);
    let certified = ic.direct(&not_falcon, NOW);
    assert!(matches!(
        verify_attestation_key(
            &not_falcon,
            &certified,
            &ic.canister,
            &ic.root,
            NOW,
            CERTIFICATE_MAX_AGE
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::AttestationBinding)
    ));
}

#[test]
fn the_time_window_is_inclusive_on_both_sides() {
    let ic = Ic::new();
    let certificate = ic.direct(b"key", NOW);
    let at = |now| verify_certificate(&certificate, &ic.canister, &ic.root, now, CERTIFICATE_MAX_AGE);
    assert!(at(NOW - CERTIFICATE_MAX_AGE).is_ok());
    assert!(at(NOW + CERTIFICATE_MAX_AGE).is_ok());
    assert!(certificate_error(at(NOW - CERTIFICATE_MAX_AGE - 1)));
    assert!(certificate_error(at(NOW + CERTIFICATE_MAX_AGE + 1)));
}

#[test]
fn invalid_time_leaves_are_rejected() {
    let ic = Ic::new();
    let with_time = |time_leaf: Vec<u8>| {
        common::signed_tree(
            &common::tree_with_time(&ic.canister, &[0; 32], time_leaf),
            &ic.root_secret,
            None,
        )
    };
    let max = with_time(leb128(u64::MAX));
    assert!(verify_certificate(&max, &ic.canister, &ic.root, u128::from(u64::MAX), 0).is_ok());

    let mut overflow = vec![0xff; 9];
    overflow.push(0x02);
    assert!(certificate_error(verify_certificate(
        &with_time(overflow),
        &ic.canister,
        &ic.root,
        u128::from(u64::MAX),
        u128::MAX
    )));
    assert!(certificate_error(check(&ic, &with_time(Vec::new()))));
    assert!(certificate_error(check(&ic, &with_time(vec![0x80]))));
}

#[test]
fn a_delegated_certificate_needs_ranges_that_contain_the_canister() {
    let (_, public) = falcon_pair(6);
    let ic = Ic::new();
    let canister = ic.canister.as_slice();

    let accepted = ic.delegated(&public, NOW, &ic.covering_tree());
    assert_eq!(
        verify_attestation_key(&public, &accepted, &ic.canister, &ic.root, NOW, CERTIFICATE_MAX_AGE)
            .unwrap()
            .public_key(),
        public.as_slice()
    );

    let second_shard = ic.ranges_tree(fork(
        label(b"0".as_slice(), leaf(ranges_bytes(&[(&[0x00], &[0x01])]))),
        label(b"1".as_slice(), leaf(ranges_bytes(&[(&[0x0a], &[0x0a, 0xff])]))),
    ));
    assert!(check(&ic, &ic.delegated(&public, NOW, &second_shard)).is_ok());

    let pruned_ranges = ic.ranges_tree(pruned([0x44; 32]));
    assert!(certificate_error(check(
        &ic,
        &ic.delegated(&public, NOW, &pruned_ranges)
    )));

    let empty_ranges = ic.ranges_tree(label(b"0".as_slice(), leaf(ranges_bytes(&[]))));
    assert!(certificate_error(check(
        &ic,
        &ic.delegated(&public, NOW, &empty_ranges)
    )));

    let elsewhere = ic.ranges_tree(label(b"0".as_slice(), leaf(ranges_bytes(&[(&[0x00], &[0x0a, 0x0a])]))));
    assert!(certificate_error(check(&ic, &ic.delegated(&public, NOW, &elsewhere))));
    let above = ic.ranges_tree(label(
        b"0".as_slice(),
        leaf(ranges_bytes(&[(&[0x0a, 0x0c], &[0x0a, 0xff])])),
    ));
    assert!(certificate_error(check(&ic, &ic.delegated(&public, NOW, &above))));

    let mut trailing = ranges_bytes(&[(canister, canister)]);
    trailing.push(0x00);
    let trailing = ic.ranges_tree(label(b"0".as_slice(), leaf(trailing)));
    assert!(certificate_error(check(&ic, &ic.delegated(&public, NOW, &trailing))));

    let covering_shard = label(b"1".as_slice(), leaf(ranges_bytes(&[(canister, canister)])));
    let nested_shard = label(b"0".as_slice(), label(b"x".as_slice(), leaf(ranges_bytes(&[]))));
    let deep = ic.ranges_tree(fork(nested_shard, covering_shard));
    assert!(certificate_error(check(&ic, &ic.delegated(&public, NOW, &deep))));
    let unlabeled = ic.ranges_tree(leaf(ranges_bytes(&[(canister, canister)])));
    assert!(certificate_error(check(&ic, &ic.delegated(&public, NOW, &unlabeled))));

    let no_ranges = ic.subnet_key_tree();
    assert!(certificate_error(check(&ic, &ic.delegated(&public, NOW, &no_ranges))));

    let legacy = ic.delegated(&public, NOW, &ic.legacy_tree(ranges_bytes(&[(canister, canister)])));
    assert!(check(&ic, &legacy).is_ok());
    let legacy_elsewhere = ic.delegated(&public, NOW, &ic.legacy_tree(ranges_bytes(&[(&[0x00], &[0x01])])));
    assert!(certificate_error(check(&ic, &legacy_elsewhere)));
}

#[test]
fn delegations_must_chain_from_the_root_to_the_subnet_key() {
    let ic = Ic::new();
    let tree = common::outer_tree(&ic.canister, &[0; 32], NOW);
    let delegation = |certificate: Vec<u8>| {
        Cbor::Map(vec![
            (Cbor::text("subnet_id"), Cbor::bytes(ic.subnet.as_slice())),
            (Cbor::text("certificate"), Cbor::Bytes(certificate)),
        ])
    };
    let root_signed = common::signed_tree(&ic.covering_tree(), &ic.root_secret, None);
    let valid = common::signed_tree(&tree, &ic.subnet_secret, Some(delegation(root_signed.clone())));
    assert!(check(&ic, &valid).is_ok());

    let root_signs_outer = common::signed_tree(&tree, &ic.root_secret, Some(delegation(root_signed.clone())));
    assert!(certificate_error(check(&ic, &root_signs_outer)));

    let subnet_signs_delegation = common::signed_tree(&ic.covering_tree(), &ic.subnet_secret, None);
    let self_delegated = common::signed_tree(&tree, &ic.subnet_secret, Some(delegation(subnet_signs_delegation)));
    assert!(certificate_error(check(&ic, &self_delegated)));

    let nested = common::signed_tree(&ic.covering_tree(), &ic.root_secret, Some(delegation(root_signed)));
    let twice = common::signed_tree(&tree, &ic.subnet_secret, Some(delegation(nested)));
    assert!(certificate_error(check(&ic, &twice)));

    let canister = ic.canister.as_slice();
    let with_subnet_key = |subnet_key: Vec<u8>| {
        let ranges = label(b"0".as_slice(), leaf(ranges_bytes(&[(canister, canister)])));
        let key = label(b"public_key".as_slice(), leaf(subnet_key));
        let delegation_tree = fork(
            label(b"canister_ranges".as_slice(), label(ic.subnet.as_slice(), ranges)),
            label(b"subnet".as_slice(), label(ic.subnet.as_slice(), key)),
        );
        let root_signed = common::signed_tree(&delegation_tree, &ic.root_secret, None);
        check(
            &ic,
            &common::signed_tree(&tree, &ic.subnet_secret, Some(delegation(root_signed))),
        )
    };
    let der = common::der_of(&ic.subnet_secret);
    assert!(with_subnet_key(der.clone()).is_ok());
    let mut wrong_prefix = der.clone();
    wrong_prefix[10] ^= 1;
    assert!(certificate_error(with_subnet_key(wrong_prefix)));
    assert!(certificate_error(with_subnet_key(
        der[common::DER_PREFIX.len()..].to_vec()
    )));
    let mut extended = der;
    extended.push(0);
    assert!(certificate_error(with_subnet_key(extended)));
}

#[test]
fn self_described_cbor_tag_and_truncated_input_are_handled() {
    let ic = Ic::new();
    let tree = common::outer_tree(&ic.canister, &[0; 32], NOW);
    let tagged = Cbor::Tag(
        SELF_DESCRIBED_TAG,
        Box::new(common::certificate_cbor(&tree, &ic.root_secret, None)),
    );
    assert!(check(&ic, &tagged.encode()).is_ok());

    let valid = common::signed_tree(&tree, &ic.root_secret, None);
    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(certificate_error(check(&ic, &trailing)));
    for len in 0..valid.len() {
        assert!(certificate_error(check(&ic, &valid[..len])), "prefix of {len} bytes");
    }
}

/// Captured mainnet IC state-tree certificate from `tacke-5iaaa-aaaay-aae4q-cai` on 2026-12-19.
const CAPTURED_MAINNET_CERT_HEX: &str = concat!(
    "d9d9f7a364747265658301830183018204582067f803b56ef1fbccd84b28511648c67ed3c94594e90c6d2ec1b3b56a85780ca0",
    "83024863616e6973746572830182045820aaed9765ac23f5ebe7fbdcfef3447c5099291a169430bd987cdbda6797ff7b558301",
    "8301830182045820380ca39c64f56fef0d64daa3c8ca4df88256eaade78f8786f889e0b07bcffc7a8301830183018301820458",
    "20d1af6e10ef320346bd0fbd883abfc56148274cea05e6228fbe5d10965a5c4bb283024a000000000300013901018301830183",
    "0182045820de18a06bd8205175b805a52c561367891bd28b124c5d9105f826ea8a99791fce83024e6365727469666965645f64",
    "617461820358201b255d7d02d83bc159123aacdd2c736ac83b07dd06a2bb8df8b5a6140367c4cf8204582059b700fbe8c56461",
    "68c2d35e5c2d21abe33bf9f9dd763142c4e88db7d200818082045820318965615eb8f50f0cdc75a23ea09032750e88f5122d22",
    "c09c9a0e4683f3c6fb820458208b9d7621bf152ce91d4b25d997500b93bf3ae615a3a78ed18df17a559be5f9eb82045820f0d5",
    "31682908b69b4345ebf4abe55c26a1583fd42dbcc3aa28d03da0acc7fef582045820bebf1828928729d96442a37a2837d15555",
    "15b705f086e315fb1bc1d331eae29882045820ac05dc50bfb4e7f8f18c7451223ab7abe7d4df29e8d65232a319eeb60e584c1a",
    "820458209c656b98214618182373a9eff02c2cec2d89672667e53ac405287cfa1c38faba82045820150092f12a071e456efddd",
    "ee31560c2d4ba3b23881053eae3c5613b4bf69c3208301820458201f810430729c09d85ba75d2aeb475a8cce176aa706033b4a",
    "65ddc051b1dd950b830182045820025ae3e91bfbea66c159750860e754ed69bdcf208d52001e5c03db3b31cbfb7f8302447469",
    "6d6582034994b7b5a6c3d7b6f918697369676e61747572655830a8206b588e49694c3ed076b86ea4d574b45ce1609022a3f0f0",
    "d7a971cfa9acf95cd2c2e63b4acf966125da4e718cc0926a64656c65676174696f6ea2697375626e65745f6964581d00ff6bba",
    "9d4a1b071a622a5810ad2d171fa8fd9711cacaa1785d0172026b63657274696669636174655904a1d9d9f7a264747265658301",
    "830182045820c9457d11db18c47cacb3d8e98547d898b2ab5d1304426bb257cba4d363efcd46830183024f63616e6973746572",
    "5f72616e67657383018301830183018301830183018301820458204ee61072fa6b7d147271617cadbed197aa80853811fd462f",
    "3f84da96520f5f3a8302581d00ff6bba9d4a1b071a622a5810ad2d171fa8fd9711cacaa1785d01720283024a0000000000f0a4",
    "93010182035832d9d9f782824a0000000000f0a49301014a0000000000f0a4930101824a000000000300000001014a00000000",
    "030fffff0101820458207a5fcda4a5254826a241f176320ad81622332e0d7c6d1487c693ac6a7b6936e6820458209dc4b4ddd0",
    "70e62beccf13591dcb699e0bcf61d64ffcd7670ba27072c14a4114820458201ecaade31391025a26c76daecb4770d62f581b81",
    "d0c0f06a640ddc6dc03af16282045820709143d3051575b12b977a3e21623bb1d281413b5209a5597553e35d70fa981b820458",
    "20899e694f61c5d169cb4146ab46313b522f4f7487362e4c3804e7505db5aa4d03820458209ee46310713950cefcb8a470ef56",
    "d53b51db3d994a66d84474d62ef26895791882045820b19d9437767500c0bec09d6e9e94354adb0c1b0c998e1600929d6e5709",
    "60813d8204582046dbf4f49ba6f21b2b246ee3e555077b87feaf5f1671ff0ce50e4dc9f6afd8e58301820458202de96aa16f7b",
    "09d10af3db80dc1f5c75ce6f5bba56bdf6d11e5b1f51e87b1e0183018302467375626e65748301830183018301830183018301",
    "830182045820086e103f6a7b9c792996f83c0d39bf8d5ab2fa73bb309e47be33c572ab28ce978302581d00ff6bba9d4a1b071a",
    "622a5810ad2d171fa8fd9711cacaa1785d0172028301830182045820757c2838d716d4a0dd4ba9e1d89d932ce35bad728bfd14",
    "c155687027312138f183024a7075626c69635f6b657982035885308182301d060d2b0601040182dc7c0503010201060c2b0601",
    "040182dc7c0503020103610089fc2eb01ed91358be72ff6a21dafb85589ebb1fb8a377f2e68d6c108ebf8e724c47232cdfc129",
    "0b4cd2db7518042cdb074c0bc7af5d538c0ee60c87a7a497cedf428348bd4d2ef265e2c85fa35db12a2ec48278084569b5d9e2",
    "8456bdd901408302447479706582034b6170706c69636174696f6e8204582028609cbb675226055ad3b0bf980a4339beea7e2c",
    "46be932266ef02ba61b96c52820458204f78e681670986fae0c2b337ac716e622e06cef459dd0b913aa36f75583ac808820458",
    "201ecafe0a4dc743451aed984eaf3bb8247dda07b773dda2ac4c299fe429c0403f82045820cd94ae2f0024258e581a63ff415b",
    "43f800a27fb10d1cd9bc1a5f867c938c8aee82045820bcff2b887a74ea3fe723053a806487330f37e0c8467bd079898098cf58",
    "7c0e5e820458203f9386ae1b918d8e068ca5ca994f8d346c4c63963fe6c413c3808060a77b35bf82045820f37c8722f264ec2d",
    "b5a33508178ba96c01df0c77c247832db1e8018fe9ff92ca83024474696d65820349adc0caaa81d7b6f918697369676e617475",
    "7265583089b96b1b87503c22bc5e4ffd5649e2486c1791e6f2fe276aae7dc95f3032ead1baeaa06d27b3fe5e19c228287129ded6",
);

const CAPTURED_MAINNET_TIME_NS: u128 = 1_797_739_703_148_829_588;

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn pinned_mainnet_attestation_key_verifies_against_captured_ic_certificate() {
    let cert = decode_hex(CAPTURED_MAINNET_CERT_HEX);
    assert_eq!(cert.len(), 1990);
    assert_eq!(MAINNET_ATTESTATION_KEY.len(), ATTESTATION_KEY_LEN);
    assert_eq!(
        encode_hex(&Sha256::digest(MAINNET_ATTESTATION_KEY)),
        "d5f3291b6d52a48075aaea2b77225877653afd60168f2fc6fe3e4f809fdf2df4"
    );
    assert_eq!(
        encode_hex(&attestation_key_hash(&MAINNET_ATTESTATION_KEY)),
        "1b255d7d02d83bc159123aacdd2c736ac83b07dd06a2bb8df8b5a6140367c4cf"
    );

    let canister = mainnet_teevm();
    assert_eq!(canister.to_text(), MAINNET_TEEVM);
    assert_eq!(AttestationKey::mainnet().as_bytes(), &MAINNET_ATTESTATION_KEY);

    let verified = verify_attestation_key(
        &MAINNET_ATTESTATION_KEY,
        &cert,
        &canister,
        &RootKey::mainnet(),
        CAPTURED_MAINNET_TIME_NS,
        CERTIFICATE_MAX_AGE,
    )
    .expect("captured mainnet IC certificate must verify against MAINNET_ROOT_KEY");
    assert_eq!(verified.public_key(), &MAINNET_ATTESTATION_KEY);
    assert_eq!(verified.certificate(), cert.as_slice());

    let mut tampered_key = MAINNET_ATTESTATION_KEY;
    tampered_key[100] ^= 1;
    assert_eq!(
        verify_attestation_key(
            &tampered_key,
            &cert,
            &canister,
            &RootKey::mainnet(),
            CAPTURED_MAINNET_TIME_NS,
            CERTIFICATE_MAX_AGE,
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::AttestationBinding)
    );

    let mut tampered_cert = cert.clone();
    *tampered_cert.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_attestation_key(
            &MAINNET_ATTESTATION_KEY,
            &tampered_cert,
            &canister,
            &RootKey::mainnet(),
            CAPTURED_MAINNET_TIME_NS,
            CERTIFICATE_MAX_AGE,
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Certificate)
    );

    assert_eq!(
        verify_attestation_key(
            &MAINNET_ATTESTATION_KEY,
            &cert,
            &Principal::from_text("aaaaa-aa").unwrap(),
            &RootKey::mainnet(),
            CAPTURED_MAINNET_TIME_NS,
            CERTIFICATE_MAX_AGE,
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Certificate)
    );

    assert_eq!(
        verify_attestation_key(
            &MAINNET_ATTESTATION_KEY,
            &cert,
            &canister,
            &RootKey::mainnet(),
            CAPTURED_MAINNET_TIME_NS + CERTIFICATE_MAX_AGE + 1,
            CERTIFICATE_MAX_AGE,
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Certificate)
    );
}
