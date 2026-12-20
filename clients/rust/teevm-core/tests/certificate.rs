#![cfg(feature = "ic-cert")]

mod common;

use common::{Cbor, Ic, NOW, SELF_DESCRIBED_TAG, falcon_pair, leb128, ranges_bytes};
use ic_certification::hash_tree::{fork, label, leaf, pruned};
use sha2::{Digest as _, Sha256};
use teevm_core::{
    ATTESTATION_KEY_LEN, CERTIFICATE_MAX_AGE, ClientError, MAINNET_ATTESTATION_KEY, MAINNET_ROOT_KEY, MAINNET_TEEVM,
    Principal, ROOT_KEY_LEN, RootKey, VerificationFailure, attestation_key_hash, certificate_time_ns, mainnet_teevm,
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
    assert_eq!(certificate_time_ns(&certificate).unwrap(), NOW);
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

/// Captured mainnet IC state-tree certificate fixture updated alongside `src/mainnet_attestation_key.hex`
/// by `scripts/export-attestation-key.sh --write`.
const MAINNET_CERT_FIXTURE: &str = include_str!("mainnet_attestation_cert.txt");

fn fixture_field<'a>(name: &str) -> &'a str {
    MAINNET_CERT_FIXTURE
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}: ")))
        .unwrap_or_else(|| panic!("missing {name} in mainnet_attestation_cert.txt"))
        .trim()
}

fn fixture_cert_hex() -> String {
    let mut lines = MAINNET_CERT_FIXTURE.lines();
    while let Some(line) = lines.next() {
        if line.trim() == "certificate_hex:" {
            return lines.map(str::trim).filter(|l| !l.is_empty()).collect();
        }
    }
    panic!("missing certificate_hex in mainnet_attestation_cert.txt")
}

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
    let cert = decode_hex(&fixture_cert_hex());
    let expected_canister = fixture_field("canister_id");
    let expected_sha256 = fixture_field("public_key_sha256");
    let expected_certified_data = fixture_field("certified_data");
    let captured_time_ns: u128 = fixture_field("verified_at_ns").parse().unwrap();

    assert_eq!(MAINNET_ATTESTATION_KEY.len(), ATTESTATION_KEY_LEN);
    assert_eq!(encode_hex(&Sha256::digest(MAINNET_ATTESTATION_KEY)), expected_sha256);
    assert_eq!(
        encode_hex(&attestation_key_hash(&MAINNET_ATTESTATION_KEY)),
        expected_certified_data
    );

    let canister = mainnet_teevm();
    assert_eq!(canister.to_text(), MAINNET_TEEVM);
    assert_eq!(canister.to_text(), expected_canister);

    let cert_time_ns = certificate_time_ns(&cert).unwrap();
    assert!(cert_time_ns.abs_diff(captured_time_ns) <= CERTIFICATE_MAX_AGE);
    assert_eq!(
        certificate_time_ns(b"not-cbor").unwrap_err(),
        ClientError::Verification(VerificationFailure::Certificate)
    );

    let verified = verify_attestation_key(
        &MAINNET_ATTESTATION_KEY,
        &cert,
        &canister,
        &RootKey::mainnet(),
        captured_time_ns,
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
            captured_time_ns,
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
            captured_time_ns,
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
            captured_time_ns,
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
            captured_time_ns + CERTIFICATE_MAX_AGE + 1,
            CERTIFICATE_MAX_AGE,
        )
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Certificate)
    );
}
