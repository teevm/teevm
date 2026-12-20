mod common;

use common::{Cbor, Ic, NOW, SELF_DESCRIBED_TAG, falcon_pair, head, leb128, ranges_bytes};
use ic_certification::hash_tree::{empty, fork, label, leaf, pruned};
use sha2::{Digest as _, Sha256};
use teevm_core::{
    CERTIFICATE_MAX_AGE, CERTIFIED_ATTESTATION_KEY_DOMAIN, ClientError, MAINNET_ROOT_KEY, Principal, ROOT_KEY_LEN,
    RootKey, VerificationFailure, attestation_key_hash, verify_attestation_key, verify_certificate,
};

fn certificate_error(result: Result<(), ClientError>) -> bool {
    matches!(result, Err(ClientError::Verification(VerificationFailure::Certificate)))
}

fn check(ic: &Ic, certificate: &[u8]) -> Result<(), ClientError> {
    verify_certificate(certificate, &ic.canister, &ic.root, NOW, CERTIFICATE_MAX_AGE)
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
fn the_time_leaf_must_be_exact_leb128_that_fits_in_u64() {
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

    let mut trailing = leb128(u64::try_from(NOW).unwrap());
    trailing.push(0);
    assert!(certificate_error(check(&ic, &with_time(trailing))));
    let mut overflow = vec![0xff; 9];
    overflow.push(0x02);
    assert!(certificate_error(verify_certificate(
        &with_time(overflow),
        &ic.canister,
        &ic.root,
        u128::from(u64::MAX),
        u128::MAX
    )));
    let mut eleven_bytes = vec![0x80; 10];
    eleven_bytes.push(0);
    assert!(certificate_error(verify_certificate(
        &with_time(eleven_bytes),
        &ic.canister,
        &ic.root,
        0,
        CERTIFICATE_MAX_AGE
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

    let long_principal = ic.ranges_tree(label(b"0".as_slice(), leaf(ranges_bytes(&[(&[0; 30], &[0xff; 30])]))));
    assert!(certificate_error(check(
        &ic,
        &ic.delegated(&public, NOW, &long_principal)
    )));

    let triple = Cbor::Array(vec![Cbor::Array(vec![
        Cbor::bytes(canister),
        Cbor::bytes(canister),
        Cbor::bytes(canister),
    ])])
    .encode();
    let three_elements = ic.ranges_tree(label(b"0".as_slice(), leaf(triple)));
    assert!(certificate_error(check(
        &ic,
        &ic.delegated(&public, NOW, &three_elements)
    )));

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
fn a_self_described_tag_and_unknown_keys_are_accepted() {
    let ic = Ic::new();
    let tree = common::outer_tree(&ic.canister, &[0; 32], NOW);
    let tagged = Cbor::Tag(
        SELF_DESCRIBED_TAG,
        Box::new(common::certificate_cbor(&tree, &ic.root_secret, None)),
    );
    assert!(check(&ic, &tagged.encode()).is_ok());

    let Cbor::Map(mut fields) = common::certificate_cbor(&tree, &ic.root_secret, None) else {
        unreachable!()
    };
    let negative_true_float = [head(4, 3), vec![0x38, 0x63, 0xf5, 0xfb], vec![0; 8]].concat();
    fields.insert(
        0,
        (
            Cbor::text("extension"),
            Cbor::Map(vec![(Cbor::Unsigned(7), Cbor::Raw(negative_true_float))]),
        ),
    );
    assert!(check(&ic, &Cbor::Map(fields).encode()).is_ok());

    let Cbor::Map(mut fields) = ic.delegated_cbor(b"key", NOW, &ic.covering_tree()) else {
        unreachable!()
    };
    let (_, Cbor::Map(delegation)) = &mut fields[2] else {
        unreachable!()
    };
    delegation.push((Cbor::text("future"), Cbor::Array(vec![Cbor::text("x")])));
    assert!(check(&ic, &Cbor::Map(fields).encode()).is_ok());
}

#[test]
fn malformed_cbor_is_rejected_without_panicking() {
    let ic = Ic::new();
    let tree = common::outer_tree(&ic.canister, &[0; 32], NOW);
    let valid = common::signed_tree(&tree, &ic.root_secret, None);
    assert!(check(&ic, &valid).is_ok());

    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(certificate_error(check(&ic, &trailing)));
    for len in 0..valid.len() {
        assert!(certificate_error(check(&ic, &valid[..len])), "prefix of {len} bytes");
    }

    let Cbor::Map(fields) = common::certificate_cbor(&tree, &ic.root_secret, None) else {
        unreachable!()
    };
    let (tree_field, signature_field) = (fields[0].clone(), fields[1].clone());
    let with = |entries: Vec<(Cbor, Cbor)>| Cbor::Map(entries).encode();
    assert!(certificate_error(check(
        &ic,
        &with(vec![
            tree_field.clone(),
            signature_field.clone(),
            signature_field.clone()
        ])
    )));
    assert!(certificate_error(check(
        &ic,
        &with(vec![tree_field.clone(), tree_field.clone(), signature_field.clone()])
    )));
    assert!(certificate_error(check(&ic, &with(vec![tree_field.clone()]))));
    assert!(certificate_error(check(&ic, &with(vec![signature_field.clone()]))));
    let Cbor::Bytes(signature) = signature_field.1.clone() else {
        unreachable!()
    };
    let text_signature = (
        Cbor::text("signature"),
        Cbor::Raw([head(3, 96), signature.clone()].concat()),
    );
    assert!(certificate_error(check(
        &ic,
        &with(vec![tree_field.clone(), text_signature])
    )));
    let bytes_key = (Cbor::bytes(b"signature"), Cbor::Bytes(signature.clone()));
    assert!(certificate_error(check(
        &ic,
        &with(vec![tree_field.clone(), bytes_key])
    )));
    let invalid_utf8_key = (Cbor::Raw([head(3, 2), vec![0xc3, 0x28]].concat()), Cbor::Unsigned(0));
    assert!(certificate_error(check(
        &ic,
        &with(vec![tree_field.clone(), signature_field.clone(), invalid_utf8_key])
    )));

    let raw_signature = |raw: Vec<u8>| with(vec![tree_field.clone(), (Cbor::text("signature"), Cbor::Raw(raw))]);
    assert!(certificate_error(check(
        &ic,
        &raw_signature([head(2, u64::MAX), vec![0; 8]].concat())
    )));
    assert!(certificate_error(check(
        &ic,
        &raw_signature(vec![0x5f, 0x41, 0x00, 0xff])
    )));
    let unknown = |raw: Vec<u8>| {
        with(vec![
            tree_field.clone(),
            signature_field.clone(),
            (Cbor::text("extension"), Cbor::Raw(raw)),
        ])
    };
    assert!(check(&ic, &unknown(head(4, 0))).is_ok());
    assert!(certificate_error(check(
        &ic,
        &unknown([head(4, u64::MAX), vec![0; 8]].concat())
    )));
    assert!(certificate_error(check(
        &ic,
        &unknown([head(5, u64::MAX / 2 + 1), vec![0; 8]].concat())
    )));
    assert!(certificate_error(check(
        &ic,
        &unknown([head(3, 1 << 40), vec![0; 8]].concat())
    )));
    assert!(certificate_error(check(
        &ic,
        &unknown([head(3, 2), vec![0xc3, 0x28]].concat())
    )));
    assert!(certificate_error(check(&ic, &unknown(vec![0x9f, 0x00, 0xff]))));
    assert!(certificate_error(check(&ic, &unknown(vec![0xfc]))));
    let huge_map = [head(5, u64::MAX / 2 + 1), Cbor::text("tree").encode()].concat();
    assert!(certificate_error(check(&ic, &huge_map)));
    let huge_tree = with(vec![
        (Cbor::text("tree"), Cbor::Raw([head(4, 1 << 40), vec![0; 8]].concat())),
        signature_field.clone(),
    ]);
    assert!(certificate_error(check(&ic, &huge_tree)));
    let indefinite_map = [vec![0xbf], Cbor::text("tree").encode(), vec![0xff]].concat();
    assert!(certificate_error(check(&ic, &indefinite_map)));

    let node = |items: Vec<Cbor>| {
        with(vec![
            (Cbor::text("tree"), Cbor::Array(items)),
            (Cbor::text("signature"), Cbor::Bytes(signature.clone())),
        ])
    };
    assert!(certificate_error(check(
        &ic,
        &node(vec![Cbor::Unsigned(4), Cbor::bytes(&[0; 31])])
    )));
    assert!(certificate_error(check(
        &ic,
        &node(vec![Cbor::Unsigned(4), Cbor::bytes(&[0; 33])])
    )));
    assert!(certificate_error(check(
        &ic,
        &node(vec![Cbor::Unsigned(5), Cbor::bytes(&[0; 32])])
    )));
    assert!(certificate_error(check(
        &ic,
        &node(vec![Cbor::Unsigned(0), Cbor::Unsigned(0)])
    )));
    assert!(certificate_error(check(&ic, &node(vec![Cbor::Unsigned(3)]))));
    assert!(certificate_error(check(
        &ic,
        &node(vec![
            Cbor::Unsigned(2),
            Cbor::text("time"),
            Cbor::Array(vec![Cbor::Unsigned(0)])
        ])
    )));
    assert!(certificate_error(check(
        &ic,
        &node(vec![Cbor::Raw(vec![0x20]), Cbor::bytes(b"x")])
    )));
}

#[test]
fn a_node_cannot_claim_its_sibling_as_an_extra_element() {
    let ic = Ic::new();
    let outer = common::outer_tree(&ic.canister, &[0; 32], NOW);
    let nodes = [
        empty(),
        fork(empty(), empty()),
        label(b"b".as_slice(), empty()),
        leaf(b"x".to_vec()),
        pruned([0x55; 32]),
    ];
    let prefix = [0x83, 0x01, 0x83, 0x02, 0x41, b'a'];
    for node in nodes {
        let tree = fork(label(b"a".as_slice(), node), outer.clone());
        let certificate = |encoded_tree: Vec<u8>| {
            Cbor::Map(vec![
                (Cbor::text("tree"), Cbor::Raw(encoded_tree)),
                (
                    Cbor::text("signature"),
                    Cbor::Bytes(common::sign_tree(&tree, &ic.root_secret)),
                ),
            ])
            .encode()
        };
        let mut encoded = common::tree_cbor(&tree).encode();
        assert_eq!(encoded[..prefix.len()], prefix);
        assert!(check(&ic, &certificate(encoded.clone())).is_ok());
        encoded[prefix.len()] += 1;
        assert!(certificate_error(check(&ic, &certificate(encoded))));
    }
}

#[test]
fn nesting_deeper_than_the_limit_is_rejected_without_overflowing_the_stack() {
    let ic = Ic::new();
    let deep = |levels: usize| {
        let mut chain = leaf(b"x".to_vec());
        for _ in 0..levels {
            chain = label(b"zz".as_slice(), chain);
        }
        common::signed_tree(
            &fork(common::outer_tree(&ic.canister, &[0; 32], NOW), chain),
            &ic.root_secret,
            None,
        )
    };
    assert!(check(&ic, &deep(100)).is_ok());
    assert!(certificate_error(check(&ic, &deep(200))));

    let valid = common::signed_tree(&common::outer_tree(&ic.canister, &[0; 32], NOW), &ic.root_secret, None);
    let one_tag = [head(6, SELF_DESCRIBED_TAG), valid.clone()].concat();
    assert!(check(&ic, &one_tag).is_ok());
    let many_tags = [head(6, SELF_DESCRIBED_TAG).repeat(100_000), valid].concat();
    assert!(certificate_error(check(&ic, &many_tags)));

    let labels = [[0x83, 0x02, 0x41, b'd'].repeat(1_000_000), vec![0x82, 0x03, 0x40]].concat();
    let bomb = Cbor::Map(vec![
        (Cbor::text("tree"), Cbor::Raw(labels)),
        (Cbor::text("signature"), Cbor::bytes(&[0; 48])),
    ])
    .encode();
    assert!(certificate_error(check(&ic, &bomb)));
    let arrays = [[0x81].repeat(1_000_000), vec![0x00]].concat();
    let unknown = Cbor::Map(vec![(Cbor::text("extension"), Cbor::Raw(arrays))]).encode();
    assert!(certificate_error(check(&ic, &unknown)));
}
