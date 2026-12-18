use candid::Principal;
use ciborium::Value;
use fn_dsa::{FN_DSA_LOGN_1024, KeyPairGenerator as _, KeyPairGenerator1024, sign_key_size, vrfy_key_size};
use ic_certification::hash_tree::{HashTree, HashTreeNode, fork, label, leaf, pruned};
use ic_verify_bls_signature::PrivateKey;
use rand_chacha_03::ChaCha20Rng;
use rand_chacha_03::rand_core::SeedableRng as _;
use sha2::{Digest as _, Sha256};
use teevm_core::{
    CERTIFICATE_MAX_AGE, CERTIFIED_ATTESTATION_KEY_DOMAIN, MAINNET_ROOT_KEY, ROOT_KEY_LEN, RootKey,
    attestation_key_hash, verify_attestation_key,
};

const DOMAIN: &[u8; 14] = b"\x0Dic-state-root";
const DER_PREFIX: &[u8; 37] =
    b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";

fn falcon_public(seed: u8) -> Vec<u8> {
    let mut secret = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
    let mut public = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, &mut rng, &mut secret, &mut public);
    public
}

fn leb128(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
    out
}

fn bytes(data: &[u8]) -> Value {
    Value::Bytes(data.to_vec())
}

fn labeled(name: &[u8], child: Value) -> Value {
    Value::Array(vec![Value::Integer(2.into()), bytes(name), child])
}

fn leaf_cbor(data: &[u8]) -> Value {
    Value::Array(vec![Value::Integer(3.into()), bytes(data)])
}

struct Issued {
    root: RootKey,
    certificate: Vec<u8>,
    public_key: Vec<u8>,
    canister: Principal,
}

fn issue(public_key: &[u8], now_ns: u128) -> Issued {
    let secret = PrivateKey::deserialize(&[0x11; 32]).expect("scalar");
    let mut der = DER_PREFIX.to_vec();
    der.extend_from_slice(&secret.public_key().serialize());
    assert_eq!(der.len(), ROOT_KEY_LEN);
    let root = RootKey::from_der(der).unwrap();
    let canister = Principal::from_slice(&[0x0a, 0x0b]);
    let certified = attestation_key_hash(public_key);
    let time = leb128(u64::try_from(now_ns).unwrap());
    let tree = fork(
        label(
            b"canister".as_slice(),
            label(
                canister.as_slice().to_vec(),
                label(b"certified_data".as_slice(), leaf(certified.to_vec())),
            ),
        ),
        label(b"time".as_slice(), leaf(time.clone())),
    );
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&tree.digest());
    let signature = secret.sign(&message).serialize();
    let tree_cbor = Value::Array(vec![
        Value::Integer(1.into()),
        labeled(
            b"canister",
            labeled(canister.as_slice(), labeled(b"certified_data", leaf_cbor(&certified))),
        ),
        labeled(b"time", leaf_cbor(&time)),
    ]);
    let certificate = Value::Map(vec![
        (Value::Text("tree".into()), tree_cbor),
        (Value::Text("signature".into()), Value::Bytes(signature.to_vec())),
    ]);
    let mut encoded = Vec::new();
    ciborium::into_writer(&certificate, &mut encoded).unwrap();
    Issued {
        root,
        certificate: encoded,
        public_key: public_key.to_vec(),
        canister,
    }
}

#[test]
fn attestation_hash_is_domain_separated_and_changes_when_a_bit_flips() {
    let key = falcon_public(4);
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
    let public = falcon_public(5);
    let now = 1_700_000_000_000_000_000u128;
    let issued = issue(&public, now);
    let verified = verify_attestation_key(
        &issued.public_key,
        &issued.certificate,
        &issued.canister,
        &issued.root,
        now,
        CERTIFICATE_MAX_AGE,
    )
    .unwrap();
    assert_eq!(verified.public_key(), public.as_slice());

    let mut tampered = public.clone();
    tampered[8] ^= 1;
    let binding = verify_attestation_key(
        &tampered,
        &issued.certificate,
        &issued.canister,
        &issued.root,
        now,
        CERTIFICATE_MAX_AGE,
    )
    .unwrap_err();
    assert!(matches!(
        binding,
        teevm_core::ClientError::Verification(teevm_core::VerificationFailure::AttestationBinding)
    ));

    let mut bad_cert = issued.certificate.clone();
    let sig_at = bad_cert.iter().rposition(|byte| *byte != 0).unwrap();
    bad_cert[sig_at] ^= 1;
    let bad = verify_attestation_key(
        &public,
        &bad_cert,
        &issued.canister,
        &issued.root,
        now,
        CERTIFICATE_MAX_AGE,
    )
    .unwrap_err();
    assert!(matches!(
        bad,
        teevm_core::ClientError::Verification(teevm_core::VerificationFailure::Certificate)
    ));

    let wrong_root = RootKey::mainnet();
    let wrong = verify_attestation_key(
        &public,
        &issued.certificate,
        &issued.canister,
        &wrong_root,
        now,
        CERTIFICATE_MAX_AGE,
    )
    .unwrap_err();
    assert!(matches!(
        wrong,
        teevm_core::ClientError::Verification(teevm_core::VerificationFailure::Certificate)
    ));

    let stale = verify_attestation_key(
        &public,
        &issued.certificate,
        &issued.canister,
        &issued.root,
        now + CERTIFICATE_MAX_AGE + 1,
        CERTIFICATE_MAX_AGE,
    )
    .unwrap_err();
    assert!(matches!(
        stale,
        teevm_core::ClientError::Verification(teevm_core::VerificationFailure::Certificate)
    ));

    assert!(matches!(
        verify_attestation_key(
            b"short",
            &issued.certificate,
            &issued.canister,
            &issued.root,
            now,
            CERTIFICATE_MAX_AGE
        )
        .unwrap_err(),
        teevm_core::ClientError::Verification(teevm_core::VerificationFailure::AttestationBinding)
    ));
}

#[test]
fn a_delegated_certificate_needs_ranges_that_contain_the_canister() {
    let public = falcon_public(6);
    let now = 1_700_000_000_000_000_000u128;
    let canister = Principal::from_slice(&[0x0a, 0x0b]);
    let subnet = Principal::from_slice(&[0x01, 0x02, 0x03]);
    let root_secret = PrivateKey::deserialize(&[0x11; 32]).unwrap();
    let subnet_secret = PrivateKey::deserialize(&[0x22; 32]).unwrap();
    let root = RootKey::from_der(der_of(&root_secret)).unwrap();
    let subnet_der = der_of(&subnet_secret);
    let contained = ranges_bytes(&[(canister.as_slice(), canister.as_slice())]);
    let issued = IssuedDelegation {
        public_key: &public,
        canister: &canister,
        now,
        root_secret: &root_secret,
        subnet_secret: &subnet_secret,
        subnet: &subnet,
        subnet_der: &subnet_der,
    };

    let accepted = delegated(&issued, label(b"0".as_slice(), leaf(contained)));
    assert_eq!(
        verify_attestation_key(&public, &accepted, &canister, &root, now, CERTIFICATE_MAX_AGE)
            .unwrap()
            .public_key(),
        public.as_slice()
    );

    let pruned_ranges = delegated(&issued, pruned([0x44; 32]));
    assert!(matches!(
        verify_attestation_key(&public, &pruned_ranges, &canister, &root, now, CERTIFICATE_MAX_AGE).unwrap_err(),
        teevm_core::ClientError::Verification(teevm_core::VerificationFailure::Certificate)
    ));

    let empty_ranges = delegated(&issued, label(b"0".as_slice(), leaf(ranges_bytes(&[]))));
    assert!(matches!(
        verify_attestation_key(&public, &empty_ranges, &canister, &root, now, CERTIFICATE_MAX_AGE).unwrap_err(),
        teevm_core::ClientError::Verification(teevm_core::VerificationFailure::Certificate)
    ));

    let legacy = delegated_legacy(&issued, ranges_bytes(&[(canister.as_slice(), canister.as_slice())]));
    assert_eq!(
        verify_attestation_key(&public, &legacy, &canister, &root, now, CERTIFICATE_MAX_AGE)
            .unwrap()
            .public_key(),
        public.as_slice()
    );
}

fn der_of(secret: &PrivateKey) -> Vec<u8> {
    let mut der = DER_PREFIX.to_vec();
    der.extend_from_slice(&secret.public_key().serialize());
    der
}

fn ranges_bytes(ranges: &[(&[u8], &[u8])]) -> Vec<u8> {
    let value = Value::Array(
        ranges
            .iter()
            .map(|(low, high)| Value::Array(vec![bytes(low), bytes(high)]))
            .collect(),
    );
    let mut encoded = Vec::new();
    ciborium::into_writer(&value, &mut encoded).unwrap();
    encoded
}

fn node_cbor(node: &HashTreeNode<Vec<u8>>) -> Value {
    match node {
        HashTreeNode::Empty() => Value::Array(vec![Value::Integer(0.into())]),
        HashTreeNode::Fork(children) => Value::Array(vec![
            Value::Integer(1.into()),
            node_cbor(&children.0),
            node_cbor(&children.1),
        ]),
        HashTreeNode::Labeled(name, child) => {
            Value::Array(vec![Value::Integer(2.into()), bytes(name.as_bytes()), node_cbor(child)])
        }
        HashTreeNode::Leaf(data) => Value::Array(vec![Value::Integer(3.into()), bytes(data)]),
        HashTreeNode::Pruned(digest) => Value::Array(vec![Value::Integer(4.into()), bytes(digest)]),
    }
}

fn signed_tree(tree: HashTree<Vec<u8>>, signer: &PrivateKey, delegation: Option<Value>) -> Vec<u8> {
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&tree.digest());
    let signature = signer.sign(&message).serialize();
    let mut fields = vec![
        (Value::Text("tree".into()), node_cbor(&HashTreeNode::from(tree))),
        (Value::Text("signature".into()), bytes(&signature)),
    ];
    if let Some(delegation) = delegation {
        fields.push((Value::Text("delegation".into()), delegation));
    }
    let mut encoded = Vec::new();
    ciborium::into_writer(&Value::Map(fields), &mut encoded).unwrap();
    encoded
}

fn outer_tree(canister: &Principal, certified: &[u8], now_ns: u128) -> HashTree<Vec<u8>> {
    let time = leb128(u64::try_from(now_ns).unwrap());
    fork(
        label(
            b"canister".as_slice(),
            label(
                canister.as_slice(),
                label(b"certified_data".as_slice(), leaf(certified.to_vec())),
            ),
        ),
        label(b"time".as_slice(), leaf(time)),
    )
}

struct IssuedDelegation<'a> {
    public_key: &'a [u8],
    canister: &'a Principal,
    now: u128,
    root_secret: &'a PrivateKey,
    subnet_secret: &'a PrivateKey,
    subnet: &'a Principal,
    subnet_der: &'a [u8],
}

fn with_delegation(issued: &IssuedDelegation<'_>, delegation_tree: HashTree<Vec<u8>>) -> Vec<u8> {
    let delegation_cert = signed_tree(delegation_tree, issued.root_secret, None);
    let delegation = Value::Map(vec![
        (Value::Text("subnet_id".into()), bytes(issued.subnet.as_slice())),
        (Value::Text("certificate".into()), bytes(&delegation_cert)),
    ]);
    signed_tree(
        outer_tree(issued.canister, &attestation_key_hash(issued.public_key), issued.now),
        issued.subnet_secret,
        Some(delegation),
    )
}

fn delegated(issued: &IssuedDelegation<'_>, ranges: HashTree<Vec<u8>>) -> Vec<u8> {
    let delegation_tree = fork(
        label(b"canister_ranges".as_slice(), label(issued.subnet.as_slice(), ranges)),
        label(
            b"subnet".as_slice(),
            label(
                issued.subnet.as_slice(),
                label(b"public_key".as_slice(), leaf(issued.subnet_der.to_vec())),
            ),
        ),
    );
    with_delegation(issued, delegation_tree)
}

fn delegated_legacy(issued: &IssuedDelegation<'_>, ranges: Vec<u8>) -> Vec<u8> {
    let delegation_tree = label(
        b"subnet".as_slice(),
        label(
            issued.subnet.as_slice(),
            fork(
                label(b"canister_ranges".as_slice(), leaf(ranges)),
                label(b"public_key".as_slice(), leaf(issued.subnet_der.to_vec())),
            ),
        ),
    );
    with_delegation(issued, delegation_tree)
}
