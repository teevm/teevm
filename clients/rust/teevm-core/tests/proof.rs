mod common;

use std::collections::BTreeMap;

use common::{Cbor, Ic, NOW, SELF_DESCRIBED_TAG, falcon_pair, falcon_sign, ranges_bytes};
use ed25519_dalek::Signer as _;
use fn_dsa::DomainContext;
use ic_certification::hash_tree::{fork, label, leaf};
use k256::ecdsa::signature::hazmat::PrehashSigner as _;
use sha2::{Digest as _, Sha256};
use teevm_core::{
    CERTIFICATE_MAX_AGE, ClientError, PUBLIC_KEYS_CONTEXT, Principal, Proof, RootKey, SignatureScheme, SigningNonce,
    VerificationFailure, Vk, attestation_key_hash, public_keys_message, verify_proof,
};

struct Run {
    ic: Ic,
    attestation_key: Vec<u8>,
    certificate: Vec<u8>,
    vk: Vk,
    signing_nonce: SigningNonce,
    public_keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: Vec<u8>,
    committed: Vec<u8>,
    signatures: BTreeMap<SignatureScheme, Vec<u8>>,
}

impl Run {
    fn proof(&self) -> Proof<'_> {
        Proof {
            attestation_key: &self.attestation_key,
            certificate: &self.certificate,
            canister_id: self.ic.canister,
            root_key: Some(&self.ic.root),
            now_ns: NOW,
            max_age_ns: None,
            vk: self.vk,
            signing_nonce: self.signing_nonce,
            public_keys: &self.public_keys,
            attestation: &self.attestation,
            committed: &self.committed,
            signatures: &self.signatures,
        }
    }
}

fn ecdsa_key() -> k256::ecdsa::SigningKey {
    let scalar = Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::from_repr([0x22u8; 32].into())).unwrap();
    k256::ecdsa::SigningKey::from(scalar)
}

/// Public key and stdout signature for `scheme` over `committed`.
fn sign(scheme: SignatureScheme, committed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            let key = ecdsa_key();
            let signature: k256::ecdsa::Signature = key.sign_prehash(committed).unwrap();
            (
                key.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
                signature.normalize_s().to_bytes().to_vec(),
            )
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let key = k256::schnorr::SigningKey::from_bytes(&ecdsa_key().to_bytes()).unwrap();
            let signature = key.sign_raw(committed, &[0u8; 32]).unwrap();
            (key.verifying_key().to_bytes().to_vec(), signature.to_bytes().to_vec())
        }
        SignatureScheme::Ed25519 => {
            let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
            (
                key.verifying_key().to_bytes().to_vec(),
                key.sign(committed).to_bytes().to_vec(),
            )
        }
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => {
            let (secret, public) = falcon_pair(3);
            (public, falcon_sign(&secret, &fn_dsa::DOMAIN_NONE, committed))
        }
    }
}

/// A run whose replies all verify. `certificate` issues the certificate for the attestation key.
fn run(schemes: &[SignatureScheme], certificate: impl FnOnce(&Ic, &[u8]) -> Vec<u8>) -> Run {
    let ic = Ic::new();
    let (attestation_secret, attestation_key) = falcon_pair(2);
    let certificate = certificate(&ic, &attestation_key);
    let vk = Vk::new([0x11; 32]);
    let signing_nonce = SigningNonce::new([0x33; 32]);
    let committed = Sha256::digest(b"guest stdout").to_vec();
    let mut public_keys = BTreeMap::new();
    let mut signatures = BTreeMap::new();
    for scheme in schemes {
        let (public_key, signature) = sign(*scheme, &committed);
        public_keys.insert(*scheme, public_key);
        signatures.insert(*scheme, signature);
    }
    let attestation = attest(&attestation_secret, &vk, &signing_nonce, &ic.canister, &public_keys);
    Run {
        ic,
        attestation_key,
        certificate,
        vk,
        signing_nonce,
        public_keys,
        attestation,
        committed,
        signatures,
    }
}

fn attest(
    secret: &[u8],
    vk: &Vk,
    signing_nonce: &SigningNonce,
    canister: &Principal,
    keys: &BTreeMap<SignatureScheme, Vec<u8>>,
) -> Vec<u8> {
    let message = public_keys_message(vk, signing_nonce, canister.as_slice(), keys).unwrap();
    falcon_sign(secret, &DomainContext(PUBLIC_KEYS_CONTEXT), &message)
}

fn direct(ic: &Ic, attestation_key: &[u8]) -> Vec<u8> {
    ic.direct(attestation_key, NOW)
}

fn failure(proof: &Proof<'_>) -> VerificationFailure {
    match verify_proof(proof) {
        Err(ClientError::Verification(failure)) => failure,
        other => panic!("expected a verification failure, got {other:?}"),
    }
}

#[test]
fn one_scheme_under_a_direct_certificate_verifies() {
    let run = run(&[SignatureScheme::Ed25519], direct);
    let verified = verify_proof(&run.proof()).unwrap();
    assert_eq!(verified.committed(), run.committed.as_slice());
    assert_eq!(verified.signatures(), &run.signatures);
    assert_eq!(verified.public_keys(), &run.public_keys);
    assert_eq!(verified.attestation(), run.attestation.as_slice());
}

#[test]
fn all_schemes_verify_under_a_tagged_delegated_certificate() {
    let run = run(&SignatureScheme::ALL, |ic, key| {
        Cbor::Tag(
            SELF_DESCRIBED_TAG,
            Box::new(ic.delegated_cbor(key, NOW, &ic.covering_tree())),
        )
        .encode()
    });
    assert!(run.certificate.starts_with(&[0xd9, 0xd9, 0xf7]));
    let verified = verify_proof(&run.proof()).unwrap();
    assert_eq!(verified.signatures().len(), 4);
    assert_eq!(verified.public_keys(), &run.public_keys);
}

#[test]
fn no_root_key_means_the_mainnet_key() {
    let run = run(&[SignatureScheme::Ed25519], direct);
    assert_eq!(
        failure(&Proof {
            root_key: None,
            ..run.proof()
        }),
        VerificationFailure::Certificate
    );
    let mainnet = RootKey::mainnet();
    assert_eq!(
        failure(&Proof {
            root_key: Some(&mainnet),
            ..run.proof()
        }),
        VerificationFailure::Certificate
    );
}

#[test]
fn no_max_age_means_the_default_window() {
    let run = run(&[SignatureScheme::Ed25519], direct);
    let at = |now_ns, max_age_ns| Proof {
        now_ns,
        max_age_ns,
        ..run.proof()
    };
    assert!(verify_proof(&at(NOW + CERTIFICATE_MAX_AGE, None)).is_ok());
    assert!(verify_proof(&at(NOW - CERTIFICATE_MAX_AGE, None)).is_ok());
    assert_eq!(
        failure(&at(NOW + CERTIFICATE_MAX_AGE + 1, None)),
        VerificationFailure::Certificate
    );
    assert!(verify_proof(&at(NOW + 2 * CERTIFICATE_MAX_AGE, Some(2 * CERTIFICATE_MAX_AGE))).is_ok());
    assert_eq!(failure(&at(NOW + 1, Some(0))), VerificationFailure::Certificate);
}

#[test]
fn certificate_failures_are_reported_before_the_attestation() {
    let run = run(&[SignatureScheme::Ed25519], direct);

    let mut flipped = run.certificate.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert_eq!(
        failure(&Proof {
            certificate: &flipped,
            ..run.proof()
        }),
        VerificationFailure::Certificate
    );

    let other_root = RootKey::from_der(common::der_of(&run.ic.subnet_secret)).unwrap();
    assert_eq!(
        failure(&Proof {
            root_key: Some(&other_root),
            ..run.proof()
        }),
        VerificationFailure::Certificate
    );

    assert_eq!(
        failure(&Proof {
            canister_id: Principal::from_slice(&[0x0a, 0x0c]),
            ..run.proof()
        }),
        VerificationFailure::Certificate
    );

    let mut tampered_key = run.attestation_key.clone();
    tampered_key[100] ^= 1;
    assert_eq!(
        failure(&Proof {
            attestation_key: &tampered_key,
            ..run.proof()
        }),
        VerificationFailure::AttestationBinding
    );

    let ic = &run.ic;
    let unranged = ic.ranges_tree(label(b"0".as_slice(), leaf(ranges_bytes(&[(&[0x00], &[0x01])]))));
    let unranged = ic.delegated(&run.attestation_key, NOW, &unranged);
    assert_eq!(
        failure(&Proof {
            certificate: &unranged,
            ..run.proof()
        }),
        VerificationFailure::Certificate
    );

    let delegation = |certificate: Vec<u8>| {
        Cbor::Map(vec![
            (Cbor::text("subnet_id"), Cbor::bytes(ic.subnet.as_slice())),
            (Cbor::text("certificate"), Cbor::Bytes(certificate)),
        ])
    };
    let root_signed = common::signed_tree(&ic.covering_tree(), &ic.root_secret, None);
    let nested = common::signed_tree(
        &ic.covering_tree(),
        &ic.root_secret,
        Some(delegation(root_signed.clone())),
    );
    let outer = common::outer_tree(&ic.canister, &attestation_key_hash(&run.attestation_key), NOW);
    let once = common::signed_tree(&outer, &ic.subnet_secret, Some(delegation(root_signed)));
    let twice = common::signed_tree(&outer, &ic.subnet_secret, Some(delegation(nested)));
    assert!(
        verify_proof(&Proof {
            certificate: &once,
            ..run.proof()
        })
        .is_ok()
    );
    assert_eq!(
        failure(&Proof {
            certificate: &twice,
            ..run.proof()
        }),
        VerificationFailure::Certificate
    );
}

#[test]
fn attestation_failures_are_reported_before_the_signatures() {
    let run = run(&[SignatureScheme::Ed25519], direct);

    let mut tampered_keys = run.public_keys.clone();
    tampered_keys.get_mut(&SignatureScheme::Ed25519).unwrap()[0] ^= 1;
    assert_eq!(
        failure(&Proof {
            public_keys: &tampered_keys,
            ..run.proof()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        failure(&Proof {
            vk: Vk::new([0x12; 32]),
            ..run.proof()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        failure(&Proof {
            signing_nonce: SigningNonce::zeros(),
            ..run.proof()
        }),
        VerificationFailure::Attestation
    );
    let mut flipped = run.attestation.clone();
    flipped[10] ^= 1;
    assert_eq!(
        failure(&Proof {
            attestation: &flipped,
            ..run.proof()
        }),
        VerificationFailure::Attestation
    );
    let empty = BTreeMap::new();
    assert_eq!(
        failure(&Proof {
            public_keys: &empty,
            signatures: &empty,
            ..run.proof()
        }),
        VerificationFailure::Attestation
    );
}

#[test]
fn the_attestation_binds_the_canister_even_when_the_certificate_covers_two() {
    let other = Principal::from_slice(&[0x0a, 0x0c]);
    let run = run(&[SignatureScheme::Ed25519], |ic, key| {
        let certified = attestation_key_hash(key);
        let entry = |canister: &Principal| {
            label(
                canister.as_slice(),
                label(b"certified_data".as_slice(), leaf(certified.to_vec())),
            )
        };
        let tree = fork(
            label(b"canister".as_slice(), fork(entry(&ic.canister), entry(&other))),
            label(b"time".as_slice(), leaf(common::leb128(u64::try_from(NOW).unwrap()))),
        );
        common::signed_tree(&tree, &ic.root_secret, None)
    });
    assert!(verify_proof(&run.proof()).is_ok());
    assert_eq!(
        failure(&Proof {
            canister_id: other,
            ..run.proof()
        }),
        VerificationFailure::Attestation
    );
}

#[test]
fn signature_failures_name_the_scheme() {
    let schemes = [SignatureScheme::Ed25519, SignatureScheme::Fn_Dsa_1024_V0_4_0];
    let run = run(&schemes, direct);
    assert!(verify_proof(&run.proof()).is_ok());

    let mut missing = run.signatures.clone();
    missing.remove(&SignatureScheme::Ed25519);
    assert_eq!(
        failure(&Proof {
            signatures: &missing,
            ..run.proof()
        }),
        VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        }
    );

    let mut extra = run.signatures.clone();
    let (_, schnorr) = sign(SignatureScheme::Schnorr_Secp256k1, &run.committed);
    extra.insert(SignatureScheme::Schnorr_Secp256k1, schnorr);
    assert_eq!(
        failure(&Proof {
            signatures: &extra,
            ..run.proof()
        }),
        VerificationFailure::Signature {
            scheme: SignatureScheme::Schnorr_Secp256k1
        }
    );

    let mut flipped = run.signatures.clone();
    flipped.get_mut(&SignatureScheme::Fn_Dsa_1024_V0_4_0).unwrap()[5] ^= 1;
    assert_eq!(
        failure(&Proof {
            signatures: &flipped,
            ..run.proof()
        }),
        VerificationFailure::Signature {
            scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0
        }
    );

    let mut swapped = run.signatures.clone();
    let falcon = swapped[&SignatureScheme::Fn_Dsa_1024_V0_4_0].clone();
    swapped.insert(SignatureScheme::Ed25519, falcon);
    assert_eq!(
        failure(&Proof {
            signatures: &swapped,
            ..run.proof()
        }),
        VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        }
    );

    let mut tampered = run.committed.clone();
    tampered[0] ^= 1;
    assert!(matches!(
        failure(&Proof {
            committed: &tampered,
            ..run.proof()
        }),
        VerificationFailure::Signature { .. }
    ));
}
