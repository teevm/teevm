#[cfg(feature = "ic-cert")]
mod common;
#[cfg(not(feature = "ic-cert"))]
#[path = "common/schemes.rs"]
mod schemes;

use std::collections::BTreeMap;

#[cfg(feature = "ic-cert")]
use common::schemes;
#[cfg(feature = "ic-cert")]
use common::{Cbor, Ic, NOW, SELF_DESCRIBED_TAG, ranges_bytes};
use fn_dsa::DomainContext;
#[cfg(feature = "ic-cert")]
use ic_certification::hash_tree::{fork, label, leaf};
use schemes::{committed, falcon_pair, falcon_sign, stdout_signature};
#[cfg(feature = "ic-cert")]
use teevm_core::{CERTIFICATE_MAX_AGE, Proof, RootKey, attestation_key_hash, verify_proof};
use teevm_core::{
    ClientError, MAINNET_ATTESTATION_KEY, PUBLIC_KEYS_CONTEXT, PinnedProof, PinnedRun, Principal, SignatureScheme,
    SigningNonce, VerificationFailure, VerifiedRun, Vk, mainnet_teevm, public_key_decodes, public_keys_message,
    verify_deploy, verify_pinned_proof, verify_proof_with_attestation_key, verify_public_keys_any, verify_stdout,
};

const FALCON: SignatureScheme = SignatureScheme::Fn_Dsa_1024_V0_4_0;

/// Whether the enabled crate features cover `scheme`.
fn enabled(scheme: SignatureScheme) -> bool {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Schnorr_Secp256k1 => cfg!(feature = "secp256k1"),
        SignatureScheme::Ed25519 => cfg!(feature = "ed25519"),
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => true,
    }
}

struct Run {
    attestation_key: Vec<u8>,
    canister: Principal,
    vk: Vk,
    signing_nonce: SigningNonce,
    public_keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: Vec<u8>,
    committed: Vec<u8>,
    signatures: BTreeMap<SignatureScheme, Vec<u8>>,
}

impl Run {
    fn pinned(&self) -> PinnedProof<'_> {
        PinnedProof {
            attestation_key: &self.attestation_key,
            canister_id: self.canister,
            vk: self.vk,
            signing_nonce: self.signing_nonce,
            public_keys: &self.public_keys,
            attestation: &self.attestation,
            committed: &self.committed,
            signatures: &self.signatures,
        }
    }
}

/// A run for `canister` whose replies all verify under its attestation key.
fn run(canister: Principal, schemes: &[SignatureScheme]) -> Run {
    let (attestation_secret, attestation_key) = falcon_pair(2);
    let vk = Vk::new([0x11; 32]);
    let signing_nonce = SigningNonce::new([0x33; 32]);
    let mut public_keys = BTreeMap::new();
    let mut signatures = BTreeMap::new();
    for scheme in schemes {
        let (public_key, signature) = stdout_signature(*scheme);
        public_keys.insert(*scheme, public_key);
        signatures.insert(*scheme, signature);
    }
    let attestation = attest(&attestation_secret, &vk, &signing_nonce, &canister, &public_keys);
    Run {
        attestation_key,
        canister,
        vk,
        signing_nonce,
        public_keys,
        attestation,
        committed: committed(),
        signatures,
    }
}

fn pinned_run(schemes: &[SignatureScheme]) -> Run {
    run(Principal::from_slice(&[0x0a, 0x0b]), schemes)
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

fn verification_failure(result: Result<VerifiedRun, ClientError>) -> VerificationFailure {
    match result {
        Err(ClientError::Verification(failure)) => failure,
        other => panic!("expected a verification failure, got {other:?}"),
    }
}

fn pinned_failure(proof: &PinnedProof<'_>) -> VerificationFailure {
    verification_failure(verify_proof_with_attestation_key(proof))
}

/// The first scheme in `keys` whose feature is off, which a verifier must refuse.
fn first_disabled(keys: &BTreeMap<SignatureScheme, Vec<u8>>) -> Option<SignatureScheme> {
    keys.keys().copied().find(|scheme| !enabled(*scheme))
}

#[test]
fn a_falcon_run_verifies_under_the_pinned_key() {
    let run = pinned_run(&[FALCON]);
    let verified = verify_proof_with_attestation_key(&run.pinned()).unwrap();
    assert_eq!(verified.committed(), run.committed.as_slice());
    assert_eq!(verified.signatures(), &run.signatures);
    assert_eq!(verified.public_keys(), &run.public_keys);
    assert_eq!(verified.attestation(), run.attestation.as_slice());
}

#[test]
fn verify_pinned_proof_supports_mainnet_default_override_and_rotation_list() {
    let run = run(mainnet_teevm(), &[FALCON]);
    let (_, other_key) = falcon_pair(7);
    let (_, third_key) = falcon_pair(8);

    // Default (None) uses the pinned mainnet key and rejects a test key's attestation.
    assert_eq!(
        verification_failure(verify_pinned_proof(&PinnedRun {
            canister_id: None,
            attestation_keys: None,
            vk: run.vk,
            signing_nonce: run.signing_nonce,
            public_keys: &run.public_keys,
            attestation: &run.attestation,
            committed: &run.committed,
            signatures: &run.signatures,
        })),
        VerificationFailure::Attestation
    );

    // Single runtime override with mainnet default canister_id (None) succeeds.
    let single = [run.attestation_key.as_slice()];
    let verified = verify_pinned_proof(&PinnedRun {
        canister_id: None,
        attestation_keys: Some(&single),
        vk: run.vk,
        signing_nonce: run.signing_nonce,
        public_keys: &run.public_keys,
        attestation: &run.attestation,
        committed: &run.committed,
        signatures: &run.signatures,
    })
    .unwrap();
    assert_eq!(verified.committed(), run.committed.as_slice());

    // Key-list rotation: succeeds when the signing key is anywhere in the list.
    let rotated = [
        other_key.as_slice(),
        MAINNET_ATTESTATION_KEY.as_slice(),
        run.attestation_key.as_slice(),
    ];
    assert!(
        verify_pinned_proof(&PinnedRun {
            canister_id: None,
            attestation_keys: Some(&rotated),
            vk: run.vk,
            signing_nonce: run.signing_nonce,
            public_keys: &run.public_keys,
            attestation: &run.attestation,
            committed: &run.committed,
            signatures: &run.signatures,
        })
        .is_ok()
    );

    // Unlisted key set fails closed.
    let unlisted = [other_key.as_slice(), third_key.as_slice()];
    assert_eq!(
        verification_failure(verify_pinned_proof(&PinnedRun {
            canister_id: None,
            attestation_keys: Some(&unlisted),
            vk: run.vk,
            signing_nonce: run.signing_nonce,
            public_keys: &run.public_keys,
            attestation: &run.attestation,
            committed: &run.committed,
            signatures: &run.signatures,
        })),
        VerificationFailure::Attestation
    );

    // Explicit empty key list fails closed.
    assert_eq!(
        verification_failure(verify_pinned_proof(&PinnedRun {
            canister_id: None,
            attestation_keys: Some(&[]),
            vk: run.vk,
            signing_nonce: run.signing_nonce,
            public_keys: &run.public_keys,
            attestation: &run.attestation,
            committed: &run.committed,
            signatures: &run.signatures,
        })),
        VerificationFailure::Attestation
    );
    assert!(!verify_public_keys_any::<&[u8], _>(
        &[],
        &run.vk,
        &run.signing_nonce,
        run.canister.as_slice(),
        &run.public_keys,
        &run.attestation,
    ));
}

#[test]
fn each_scheme_verifies_only_when_its_feature_is_enabled() {
    let committed = committed();
    let digest = <[u8; 32]>::try_from(committed.as_slice()).unwrap();
    for scheme in SignatureScheme::ALL {
        let (public_key, signature) = stdout_signature(scheme);
        let on = enabled(scheme);
        assert_eq!(public_key_decodes(scheme, &public_key), on, "{scheme} key");
        assert_eq!(
            verify_stdout(scheme, &public_key, &committed, &signature),
            on,
            "{scheme} stdout"
        );
        assert_eq!(
            verify_deploy(scheme, &public_key, &digest, &signature),
            on,
            "{scheme} deploy"
        );
        let mut tampered = committed.clone();
        tampered[0] ^= 1;
        assert!(
            !verify_stdout(scheme, &public_key, &tampered, &signature),
            "{scheme} tampered"
        );

        let run = pinned_run(&[scheme]);
        let result = verify_proof_with_attestation_key(&run.pinned());
        if on {
            assert!(result.is_ok(), "{scheme}: {result:?}");
        } else {
            assert_eq!(
                verification_failure(result),
                VerificationFailure::UnsupportedScheme { scheme }
            );
            let mut unsigned = run.signatures.clone();
            unsigned.remove(&scheme);
            assert_eq!(
                pinned_failure(&PinnedProof {
                    signatures: &unsigned,
                    ..run.pinned()
                }),
                VerificationFailure::UnsupportedScheme { scheme }
            );
        }
    }

    let run = pinned_run(&SignatureScheme::ALL);
    match first_disabled(&run.public_keys) {
        None => assert_eq!(
            verify_proof_with_attestation_key(&run.pinned())
                .unwrap()
                .signatures()
                .len(),
            4
        ),
        Some(scheme) => assert_eq!(
            pinned_failure(&run.pinned()),
            VerificationFailure::UnsupportedScheme { scheme }
        ),
    }
}

#[test]
fn attestation_failures_are_reported_before_the_signatures() {
    let run = pinned_run(&[FALCON]);

    let mut tampered_keys = run.public_keys.clone();
    tampered_keys.get_mut(&FALCON).unwrap()[100] ^= 1;
    assert_eq!(
        pinned_failure(&PinnedProof {
            public_keys: &tampered_keys,
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        pinned_failure(&PinnedProof {
            vk: Vk::new([0x12; 32]),
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        pinned_failure(&PinnedProof {
            signing_nonce: SigningNonce::zeros(),
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        pinned_failure(&PinnedProof {
            canister_id: Principal::from_slice(&[0x0a, 0x0c]),
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    let mut flipped = run.attestation.clone();
    flipped[10] ^= 1;
    assert_eq!(
        pinned_failure(&PinnedProof {
            attestation: &flipped,
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    let (_, other_key) = falcon_pair(7);
    assert_eq!(
        pinned_failure(&PinnedProof {
            attestation_key: &other_key,
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        pinned_failure(&PinnedProof {
            attestation_key: b"short",
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    let empty = BTreeMap::new();
    assert_eq!(
        pinned_failure(&PinnedProof {
            public_keys: &empty,
            signatures: &empty,
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
}

#[test]
fn signature_failures_name_the_scheme() {
    let run = pinned_run(&[FALCON]);
    assert!(verify_proof_with_attestation_key(&run.pinned()).is_ok());

    let empty = BTreeMap::new();
    assert_eq!(
        pinned_failure(&PinnedProof {
            signatures: &empty,
            ..run.pinned()
        }),
        VerificationFailure::Signature { scheme: FALCON }
    );

    let mut extra = run.signatures.clone();
    let (_, ed25519) = stdout_signature(SignatureScheme::Ed25519);
    extra.insert(SignatureScheme::Ed25519, ed25519);
    assert_eq!(
        pinned_failure(&PinnedProof {
            signatures: &extra,
            ..run.pinned()
        }),
        VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        }
    );

    let mut flipped = run.signatures.clone();
    flipped.get_mut(&FALCON).unwrap()[5] ^= 1;
    assert_eq!(
        pinned_failure(&PinnedProof {
            signatures: &flipped,
            ..run.pinned()
        }),
        VerificationFailure::Signature { scheme: FALCON }
    );

    let mut tampered = run.committed.clone();
    tampered[0] ^= 1;
    assert_eq!(
        pinned_failure(&PinnedProof {
            committed: &tampered,
            ..run.pinned()
        }),
        VerificationFailure::Signature { scheme: FALCON }
    );
}

#[cfg(feature = "ed25519")]
#[test]
fn a_missing_or_swapped_signature_names_its_scheme() {
    let run = pinned_run(&[SignatureScheme::Ed25519, FALCON]);
    assert!(verify_proof_with_attestation_key(&run.pinned()).is_ok());

    let mut missing = run.signatures.clone();
    missing.remove(&SignatureScheme::Ed25519);
    assert_eq!(
        pinned_failure(&PinnedProof {
            signatures: &missing,
            ..run.pinned()
        }),
        VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        }
    );

    let mut swapped = run.signatures.clone();
    let falcon = swapped[&FALCON].clone();
    swapped.insert(SignatureScheme::Ed25519, falcon);
    assert_eq!(
        pinned_failure(&PinnedProof {
            signatures: &swapped,
            ..run.pinned()
        }),
        VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        }
    );
}

#[cfg(feature = "ic-cert")]
struct Certified {
    ic: Ic,
    certificate: Vec<u8>,
    run: Run,
}

#[cfg(feature = "ic-cert")]
impl Certified {
    fn proof(&self) -> Proof<'_> {
        Proof {
            attestation_key: &self.run.attestation_key,
            certificate: &self.certificate,
            canister_id: self.run.canister,
            root_key: Some(&self.ic.root),
            now_ns: NOW,
            max_age_ns: None,
            vk: self.run.vk,
            signing_nonce: self.run.signing_nonce,
            public_keys: &self.run.public_keys,
            attestation: &self.run.attestation,
            committed: &self.run.committed,
            signatures: &self.run.signatures,
        }
    }
}

/// A run whose replies all verify. `certificate` issues the certificate for the attestation key.
#[cfg(feature = "ic-cert")]
fn certified(schemes: &[SignatureScheme], certificate: impl FnOnce(&Ic, &[u8]) -> Vec<u8>) -> Certified {
    let ic = Ic::new();
    let run = run(ic.canister, schemes);
    let certificate = certificate(&ic, &run.attestation_key);
    Certified { ic, certificate, run }
}

#[cfg(feature = "ic-cert")]
fn direct(ic: &Ic, attestation_key: &[u8]) -> Vec<u8> {
    ic.direct(attestation_key, NOW)
}

#[cfg(feature = "ic-cert")]
fn failure(proof: &Proof<'_>) -> VerificationFailure {
    verification_failure(verify_proof(proof))
}

#[cfg(feature = "ic-cert")]
#[test]
fn one_scheme_under_a_direct_certificate_verifies() {
    let certified = certified(&[FALCON], direct);
    let run = &certified.run;
    let verified = verify_proof(&certified.proof()).unwrap();
    assert_eq!(verified.committed(), run.committed.as_slice());
    assert_eq!(verified.signatures(), &run.signatures);
    assert_eq!(verified.public_keys(), &run.public_keys);
    assert_eq!(verified.attestation(), run.attestation.as_slice());

    let mut flipped = run.attestation.clone();
    flipped[10] ^= 1;
    assert_eq!(
        failure(&Proof {
            attestation: &flipped,
            ..certified.proof()
        }),
        VerificationFailure::Attestation
    );
    let mut tampered = run.committed.clone();
    tampered[0] ^= 1;
    assert_eq!(
        failure(&Proof {
            committed: &tampered,
            ..certified.proof()
        }),
        VerificationFailure::Signature { scheme: FALCON }
    );
}

#[cfg(feature = "ic-cert")]
#[test]
fn all_schemes_under_a_tagged_delegated_certificate_verify_when_enabled() {
    let certified = certified(&SignatureScheme::ALL, |ic, key| {
        Cbor::Tag(
            SELF_DESCRIBED_TAG,
            Box::new(ic.delegated_cbor(key, NOW, &ic.covering_tree())),
        )
        .encode()
    });
    assert!(certified.certificate.starts_with(&[0xd9, 0xd9, 0xf7]));
    match first_disabled(&certified.run.public_keys) {
        None => {
            let verified = verify_proof(&certified.proof()).unwrap();
            assert_eq!(verified.signatures().len(), 4);
            assert_eq!(verified.public_keys(), &certified.run.public_keys);
        }
        Some(scheme) => assert_eq!(
            failure(&certified.proof()),
            VerificationFailure::UnsupportedScheme { scheme }
        ),
    }
}

#[cfg(feature = "ic-cert")]
#[test]
fn no_root_key_means_the_mainnet_key() {
    let certified = certified(&[FALCON], direct);
    assert_eq!(
        failure(&Proof {
            root_key: None,
            ..certified.proof()
        }),
        VerificationFailure::Certificate
    );
    let mainnet = RootKey::mainnet();
    assert_eq!(
        failure(&Proof {
            root_key: Some(&mainnet),
            ..certified.proof()
        }),
        VerificationFailure::Certificate
    );
}

#[cfg(feature = "ic-cert")]
#[test]
fn no_max_age_means_the_default_window() {
    let certified = certified(&[FALCON], direct);
    let at = |now_ns, max_age_ns| Proof {
        now_ns,
        max_age_ns,
        ..certified.proof()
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

#[cfg(feature = "ic-cert")]
#[test]
fn certificate_failures_are_reported_before_the_attestation() {
    let certified = certified(&[FALCON], direct);
    let attestation_key = &certified.run.attestation_key;

    let mut flipped = certified.certificate.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert_eq!(
        failure(&Proof {
            certificate: &flipped,
            ..certified.proof()
        }),
        VerificationFailure::Certificate
    );

    let other_root = RootKey::from_der(common::der_of(&certified.ic.subnet_secret)).unwrap();
    assert_eq!(
        failure(&Proof {
            root_key: Some(&other_root),
            ..certified.proof()
        }),
        VerificationFailure::Certificate
    );

    assert_eq!(
        failure(&Proof {
            canister_id: Principal::from_slice(&[0x0a, 0x0c]),
            ..certified.proof()
        }),
        VerificationFailure::Certificate
    );

    let mut tampered_key = attestation_key.clone();
    tampered_key[100] ^= 1;
    assert_eq!(
        failure(&Proof {
            attestation_key: &tampered_key,
            ..certified.proof()
        }),
        VerificationFailure::AttestationBinding
    );

    let ic = &certified.ic;
    let unranged = ic.ranges_tree(label(b"0".as_slice(), leaf(ranges_bytes(&[(&[0x00], &[0x01])]))));
    let unranged = ic.delegated(attestation_key, NOW, &unranged);
    assert_eq!(
        failure(&Proof {
            certificate: &unranged,
            ..certified.proof()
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
    let outer = common::outer_tree(&ic.canister, &attestation_key_hash(attestation_key), NOW);
    let once = common::signed_tree(&outer, &ic.subnet_secret, Some(delegation(root_signed)));
    let twice = common::signed_tree(&outer, &ic.subnet_secret, Some(delegation(nested)));
    assert!(
        verify_proof(&Proof {
            certificate: &once,
            ..certified.proof()
        })
        .is_ok()
    );
    assert_eq!(
        failure(&Proof {
            certificate: &twice,
            ..certified.proof()
        }),
        VerificationFailure::Certificate
    );
}

#[cfg(feature = "ic-cert")]
#[test]
fn the_attestation_binds_the_canister_even_when_the_certificate_covers_two() {
    let other = Principal::from_slice(&[0x0a, 0x0c]);
    let certified = certified(&[FALCON], |ic, key| {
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
    assert!(verify_proof(&certified.proof()).is_ok());
    assert_eq!(
        failure(&Proof {
            canister_id: other,
            ..certified.proof()
        }),
        VerificationFailure::Attestation
    );
}
