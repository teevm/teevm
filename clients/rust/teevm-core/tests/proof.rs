#[path = "common/schemes.rs"]
mod schemes;

use std::collections::BTreeMap;

use fn_dsa::DomainContext;
use schemes::{committed, falcon_pair, falcon_sign, stdout_signature};
use teevm_core::{
    ClientError, MAINNET_ATTESTATION_KEY, PINNED_ATTESTATION_KEY, PUBLIC_KEYS_CONTEXT, PinnedRun, Principal,
    SignatureScheme, SigningNonce, VerificationFailure, VerifiedRun, Vk, mainnet_teevm, public_key_decodes,
    public_keys_message, verify_deploy, verify_pinned_proof, verify_stdout,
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
    fn pinned(&self) -> PinnedRun<'_> {
        PinnedRun {
            canister_id: Some(self.canister),
            vk: self.vk,
            signing_nonce: self.signing_nonce,
            public_keys: &self.public_keys,
            attestation: &self.attestation,
            committed: &self.committed,
            signatures: &self.signatures,
        }
    }
}

/// A run for `canister` whose replies all verify under `falcon_pair(2)`.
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

fn test_pin_active(run: &Run) -> bool {
    PINNED_ATTESTATION_KEY.as_slice() == run.attestation_key.as_slice()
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

fn pinned_failure(proof: &PinnedRun<'_>) -> VerificationFailure {
    verification_failure(verify_pinned_proof(proof))
}

/// The first scheme in `keys` whose feature is off, which a verifier must refuse.
fn first_disabled(keys: &BTreeMap<SignatureScheme, Vec<u8>>) -> Option<SignatureScheme> {
    keys.keys().copied().find(|scheme| !enabled(*scheme))
}

#[test]
fn mainnet_build_rejects_test_key_and_test_build_accepts_its_pinned_key() {
    let run = run(mainnet_teevm(), &[FALCON]);
    if !test_pin_active(&run) {
        if !cfg!(feature = "test-overrides") {
            assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
        }
        assert_eq!(
            pinned_failure(&PinnedRun {
                canister_id: None,
                ..run.pinned()
            }),
            VerificationFailure::Attestation
        );
        return;
    }

    // Default canister_id: None resolves to mainnet_teevm().
    let verified = verify_pinned_proof(&PinnedRun {
        canister_id: None,
        ..run.pinned()
    })
    .unwrap();
    assert_eq!(verified.committed(), run.committed.as_slice());
    assert_eq!(verified.signatures(), &run.signatures);
    assert_eq!(verified.public_keys(), &run.public_keys);
    assert_eq!(verified.attestation(), run.attestation.as_slice());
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
        if !test_pin_active(&run) {
            continue;
        }
        let result = verify_pinned_proof(&run.pinned());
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
                pinned_failure(&PinnedRun {
                    signatures: &unsigned,
                    ..run.pinned()
                }),
                VerificationFailure::UnsupportedScheme { scheme }
            );
        }
    }

    let run = pinned_run(&SignatureScheme::ALL);
    if !test_pin_active(&run) {
        return;
    }
    match first_disabled(&run.public_keys) {
        None => assert_eq!(verify_pinned_proof(&run.pinned()).unwrap().signatures().len(), 4),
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
        pinned_failure(&PinnedRun {
            public_keys: &tampered_keys,
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        pinned_failure(&PinnedRun {
            vk: Vk::new([0x12; 32]),
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        pinned_failure(&PinnedRun {
            signing_nonce: SigningNonce::zeros(),
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    assert_eq!(
        pinned_failure(&PinnedRun {
            canister_id: Some(Principal::from_slice(&[0x0a, 0x0c])),
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    let mut flipped = run.attestation.clone();
    flipped[10] ^= 1;
    assert_eq!(
        pinned_failure(&PinnedRun {
            attestation: &flipped,
            ..run.pinned()
        }),
        VerificationFailure::Attestation
    );
    let empty = BTreeMap::new();
    assert_eq!(
        pinned_failure(&PinnedRun {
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
    if !test_pin_active(&run) {
        return;
    }
    assert!(verify_pinned_proof(&run.pinned()).is_ok());

    let empty = BTreeMap::new();
    assert_eq!(
        pinned_failure(&PinnedRun {
            signatures: &empty,
            ..run.pinned()
        }),
        VerificationFailure::Signature { scheme: FALCON }
    );

    let mut extra = run.signatures.clone();
    let (_, ed25519) = stdout_signature(SignatureScheme::Ed25519);
    extra.insert(SignatureScheme::Ed25519, ed25519);
    assert_eq!(
        pinned_failure(&PinnedRun {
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
        pinned_failure(&PinnedRun {
            signatures: &flipped,
            ..run.pinned()
        }),
        VerificationFailure::Signature { scheme: FALCON }
    );

    let mut tampered = run.committed.clone();
    tampered[0] ^= 1;
    assert_eq!(
        pinned_failure(&PinnedRun {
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
    if !test_pin_active(&run) {
        return;
    }
    assert!(verify_pinned_proof(&run.pinned()).is_ok());

    let mut missing = run.signatures.clone();
    missing.remove(&SignatureScheme::Ed25519);
    assert_eq!(
        pinned_failure(&PinnedRun {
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
        pinned_failure(&PinnedRun {
            signatures: &swapped,
            ..run.pinned()
        }),
        VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        }
    );
}
