//! Offline checks against one deterministic run signed by test IC and teeVM keys.
//!
//! `tests/proof-vector.json` holds the same run for `tests/verify-node.mjs`.
//! Regenerate it with `TEEVM_BLESS=1 cargo test -p teevm-wasi-p3 --test offline`.

#[cfg(feature = "ic-cert")]
#[path = "../../rust/teevm-core/tests/common/mod.rs"]
mod common;
#[cfg(not(feature = "ic-cert"))]
#[path = "../../rust/teevm-core/tests/common/schemes.rs"]
mod schemes;

use std::collections::BTreeMap;

#[cfg(feature = "ic-cert")]
use common::{Ic, NOW, falcon_pair, falcon_sign, ranges_bytes};
use ed25519_dalek::Signer as _;
use fn_dsa::DomainContext;
#[cfg(feature = "ic-cert")]
use ic_certification::hash_tree::{label, leaf};
use k256::ecdsa::signature::hazmat::PrehashSigner as _;
#[cfg(not(feature = "ic-cert"))]
use schemes::{falcon_pair, falcon_sign};
use sha2::{Digest as _, Sha256};
#[cfg(feature = "ic-cert")]
use teevm_core::CERTIFICATE_MAX_AGE;
use teevm_core::{
    ATTESTATION_KEY_LEN, MAINNET_ATTESTATION_KEY, PINNED_ATTESTATION_KEY, PUBLIC_KEYS_CONTEXT, Principal,
    SignatureScheme, SigningNonce, Vk, public_keys_message,
};
use teevm_wasi_p3::{
    PinnedProofRequest, mainnet_attestation_key, pinned_attestation_key, verify_keys, verify_keys_any, verify_output,
    verify_pinned_proof,
};
#[cfg(feature = "ic-cert")]
use teevm_wasi_p3::{ProofRequest, verify_attestation, verify_proof};

#[cfg(feature = "ic-cert")]
const VECTOR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/proof-vector.json");

#[derive(Clone)]
struct PinnedVector {
    canister_id: String,
    attestation_key: Vec<u8>,
    vk: Vec<u8>,
    signing_nonce: Vec<u8>,
    public_keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: Vec<u8>,
    committed: Vec<u8>,
    signatures: BTreeMap<SignatureScheme, Vec<u8>>,
}

impl PinnedVector {
    fn for_canister(canister: Principal) -> Self {
        let (attestation_secret, attestation_key) = falcon_pair(2);
        let vk = [0x11; 32];
        let signing_nonce = [0x33; 32];
        let committed = Sha256::digest(b"guest stdout").to_vec();
        let mut public_keys = BTreeMap::new();
        let mut signatures = BTreeMap::new();
        for scheme in SignatureScheme::ALL {
            let (public_key, signature) = sign(scheme, &committed);
            public_keys.insert(scheme, public_key);
            signatures.insert(scheme, signature);
        }
        let message = public_keys_message(
            &Vk::new(vk),
            &SigningNonce::new(signing_nonce),
            canister.as_slice(),
            &public_keys,
        )
        .unwrap();
        let attestation = falcon_sign(&attestation_secret, &DomainContext(PUBLIC_KEYS_CONTEXT), &message);
        Self {
            canister_id: canister.to_text(),
            attestation_key,
            vk: vk.to_vec(),
            signing_nonce: signing_nonce.to_vec(),
            public_keys,
            attestation,
            committed,
            signatures,
        }
    }

    fn pinned_request<'a>(&'a self, keys: Option<&'a [&'a [u8]]>) -> PinnedProofRequest<'a> {
        PinnedProofRequest {
            canister_id: Some(&self.canister_id),
            attestation_keys: keys,
            vk: &self.vk,
            signing_nonce: &self.signing_nonce,
            public_keys: &self.public_keys,
            attestation: &self.attestation,
            committed: &self.committed,
            signatures: &self.signatures,
        }
    }
}

/// Replies from one run under every scheme, as a verifier receives them.
#[cfg(feature = "ic-cert")]
#[derive(Clone)]
struct Vector {
    pinned: PinnedVector,
    root_key: Vec<u8>,
    now_ns: u64,
    certificate: Vec<u8>,
    /// Delegated certificate whose canister range does not cover `canister_id`.
    uncovered_certificate: Vec<u8>,
}

#[cfg(feature = "ic-cert")]
impl Vector {
    fn new() -> Self {
        let ic = Ic::new();
        let pinned = PinnedVector::for_canister(ic.canister);
        let certificate = ic.delegated(&pinned.attestation_key, NOW, &ic.covering_tree());
        let uncovered = ic.ranges_tree(label(b"0".as_slice(), leaf(ranges_bytes(&[(&[0x00], &[0x01])]))));
        let uncovered_certificate = ic.delegated(&pinned.attestation_key, NOW, &uncovered);
        Self {
            pinned,
            root_key: common::der_of(&ic.root_secret),
            now_ns: u64::try_from(NOW).unwrap(),
            certificate,
            uncovered_certificate,
        }
    }

    fn request(&self) -> ProofRequest<'_> {
        ProofRequest {
            attestation_key: &self.pinned.attestation_key,
            certificate: &self.certificate,
            canister_id: &self.pinned.canister_id,
            root_key: &self.root_key,
            now_ns: self.now_ns,
            vk: &self.pinned.vk,
            signing_nonce: &self.pinned.signing_nonce,
            public_keys: &self.pinned.public_keys,
            attestation: &self.pinned.attestation,
            committed: &self.pinned.committed,
            signatures: &self.pinned.signatures,
        }
    }

    /// Field names follow the jco `verify-proof-request` record. `nowNs` is a decimal string.
    fn json(&self) -> String {
        let schemes = |map: &BTreeMap<SignatureScheme, Vec<u8>>| {
            map.iter()
                .map(|(scheme, bytes)| {
                    format!(
                        "    {{ \"scheme\": \"{}\", \"bytes\": \"{}\" }}",
                        scheme.id(),
                        hex(bytes)
                    )
                })
                .collect::<Vec<_>>()
                .join(",\n")
        };
        format!(
            "{{\n  \"attestationKey\": \"{}\",\n  \"certificate\": \"{}\",\n  \"uncoveredCertificate\": \"{}\",\n  \
             \"canisterId\": \"{}\",\n  \"rootKey\": \"{}\",\n  \"nowNs\": \"{}\",\n  \"vk\": \"{}\",\n  \
             \"signingNonce\": \"{}\",\n  \"publicKeys\": [\n{}\n  ],\n  \"attestation\": \"{}\",\n  \
             \"committed\": \"{}\",\n  \"signatures\": [\n{}\n  ]\n}}\n",
            hex(&self.pinned.attestation_key),
            hex(&self.certificate),
            hex(&self.uncovered_certificate),
            self.pinned.canister_id,
            hex(&self.root_key),
            self.now_ns,
            hex(&self.pinned.vk),
            hex(&self.pinned.signing_nonce),
            schemes(&self.pinned.public_keys),
            hex(&self.pinned.attestation),
            hex(&self.pinned.committed),
            schemes(&self.pinned.signatures),
        )
    }
}

#[cfg(feature = "ic-cert")]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Public key and stdout signature for `scheme` over the 32-byte `committed`.
fn sign(scheme: SignatureScheme, committed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let secp = k256::ecdsa::SigningKey::from_bytes(&[0x22u8; 32].into()).unwrap();
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            let signature: k256::ecdsa::Signature = secp.sign_prehash(committed).unwrap();
            (
                secp.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
                signature.normalize_s().to_bytes().to_vec(),
            )
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let key = k256::schnorr::SigningKey::from_bytes(&secp.to_bytes()).unwrap();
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

#[cfg(feature = "ic-cert")]
fn proof_error(vector: &Vector) -> String {
    match verify_proof(&vector.request()) {
        Ok(_) => panic!("tampered proof verified"),
        Err(error) => error.to_string(),
    }
}

fn pinned_error(request: &PinnedProofRequest<'_>) -> String {
    match verify_pinned_proof(request) {
        Ok(_) => panic!("tampered pinned proof verified"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn pinned_proof_verifies_with_override_and_rotation_and_rejects_default_or_tampering() {
    assert_eq!(pinned_attestation_key().len(), ATTESTATION_KEY_LEN);
    assert_eq!(pinned_attestation_key(), &PINNED_ATTESTATION_KEY);
    assert_eq!(mainnet_attestation_key(), &MAINNET_ATTESTATION_KEY);

    let vector = PinnedVector::for_canister(Principal::from_slice(&[0x0a, 0x0b]));
    let single = [vector.attestation_key.as_slice()];
    let verified = verify_pinned_proof(&vector.pinned_request(Some(&single))).unwrap();
    assert_eq!(verified.committed(), vector.committed.as_slice());
    assert_eq!(verified.signatures(), &vector.signatures);
    assert_eq!(verified.public_keys(), &vector.public_keys);
    assert_eq!(verified.attestation(), vector.attestation.as_slice());

    let rotated = [pinned_attestation_key(), vector.attestation_key.as_slice()];
    assert!(verify_pinned_proof(&vector.pinned_request(Some(&rotated))).is_ok());

    assert_eq!(
        pinned_error(&vector.pinned_request(None)),
        "public_keys attestation did not verify"
    );

    let empty: [&[u8]; 0] = [];
    assert_eq!(
        pinned_error(&vector.pinned_request(Some(&empty))),
        "public_keys attestation did not verify"
    );

    verify_keys(
        &vector.attestation_key,
        &vector.vk,
        &vector.signing_nonce,
        &vector.canister_id,
        &vector.public_keys,
        &vector.attestation,
    )
    .unwrap();
    verify_keys_any(
        &rotated,
        &vector.vk,
        &vector.signing_nonce,
        &vector.canister_id,
        &vector.public_keys,
        &vector.attestation,
    )
    .unwrap();
    assert!(
        verify_keys(
            &[],
            &vector.vk,
            &vector.signing_nonce,
            &vector.canister_id,
            &vector.public_keys,
            &vector.attestation,
        )
        .is_err()
    );
    verify_output(&vector.committed, &vector.signatures, &vector.public_keys).unwrap();

    let mut bad_stdout = vector.clone();
    bad_stdout.committed[0] ^= 1;
    assert_eq!(
        pinned_error(&bad_stdout.pinned_request(Some(&single))),
        "ecdsa-secp256k1 signature did not verify"
    );
}

#[cfg(feature = "ic-cert")]
#[test]
fn checked_in_vector_matches_the_generator() {
    let json = Vector::new().json();
    if std::env::var_os("TEEVM_BLESS").is_some() {
        std::fs::write(VECTOR, &json).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(VECTOR).unwrap(),
        json,
        "rerun with TEEVM_BLESS=1"
    );
}

#[cfg(feature = "ic-cert")]
#[test]
fn a_whole_run_verifies() {
    let vector = Vector::new();
    let verified = verify_proof(&vector.request()).unwrap();
    assert_eq!(verified.committed(), vector.pinned.committed.as_slice());
    assert_eq!(verified.signatures(), &vector.pinned.signatures);
    assert_eq!(verified.public_keys(), &vector.pinned.public_keys);
    assert_eq!(verified.attestation(), vector.pinned.attestation.as_slice());
}

#[cfg(feature = "ic-cert")]
#[test]
fn each_step_verifies_on_its_own() {
    let vector = Vector::new();
    let key = verify_attestation(
        &vector.pinned.attestation_key,
        &vector.certificate,
        &vector.pinned.canister_id,
        &vector.root_key,
        vector.now_ns,
    )
    .unwrap();
    assert_eq!(key, vector.pinned.attestation_key);
    verify_keys(
        &key,
        &vector.pinned.vk,
        &vector.pinned.signing_nonce,
        &vector.pinned.canister_id,
        &vector.pinned.public_keys,
        &vector.pinned.attestation,
    )
    .unwrap();
    verify_output(
        &vector.pinned.committed,
        &vector.pinned.signatures,
        &vector.pinned.public_keys,
    )
    .unwrap();
}

#[cfg(feature = "ic-cert")]
#[test]
fn an_empty_root_key_selects_mainnet() {
    let vector = Vector {
        root_key: Vec::new(),
        ..Vector::new()
    };
    assert_eq!(proof_error(&vector), "IC certificate did not verify");
}

#[cfg(feature = "ic-cert")]
#[test]
fn tampering_fails_at_the_first_broken_check() {
    fn flip(bytes: &mut [u8], at: usize) {
        bytes[at] ^= 1;
    }
    type Tamper = fn(&mut Vector);
    let cases: [(&str, Tamper, &str); 14] = [
        (
            "certificate",
            |v| {
                let last = v.certificate.len() - 1;
                flip(&mut v.certificate, last);
            },
            "IC certificate did not verify",
        ),
        (
            "uncovered canister range",
            |v| v.certificate = v.uncovered_certificate.clone(),
            "IC certificate did not verify",
        ),
        (
            "other canister",
            |v| v.pinned.canister_id = "aaaaa-aa".to_string(),
            "IC certificate did not verify",
        ),
        (
            "stale certificate",
            |v| v.now_ns += u64::try_from(CERTIFICATE_MAX_AGE).unwrap() + 1,
            "IC certificate did not verify",
        ),
        (
            "attestation key",
            |v| flip(&mut v.pinned.attestation_key, 100),
            "certified data does not bind the attestation key",
        ),
        (
            "attestation",
            |v| flip(&mut v.pinned.attestation, 10),
            "public_keys attestation did not verify",
        ),
        (
            "public key",
            |v| flip(v.pinned.public_keys.get_mut(&SignatureScheme::Ed25519).unwrap(), 0),
            "public_keys attestation did not verify",
        ),
        (
            "vk",
            |v| flip(&mut v.pinned.vk, 0),
            "public_keys attestation did not verify",
        ),
        (
            "signing nonce",
            |v| flip(&mut v.pinned.signing_nonce, 0),
            "public_keys attestation did not verify",
        ),
        (
            "falcon signature",
            |v| {
                flip(
                    v.pinned
                        .signatures
                        .get_mut(&SignatureScheme::Fn_Dsa_1024_V0_4_0)
                        .unwrap(),
                    5,
                )
            },
            "fn-dsa-1024-v0-4-0 signature did not verify",
        ),
        (
            "missing signature",
            |v| {
                v.pinned.signatures.remove(&SignatureScheme::Schnorr_Secp256k1);
            },
            "schnorr-secp256k1 signature did not verify",
        ),
        (
            "stdout",
            |v| flip(&mut v.pinned.committed, 0),
            "ecdsa-secp256k1 signature did not verify",
        ),
        (
            "short vk",
            |v| {
                v.pinned.vk.pop();
            },
            "vk must be 32 bytes, got 31",
        ),
        (
            "malformed root key",
            |v| {
                v.root_key.pop();
            },
            "IC root key must be 133 bytes, got 132",
        ),
    ];
    let valid = Vector::new();
    for (name, tamper, expected) in cases {
        let mut vector = valid.clone();
        tamper(&mut vector);
        assert_eq!(proof_error(&vector), expected, "{name}");
    }
}
