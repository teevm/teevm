//! Offline checks against one deterministic run signed by test IC and teeVM keys.
//!
//! `tests/proof-vector.json` holds the same run for `tests/verify-node.mjs`.
//! Regenerate it with `TEEVM_BLESS=1 cargo test -p teevm-wasi-p3 --test offline`.

#[path = "../../rust/teevm-core/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;

use common::{Ic, NOW, falcon_pair, falcon_sign, ranges_bytes};
use ed25519_dalek::Signer as _;
use fn_dsa::DomainContext;
use ic_certification::hash_tree::{label, leaf};
use k256::ecdsa::signature::hazmat::PrehashSigner as _;
use sha2::{Digest as _, Sha256};
use teevm_core::{CERTIFICATE_MAX_AGE, PUBLIC_KEYS_CONTEXT, SignatureScheme, SigningNonce, Vk, public_keys_message};
use teevm_wasi_p3::{ProofRequest, verify_attestation, verify_keys, verify_output, verify_proof};

const VECTOR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/proof-vector.json");

/// Replies from one run under every scheme, as a verifier receives them.
#[derive(Clone)]
struct Vector {
    canister_id: String,
    root_key: Vec<u8>,
    now_ns: u64,
    attestation_key: Vec<u8>,
    certificate: Vec<u8>,
    /// Delegated certificate whose canister range does not cover `canister_id`.
    uncovered_certificate: Vec<u8>,
    vk: Vec<u8>,
    signing_nonce: Vec<u8>,
    public_keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: Vec<u8>,
    committed: Vec<u8>,
    signatures: BTreeMap<SignatureScheme, Vec<u8>>,
}

impl Vector {
    fn new() -> Self {
        let ic = Ic::new();
        let (attestation_secret, attestation_key) = falcon_pair(2);
        let certificate = ic.delegated(&attestation_key, NOW, &ic.covering_tree());
        let uncovered = ic.ranges_tree(label(b"0".as_slice(), leaf(ranges_bytes(&[(&[0x00], &[0x01])]))));
        let uncovered_certificate = ic.delegated(&attestation_key, NOW, &uncovered);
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
            ic.canister.as_slice(),
            &public_keys,
        )
        .unwrap();
        let attestation = falcon_sign(&attestation_secret, &DomainContext(PUBLIC_KEYS_CONTEXT), &message);
        Self {
            canister_id: ic.canister.to_text(),
            root_key: common::der_of(&ic.root_secret),
            now_ns: u64::try_from(NOW).unwrap(),
            attestation_key,
            certificate,
            uncovered_certificate,
            vk: vk.to_vec(),
            signing_nonce: signing_nonce.to_vec(),
            public_keys,
            attestation,
            committed,
            signatures,
        }
    }

    fn request(&self) -> ProofRequest<'_> {
        ProofRequest {
            attestation_key: &self.attestation_key,
            certificate: &self.certificate,
            canister_id: &self.canister_id,
            root_key: &self.root_key,
            now_ns: self.now_ns,
            vk: &self.vk,
            signing_nonce: &self.signing_nonce,
            public_keys: &self.public_keys,
            attestation: &self.attestation,
            committed: &self.committed,
            signatures: &self.signatures,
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
            hex(&self.attestation_key),
            hex(&self.certificate),
            hex(&self.uncovered_certificate),
            self.canister_id,
            hex(&self.root_key),
            self.now_ns,
            hex(&self.vk),
            hex(&self.signing_nonce),
            schemes(&self.public_keys),
            hex(&self.attestation),
            hex(&self.committed),
            schemes(&self.signatures),
        )
    }
}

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

fn proof_error(vector: &Vector) -> String {
    match verify_proof(&vector.request()) {
        Ok(_) => panic!("tampered proof verified"),
        Err(error) => error.to_string(),
    }
}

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

#[test]
fn a_whole_run_verifies() {
    let vector = Vector::new();
    let verified = verify_proof(&vector.request()).unwrap();
    assert_eq!(verified.committed(), vector.committed.as_slice());
    assert_eq!(verified.signatures(), &vector.signatures);
    assert_eq!(verified.public_keys(), &vector.public_keys);
    assert_eq!(verified.attestation(), vector.attestation.as_slice());
}

#[test]
fn each_step_verifies_on_its_own() {
    let vector = Vector::new();
    let key = verify_attestation(
        &vector.attestation_key,
        &vector.certificate,
        &vector.canister_id,
        &vector.root_key,
        vector.now_ns,
    )
    .unwrap();
    assert_eq!(key, vector.attestation_key);
    verify_keys(
        &key,
        &vector.vk,
        &vector.signing_nonce,
        &vector.canister_id,
        &vector.public_keys,
        &vector.attestation,
    )
    .unwrap();
    verify_output(&vector.committed, &vector.signatures, &vector.public_keys).unwrap();
}

#[test]
fn an_empty_root_key_selects_mainnet() {
    let vector = Vector {
        root_key: Vec::new(),
        ..Vector::new()
    };
    assert_eq!(proof_error(&vector), "IC certificate did not verify");
}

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
            |v| v.canister_id = "aaaaa-aa".to_string(),
            "IC certificate did not verify",
        ),
        (
            "stale certificate",
            |v| v.now_ns += u64::try_from(CERTIFICATE_MAX_AGE).unwrap() + 1,
            "IC certificate did not verify",
        ),
        (
            "attestation key",
            |v| flip(&mut v.attestation_key, 100),
            "certified data does not bind the attestation key",
        ),
        (
            "attestation",
            |v| flip(&mut v.attestation, 10),
            "public_keys attestation did not verify",
        ),
        (
            "public key",
            |v| flip(v.public_keys.get_mut(&SignatureScheme::Ed25519).unwrap(), 0),
            "public_keys attestation did not verify",
        ),
        ("vk", |v| flip(&mut v.vk, 0), "public_keys attestation did not verify"),
        (
            "signing nonce",
            |v| flip(&mut v.signing_nonce, 0),
            "public_keys attestation did not verify",
        ),
        (
            "falcon signature",
            |v| flip(v.signatures.get_mut(&SignatureScheme::Fn_Dsa_1024_V0_4_0).unwrap(), 5),
            "fn-dsa-1024-v0-4-0 signature did not verify",
        ),
        (
            "missing signature",
            |v| {
                v.signatures.remove(&SignatureScheme::Schnorr_Secp256k1);
            },
            "schnorr-secp256k1 signature did not verify",
        ),
        (
            "stdout",
            |v| flip(&mut v.committed, 0),
            "ecdsa-secp256k1 signature did not verify",
        ),
        (
            "short vk",
            |v| {
                v.vk.pop();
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
