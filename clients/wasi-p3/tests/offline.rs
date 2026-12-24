//! Offline checks against one deterministic run signed by test IC and teeVM keys.
//!
//! `tests/proof-vector.json` holds the same run for `tests/verify-node.mjs`.
//! Regenerate it with `TEEVM_BLESS=1 cargo test -p teevm-wasi-p3 --test offline`.

#[cfg(feature = "prove")]
#[path = "../../rust/teevm-core/tests/common/mod.rs"]
mod common;
#[cfg(not(feature = "prove"))]
#[path = "../../rust/teevm-core/tests/common/schemes.rs"]
mod schemes;

use std::collections::BTreeMap;

#[cfg(feature = "prove")]
use common::{Ic, NOW, falcon_pair, falcon_sign, ranges_bytes};
use ed25519_dalek::Signer as _;
use fn_dsa::DomainContext;
#[cfg(feature = "prove")]
use ic_certification::hash_tree::{label, leaf};
use k256::ecdsa::signature::hazmat::PrehashSigner as _;
#[cfg(not(feature = "prove"))]
use schemes::{falcon_pair, falcon_sign};
use sha2::{Digest as _, Sha256};
use teevm_core::{
    ATTESTATION_KEY_LEN, MAINNET_ATTESTATION_KEY, PINNED_ATTESTATION_KEY, PUBLIC_KEYS_CONTEXT, Principal,
    SignatureScheme, SigningNonce, Vk, public_keys_message,
};
use teevm_wasi_p3::{
    PinnedProofRequest, mainnet_attestation_key, pinned_attestation_key, verify_keys, verify_output,
    verify_pinned_proof,
};

#[cfg(feature = "prove")]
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

    fn pinned_request(&self) -> PinnedProofRequest<'_> {
        PinnedProofRequest {
            canister_id: Some(&self.canister_id),
            vk: &self.vk,
            signing_nonce: &self.signing_nonce,
            public_keys: &self.public_keys,
            attestation: &self.attestation,
            committed: &self.committed,
            signatures: &self.signatures,
        }
    }
}

/// Replies from one run under every scheme, used to regenerate `tests/proof-vector.json`.
#[cfg(feature = "prove")]
#[derive(Clone)]
struct Vector {
    pinned: PinnedVector,
    root_key: Vec<u8>,
    now_ns: u64,
    certificate: Vec<u8>,
    uncovered_certificate: Vec<u8>,
}

#[cfg(feature = "prove")]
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

#[cfg(feature = "prove")]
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

fn pinned_error(request: &PinnedProofRequest<'_>) -> String {
    match verify_pinned_proof(request) {
        Ok(_) => panic!("tampered pinned proof verified"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn pinned_proof_checks_against_build_time_constant() {
    assert_eq!(pinned_attestation_key().len(), ATTESTATION_KEY_LEN);
    assert_eq!(pinned_attestation_key(), &PINNED_ATTESTATION_KEY);
    assert_eq!(mainnet_attestation_key(), &MAINNET_ATTESTATION_KEY);

    let vector = PinnedVector::for_canister(Principal::from_slice(&[0x0a, 0x0b]));
    verify_output(&vector.committed, &vector.signatures, &vector.public_keys).unwrap();

    if pinned_attestation_key() != vector.attestation_key.as_slice() {
        assert_eq!(
            pinned_error(&vector.pinned_request()),
            "public_keys attestation did not verify"
        );
        assert!(
            verify_keys(
                &vector.vk,
                &vector.signing_nonce,
                &vector.canister_id,
                &vector.public_keys,
                &vector.attestation,
            )
            .is_err()
        );
        return;
    }

    let verified = verify_pinned_proof(&vector.pinned_request()).unwrap();
    assert_eq!(verified.committed(), vector.committed.as_slice());
    assert_eq!(verified.signatures(), &vector.signatures);
    assert_eq!(verified.public_keys(), &vector.public_keys);
    assert_eq!(verified.attestation(), vector.attestation.as_slice());

    verify_keys(
        &vector.vk,
        &vector.signing_nonce,
        &vector.canister_id,
        &vector.public_keys,
        &vector.attestation,
    )
    .unwrap();

    let mut bad_stdout = vector.clone();
    bad_stdout.committed[0] ^= 1;
    assert_eq!(
        pinned_error(&bad_stdout.pinned_request()),
        "ecdsa-secp256k1 signature did not verify"
    );

    let mut bad_attestation = vector.clone();
    bad_attestation.attestation[10] ^= 1;
    assert_eq!(
        pinned_error(&bad_attestation.pinned_request()),
        "public_keys attestation did not verify"
    );
}

#[cfg(feature = "prove")]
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

#[cfg(feature = "prove")]
#[test]
fn check_guest_validates_valid_and_rejects_invalid_modules() {
    // Minimal valid WASI command module: () -> () exported as `_start`, 1-page exported `memory`.
    let valid_wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type 0: () -> ()
        0x03, 0x02, 0x01, 0x00, // func 0: type 0
        0x05, 0x03, 0x01, 0x00, 0x01, // memory 0: min 1 page
        0x07, 0x13, 0x02, // 2 exports
        0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // export "memory"
        0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // export "_start"
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: func 0 = end
    ];
    let info = teevm_wasi_p3::check_guest(valid_wasm).expect("valid guest");
    assert_eq!(info.vk, Vk::new(teevm_core::module_hash(valid_wasm)));
    assert_eq!(info.decompressed_bytes, valid_wasm.len());
    assert!(info.transformed_bytes > valid_wasm.len());
    assert_eq!(info.initial_pages, 1);

    let err = teevm_wasi_p3::check_guest(b"not wasm").unwrap_err().to_string();
    assert!(err.contains("invalid Wasm magic"), "{err}");
}
