use std::collections::BTreeMap;

use teevm_core::SignatureScheme;

wit_bindgen::generate!({
    path: "wit-verify",
    world: "verifier",
});

use exports::teevm::verify::verify::Guest;
use teevm::verify::types;

export!(Verifier);

/// Verify-only component guest implementation.
pub struct Verifier;

impl Guest for Verifier {
    fn verify_attestation_key(request: types::VerifyAttestationRequest) -> Result<Vec<u8>, String> {
        crate::verify_attestation(
            &request.public_key,
            &request.certificate,
            &request.canister_id,
            &request.root_key,
            request.now_ns,
        )
        .map_err(|error| error.to_string())
    }

    fn verify_public_keys(request: types::VerifyPublicKeysRequest) -> Result<(), String> {
        crate::verify_keys(
            &request.attestation_key,
            &request.vk,
            &request.signing_nonce,
            &request.canister_id,
            &scheme_map(&request.keys)?,
            &request.attestation,
        )
        .map_err(|error| error.to_string())
    }

    fn verify_run(request: types::VerifyRunRequest) -> Result<(), String> {
        crate::verify_output(
            &request.committed,
            &scheme_map(&request.signatures)?,
            &scheme_map(&request.public_keys)?,
        )
        .map_err(|error| error.to_string())
    }

    fn verify_proof(request: types::VerifyProofRequest) -> Result<(), String> {
        crate::verify_proof(&crate::ProofRequest {
            attestation_key: &request.attestation_key,
            certificate: &request.certificate,
            canister_id: &request.canister_id,
            root_key: &request.root_key,
            now_ns: request.now_ns,
            vk: &request.vk,
            signing_nonce: &request.signing_nonce,
            public_keys: &scheme_map(&request.public_keys)?,
            attestation: &request.attestation,
            committed: &request.committed,
            signatures: &scheme_map(&request.signatures)?,
        })
        .map(drop)
        .map_err(|error| error.to_string())
    }
}

fn scheme_map(items: &[types::SchemeBytes]) -> Result<BTreeMap<SignatureScheme, Vec<u8>>, String> {
    let mut map = BTreeMap::new();
    for item in items {
        let scheme = match item.scheme {
            types::SignatureScheme::EcdsaSecp256k1 => SignatureScheme::Ecdsa_Secp256k1,
            types::SignatureScheme::SchnorrSecp256k1 => SignatureScheme::Schnorr_Secp256k1,
            types::SignatureScheme::Ed25519 => SignatureScheme::Ed25519,
            types::SignatureScheme::FnDsa1024V040 => SignatureScheme::Fn_Dsa_1024_V0_4_0,
        };
        if map.insert(scheme, item.bytes.clone()).is_some() {
            return Err("duplicate scheme".to_string());
        }
    }
    Ok(map)
}
