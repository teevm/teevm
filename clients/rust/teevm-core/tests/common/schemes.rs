#![allow(dead_code)]

use fn_dsa::{
    DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use rand_chacha_03::ChaCha20Rng;
use rand_chacha_03::rand_core::SeedableRng as _;
use sha2::{Digest as _, Sha256};
use teevm_core::SignatureScheme;

/// Stdout signatures over [`committed`], made once with `ed25519-dalek` and `k256` so builds
/// without those crates can check them. ECDSA and Schnorr use the secret scalar `[0x22; 32]`,
/// Schnorr with 32 zero bytes of aux randomness. Ed25519 uses the seed `[0x42; 32]`.
const ECDSA_PUBLIC_KEY: &str = "02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27";
const ECDSA_SIGNATURE: &str = "dc50f76c3942dd8691f298bd5957d9594fdaed00f1b19963df4362fe85086b941d6715c83cee1efe8d3c74272f2190e6d735c8f007b745cc5a3c945931bccadb";
const SCHNORR_PUBLIC_KEY: &str = "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27";
const SCHNORR_SIGNATURE: &str = "be7b62c01ece82d5194791d880344195d38c4d5f68b451e5d14674c2705af7d48743fce583bd0b1d5fde7d1da389ed565efcb2932b1d7acfe2a78eb3b06aef9a";
const ED25519_PUBLIC_KEY: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
const ED25519_SIGNATURE: &str = "e2b69a11afbd0683efb10954af21e0630dbb3e2875f102ac984f765a7daa6d84ed653904a2a55e3cb45fc673536183c7d72c9c93d1e04d8a3f5815236afe2600";

pub fn falcon_pair(seed: u8) -> (Vec<u8>, Vec<u8>) {
    let mut secret = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
    let mut public = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, &mut rng, &mut secret, &mut public);
    (secret, public)
}

pub fn falcon_sign(secret: &[u8], domain: &DomainContext<'_>, message: &[u8]) -> Vec<u8> {
    let mut key = SigningKey1024::decode(secret).unwrap();
    let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
    let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
    key.sign(&mut rng, domain, &HASH_ID_RAW, message, &mut signature)
        .unwrap();
    signature
}

pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// SHA-256 of `guest stdout`, a 32-byte message every scheme can sign.
pub fn committed() -> Vec<u8> {
    Sha256::digest(b"guest stdout").to_vec()
}

/// Public key and stdout signature over [`committed`] for `scheme`.
pub fn stdout_signature(scheme: SignatureScheme) -> (Vec<u8>, Vec<u8>) {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => (hex(ECDSA_PUBLIC_KEY), hex(ECDSA_SIGNATURE)),
        SignatureScheme::Schnorr_Secp256k1 => (hex(SCHNORR_PUBLIC_KEY), hex(SCHNORR_SIGNATURE)),
        SignatureScheme::Ed25519 => (hex(ED25519_PUBLIC_KEY), hex(ED25519_SIGNATURE)),
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => {
            let (secret, public) = falcon_pair(3);
            (public, falcon_sign(&secret, &fn_dsa::DOMAIN_NONE, &committed()))
        }
    }
}
