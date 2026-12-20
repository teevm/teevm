use std::fmt;

pub use fn_dsa::{CryptoRng as FnDsaCryptoRng, RngCore as FnDsaRngCore, RngError as FnDsaRngError};
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use zeroize::Zeroizing;

use crate::error::ArgumentError;
use crate::ids::Vk;
use crate::signature::{signed_message, updatable_vk, verify_deploy};
use crate::types::SignatureScheme;

/// Secret-key length in bytes for Falcon-1024 (`fn-dsa-1024-v0-4-0`).
pub const FALCON_SECRET_KEY_LEN: usize = sign_key_size(FN_DSA_LOGN_1024);
const FALCON_PUBLIC_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);
const FALCON_SIGNATURE_LEN: usize = signature_size(FN_DSA_LOGN_1024);

/// Generated Falcon-1024 developer key pair. Secret key bytes are zeroized on drop.
pub struct FalconKeyPair {
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
    vk: Vk,
}

impl fmt::Debug for FalconKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FalconKeyPair")
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"<redacted>")
            .field("vk", &self.vk)
            .finish()
    }
}

impl FalconKeyPair {
    /// Encoded Falcon-1024 verifying key (1793 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Encoded Falcon-1024 signing key (2369 bytes).
    pub fn secret_key(&self) -> &[u8] {
        &self.secret_key
    }

    /// Updatable module VK: `BLAKE3("fn-dsa-1024-v0-4-0" || public_key)`.
    pub fn vk(&self) -> Vk {
        self.vk
    }
}

/// Generates a Falcon-1024 (`fn-dsa-1024-v0-4-0`) developer key pair from `rng`.
pub fn generate_falcon_keypair<R: FnDsaCryptoRng + FnDsaRngCore>(rng: &mut R) -> FalconKeyPair {
    let mut generator = Box::new(KeyPairGenerator1024::default());
    let mut secret_key = Zeroizing::new(vec![0u8; FALCON_SECRET_KEY_LEN]);
    let mut public_key = vec![0u8; FALCON_PUBLIC_KEY_LEN];
    generator.keygen(FN_DSA_LOGN_1024, rng, &mut secret_key, &mut public_key);
    let vk = Vk::new(updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &public_key));
    FalconKeyPair {
        public_key,
        secret_key,
        vk,
    }
}

/// Derives the encoded Falcon-1024 verifying key (1793 bytes) from an encoded signing key.
pub fn falcon_public_key_from_secret(secret_key: &[u8]) -> Result<Vec<u8>, ArgumentError> {
    let key = Box::new(SigningKey1024::decode(secret_key).ok_or(ArgumentError::SecretKey {
        scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
    })?);
    let mut public_key = vec![0u8; FALCON_PUBLIC_KEY_LEN];
    key.to_verifying_key(&mut public_key);
    Ok(public_key)
}

/// Signs an updatable deploy message with Falcon-1024 under `DOMAIN_NONE` and `HASH_ID_RAW`.
///
/// The message is [`signed_message`] for `(version, code_hash, previous_hash)`.
/// Verifies the generated signature against the signing key's verifying key before returning.
pub fn sign_deploy_falcon<R: FnDsaCryptoRng + FnDsaRngCore>(
    secret_key: &[u8],
    version: u32,
    code_hash: &[u8; 32],
    previous_hash: Option<&[u8; 32]>,
    rng: &mut R,
) -> Result<Vec<u8>, ArgumentError> {
    if version < 1 {
        return Err(ArgumentError::VersionTooLow { version });
    }
    let mut key = Box::new(SigningKey1024::decode(secret_key).ok_or(ArgumentError::SecretKey {
        scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
    })?);
    let message = signed_message(version, code_hash, previous_hash);
    let mut signature = vec![0u8; FALCON_SIGNATURE_LEN];
    key.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, &message, &mut signature)
        .ok_or(ArgumentError::DeploySignature)?;
    let mut public_key = vec![0u8; FALCON_PUBLIC_KEY_LEN];
    key.to_verifying_key(&mut public_key);
    if !verify_deploy(SignatureScheme::Fn_Dsa_1024_V0_4_0, &public_key, &message, &signature) {
        return Err(ArgumentError::DeploySignature);
    }
    Ok(signature)
}
