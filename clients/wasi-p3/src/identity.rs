use candid::Principal;
use ed25519_dalek::{Signer as _, SigningKey};
use k256::ecdsa::{Signature, SigningKey as SecpSigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize;

/// Caller identity for IC HTTP request signing.
#[derive(Clone)]
pub enum Identity {
    /// Unsigned requests. The sender is the anonymous principal.
    Anonymous,
    /// Ed25519 seed.
    Ed25519(SigningKey),
    /// secp256k1 secret key.
    Secp256k1(SecpSigningKey),
}

/// Identity construction error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityError {
    message: String,
}

impl IdentityError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for IdentityError {}

impl Identity {
    /// Anonymous identity.
    pub fn anonymous() -> Self {
        Self::Anonymous
    }

    /// Ed25519 identity from a 32-byte seed.
    pub fn ed25519(mut seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self::Ed25519(key)
    }

    /// secp256k1 identity from a 32-byte secret.
    pub fn secp256k1(mut secret: [u8; 32]) -> Result<Self, IdentityError> {
        let key = SecpSigningKey::from_slice(&secret);
        secret.zeroize();
        key.map(Self::Secp256k1)
            .map_err(|_| IdentityError::new("secp256k1 private key is invalid"))
    }

    /// Principal that authenticates this identity.
    pub fn sender(&self) -> Principal {
        match self {
            Self::Anonymous => Principal::anonymous(),
            Self::Ed25519(_) | Self::Secp256k1(_) => {
                Principal::self_authenticating(self.public_key_der().expect("key"))
            }
        }
    }

    /// DER public key, or `None` for the anonymous identity.
    pub fn public_key_der(&self) -> Option<Vec<u8>> {
        match self {
            Self::Anonymous => None,
            Self::Ed25519(key) => Some(ed25519_der(key.verifying_key().as_bytes())),
            Self::Secp256k1(key) => Some(secp256k1_der(key)),
        }
    }

    /// Signs `message`. Anonymous identities return `None`.
    pub fn sign(&self, message: &[u8]) -> Result<Option<Vec<u8>>, IdentityError> {
        match self {
            Self::Anonymous => Ok(None),
            Self::Ed25519(key) => Ok(Some(key.sign(message).to_bytes().to_vec())),
            Self::Secp256k1(key) => {
                let digest = Sha256::digest(message);
                let signature: Signature = key
                    .sign_prehash(&digest)
                    .map_err(|_| IdentityError::new("secp256k1 signature failed"))?;
                Ok(Some(signature.to_bytes().to_vec()))
            }
        }
    }
}

fn ed25519_der(public_key: &[u8; 32]) -> Vec<u8> {
    let mut der = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00".to_vec();
    der.extend_from_slice(public_key);
    der
}

fn secp256k1_der(key: &SecpSigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_sec1_point(false);
    let mut der =
        b"\x30\x56\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a\x03\x42\x00".to_vec();
    der.extend_from_slice(point.as_bytes());
    der
}
