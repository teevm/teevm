use candid::Principal;
use ed25519_dalek::{Signer as _, SigningKey};
use k256::ecdsa::{Signature, SigningKey as SecpSigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize;

#[derive(Clone)]
pub enum Identity {
    Anonymous,
    Ed25519(SigningKey),
    Secp256k1(SecpSigningKey),
}

impl Identity {
    pub fn anonymous() -> Self {
        Self::Anonymous
    }

    pub fn ed25519(mut seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self::Ed25519(key)
    }

    pub fn secp256k1(mut secret: [u8; 32]) -> Result<Self, String> {
        let key = SecpSigningKey::from_slice(&secret);
        secret.zeroize();
        key.map(Self::Secp256k1)
            .map_err(|_| "secp256k1 private key is invalid".to_string())
    }

    pub fn sender(&self) -> Principal {
        match self {
            Self::Anonymous => Principal::anonymous(),
            Self::Ed25519(_) | Self::Secp256k1(_) => {
                Principal::self_authenticating(self.public_key_der().expect("key"))
            }
        }
    }

    pub fn public_key_der(&self) -> Option<Vec<u8>> {
        match self {
            Self::Anonymous => None,
            Self::Ed25519(key) => Some(ed25519_der(key.verifying_key().as_bytes())),
            Self::Secp256k1(key) => Some(secp256k1_der(key)),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Option<Vec<u8>>, String> {
        match self {
            Self::Anonymous => Ok(None),
            Self::Ed25519(key) => Ok(Some(key.sign(message).to_bytes().to_vec())),
            Self::Secp256k1(key) => {
                let digest = Sha256::digest(message);
                let signature: Signature = key
                    .sign_prehash(&digest)
                    .map_err(|_| "secp256k1 signature failed".to_string())?;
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
