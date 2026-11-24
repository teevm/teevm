//! Candid types of the canister interface.

use candid::{CandidType, Deserialize};
use serde_bytes::ByteBuf;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitArgs {
    /// vetKD master key name: `key_1` in production, `test_key_1` for testing.
    pub vetkd_key_name: String,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureAlgorithm {
    EcdsaSecp256k1,
    SchnorrBip340Secp256k1,
    Ed25519,
    Falcon1024,
}

impl SignatureAlgorithm {
    pub const ALL: [SignatureAlgorithm; 4] = [
        SignatureAlgorithm::EcdsaSecp256k1,
        SignatureAlgorithm::SchnorrBip340Secp256k1,
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::Falcon1024,
    ];

    /// The `<signing_algo>` segment of the key derivation path `v0/<wasm_hash>/<signing_algo>`.
    pub fn path_segment(self) -> &'static str {
        match self {
            SignatureAlgorithm::EcdsaSecp256k1 => "ecdsa-secp256k1",
            SignatureAlgorithm::SchnorrBip340Secp256k1 => "bip340-secp256k1",
            SignatureAlgorithm::Ed25519 => "ed25519",
            SignatureAlgorithm::Falcon1024 => "falcon-1024",
        }
    }
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct DeployRequest {
    /// A WASI preview 1 command module.
    pub wasm_module: ByteBuf,
}

/// One signature algorithm's public key for a deployed module.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub algorithm: SignatureAlgorithm,
    pub public_key: ByteBuf,
}

/// The module VK and a public key for every supported signature algorithm.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeployResponse {
    /// BLAKE3 of the Wasm bytes.
    pub vk: ByteBuf,
    /// Public keys in [`SignatureAlgorithm::ALL`] order.
    pub public_keys: Vec<PublicKey>,
}

pub type DeployResult = Result<DeployResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct PublicKeyRequest {
    pub vk: ByteBuf,
    pub algorithm: SignatureAlgorithm,
}

pub type PublicKeyResult = Result<ByteBuf, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct PrepareRequest {
    pub vk: ByteBuf,
    pub nonce: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareResponse {
    /// HPKE (X25519, HKDF-SHA256, ChaCha20-Poly1305) public key for the private input.
    pub encryption_key: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareError {
    pub error: Error,
    /// Still set when the only problem is that the module is not deployed yet.
    pub encryption_key: Option<ByteBuf>,
}

pub type PrepareResult = Result<PrepareResponse, PrepareError>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct RunRequest {
    pub vk: ByteBuf,
    pub nonce: ByteBuf,
    /// Private input sealed to the key `prepare` returns for the same `vk` and `nonce`.
    pub encrypted_input: ByteBuf,
    /// Hex-encoded; passed to the guest as its only argument and must equal its stdout.
    pub public_input: Option<String>,
    pub algorithm: SignatureAlgorithm,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunResponse {
    /// The guest's stdout.
    pub committed: ByteBuf,
    pub signature: ByteBuf,
}

pub type RunResult = Result<RunResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidArgument(String),
    InvalidModule(String),
    ModuleNotFound,
    /// The canister decryption key is still being fetched; retry shortly.
    NotReady,
    KeyDerivationFailed(String),
    DecryptionFailed,
    GuestFailed(String),
    OutputTooLarge,
    PublicInputMismatch,
}
