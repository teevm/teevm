use crate::types::SignatureScheme;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArgumentError {
    #[error("{field} must be {expected} bytes, got {got}")]
    Length {
        field: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("decompressed Wasm exceeds {limit} bytes")]
    WasmTooLarge { limit: usize },
    #[error("version must be at least 1, got {version}")]
    VersionTooLow { version: u32 },
    #[error("previous wasm hash is not allowed on the first deploy")]
    PreviousHashOnFirstDeploy,
    #[error("previous wasm hash is required to replace a deployed module")]
    PreviousHashRequired,
    #[error("updatable module is frozen")]
    Frozen,
    #[error("version must not be lower than {current}, got {version}")]
    VersionLower { current: u32, version: u32 },
    #[error("signature scheme does not match the stored scheme")]
    SchemeMismatch,
    #[error("public key does not match the stored key")]
    PublicKeyMismatch,
    #[error("signed is required for an updatable module")]
    SignedRequired,
    #[error("signed is not allowed for an immutable module")]
    SignedForbidden,
    #[error("signature did not verify")]
    DeploySignature,
    #[error("{scheme} public key does not decode")]
    PublicKey { scheme: SignatureScheme },
    #[error("schemes must not be empty")]
    EmptySchemes,
    #[error("ecdsa-secp256k1 requires a 32-byte digest, got {got}")]
    EcdsaLength { got: usize },
    #[error("ecdsa-secp256k1 rejects a zero digest")]
    EcdsaZero,
    #[error("expected stdout must be at most {limit} bytes, got {got}")]
    StdoutTooLarge { got: usize, limit: usize },
    #[error("anonymous principal cannot call a paid method")]
    Anonymous,
    #[error("gzip encode failed")]
    Gzip,
    #[error("IC root key must be {expected} bytes, got {got}")]
    RootKeyLength { expected: usize, got: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerificationFailure {
    #[error("IC certificate did not verify")]
    Certificate,
    #[error("certified data does not bind the attestation key")]
    AttestationBinding,
    #[error("public_keys attestation did not verify")]
    Attestation,
    #[error("{scheme} signature did not verify")]
    Signature { scheme: SignatureScheme },
    #[error("stdout did not match the expected bytes")]
    Stdout,
    #[error("deployed vk did not match the request")]
    DeployVk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    #[error("encryption key is not an MLKEM1024-P384 public key")]
    EncryptionKey,
    #[error("HPKE seal failed")]
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    #[error(transparent)]
    Argument(#[from] ArgumentError),
    #[error("transport: {0}")]
    Transport(String),
    #[error("candid decode failed")]
    Decode,
    #[error("teevm: {0}")]
    Canister(#[from] crate::types::Error),
    #[error("prepare: {0:?}")]
    Prepare(crate::types::PrepareError),
    #[error("ledger: {0}")]
    Ledger(#[from] crate::types::LedgerError),
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error(transparent)]
    Verification(#[from] VerificationFailure),
    #[error("balance does not fit in i64")]
    BalanceRange,
}

impl std::fmt::Display for crate::types::Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(text)
            | Self::InvalidModule(text)
            | Self::KeyDerivationFailed(text)
            | Self::GuestFailed(text)
            | Self::InvalidOutput(text)
            | Self::Unauthorized(text)
            | Self::BillingFailed(text) => f.write_str(text),
            Self::ModuleNotFound => f.write_str("module not found"),
            Self::NotReady => f.write_str("not ready"),
            Self::DecryptionFailed => f.write_str("decryption failed"),
            Self::OutputTooLarge => f.write_str("output too large"),
            Self::NoCreditAccount => f.write_str("no credit account"),
        }
    }
}

impl std::fmt::Display for crate::types::LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized(text)
            | Self::InvalidArgument(text)
            | Self::NotAccepted(text)
            | Self::PaymentFailed(text) => f.write_str(text),
            Self::NoAccount => f.write_str("no account"),
            Self::NothingToClaim => f.write_str("nothing to claim"),
            Self::PurchaseTooSmall(_) => f.write_str("purchase too small"),
        }
    }
}

impl std::error::Error for crate::types::Error {}
impl std::error::Error for crate::types::LedgerError {}
