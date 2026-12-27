use crate::types::SignatureScheme;

/// Rejected client argument.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArgumentError {
    /// A byte field had the wrong length.
    #[error("{field} must be {expected} bytes, got {got}")]
    Length {
        /// Field name used in the error text.
        field: &'static str,
        /// Required length in bytes.
        expected: usize,
        /// Length that was supplied.
        got: usize,
    },
    /// A hex identifier was not 64 hex characters.
    #[error("{field} must be 32 bytes or 64 hex characters")]
    Hex {
        /// Field name used in the error text.
        field: &'static str,
    },
    /// Uncompressed Wasm exceeded `MAX_WASM_BYTES`.
    #[error("decompressed Wasm exceeds {limit} bytes")]
    WasmTooLarge {
        /// Limit in bytes.
        limit: usize,
    },
    /// Signed deploy version was below 1.
    #[error("version must be at least 1, got {version}")]
    VersionTooLow {
        /// Version that was supplied.
        version: u32,
    },
    /// A first deploy included `previous_hash`.
    #[error("previous wasm hash is not allowed on the first deploy")]
    PreviousHashOnFirstDeploy,
    /// A replacement omitted `previous_hash`.
    #[error("previous wasm hash is required to replace a deployed module")]
    PreviousHashRequired,
    /// The stored module is frozen at version `u32::MAX`.
    #[error("updatable module is frozen")]
    Frozen,
    /// Signed deploy version was lower than the stored version.
    #[error("version must not be lower than {current}, got {version}")]
    VersionLower {
        /// Version stored at this VK.
        current: u32,
        /// Version that was supplied.
        version: u32,
    },
    /// Replacement scheme did not match the stored scheme.
    #[error("signature scheme does not match the stored scheme")]
    SchemeMismatch,
    /// Replacement public key did not match the stored key.
    #[error("public key does not match the stored key")]
    PublicKeyMismatch,
    /// An immutable deploy targeted a stored updatable module.
    #[error("signed is required for an updatable module")]
    SignedRequired,
    /// A signed deploy targeted a stored immutable module.
    #[error("signed is not allowed for an immutable module")]
    SignedForbidden,
    /// Developer signature did not verify over [`crate::signed_message`].
    #[error("signature did not verify")]
    DeploySignature,
    /// Developer public key did not decode for `scheme`.
    #[error("{scheme} public key does not decode")]
    PublicKey {
        /// Scheme whose key failed to decode.
        scheme: SignatureScheme,
    },
    /// Developer secret key did not decode for `scheme`.
    #[error("{scheme} secret key does not decode")]
    SecretKey {
        /// Scheme whose key failed to decode.
        scheme: SignatureScheme,
    },
    /// `public_keys` or `run` was called with an empty scheme set.
    #[error("schemes must not be empty")]
    EmptySchemes,
    /// ECDSA `run` omitted `expected_stdout`.
    #[error("ecdsa-secp256k1 requires expected stdout")]
    EcdsaRequired,
    /// ECDSA `expected_stdout` was not 32 bytes.
    #[error("ecdsa-secp256k1 requires a 32-byte digest, got {got}")]
    EcdsaLength {
        /// Length that was supplied.
        got: usize,
    },
    /// ECDSA `expected_stdout` was the secp256k1 scalar 0.
    #[error("ecdsa-secp256k1 rejects a zero digest")]
    EcdsaZero,
    /// `expected_stdout` exceeded `STDOUT_LIMIT`.
    #[error("expected stdout must be at most {limit} bytes, got {got}")]
    StdoutTooLarge {
        /// Length that was supplied.
        got: usize,
        /// Limit in bytes.
        limit: usize,
    },
    /// Remote signer key identifier exceeded `SIGNER_MAX_IDENTIFIER_LEN`.
    #[error("identifier must be at most {limit} bytes, got {got}")]
    IdentifierTooLarge {
        /// Length that was supplied.
        got: usize,
        /// Limit in bytes.
        limit: usize,
    },
    /// `claim_deposits` was called with no transaction hashes.
    #[error("at least one transaction hash is required")]
    EmptyTxHashes,
    /// A transaction hash was not `0x` followed by 64 hex characters.
    #[error("transaction hash must be 0x followed by 64 hex characters")]
    InvalidTxHash,
    /// `claim_deposits` was called with more than `MAX_CLAIM_TRANSACTIONS` distinct hashes.
    #[error("a claim may name at most {limit} distinct transactions, got {got}")]
    TooManyTxHashes {
        /// Number of distinct hashes supplied.
        got: usize,
        /// Maximum distinct hashes allowed.
        limit: usize,
    },
    /// A paid method was called as the anonymous principal.
    #[error("anonymous principal cannot call a paid method")]
    Anonymous,
    /// Gzip encoding of the Wasm failed.
    #[error("gzip encode failed")]
    Gzip,
    /// Input started with the gzip magic header but did not decompress cleanly.
    #[error("invalid gzipped Wasm")]
    InvalidGzip,
    /// XZ encoding of the Wasm failed.
    #[error("xz encode failed")]
    Xz,
    /// Input started with the XZ magic header but did not decompress cleanly.
    #[error("invalid xz-compressed Wasm")]
    InvalidXz,
    /// Decompressed module did not start with the `\0asm` Wasm magic header.
    #[error("invalid Wasm magic header")]
    InvalidWasmMagic,
    /// `RootKey::from_der` received the wrong length.
    #[error("IC root key must be {expected} bytes, got {got}")]
    RootKeyLength {
        /// Required length in bytes.
        expected: usize,
        /// Length that was supplied.
        got: usize,
    },
}

/// Offline check that failed after a reply arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerificationFailure {
    /// IC certificate did not verify, or a delegation range check failed.
    #[error("IC certificate did not verify")]
    Certificate,
    /// Certified data did not bind the attestation public key.
    #[error("certified data does not bind the attestation key")]
    AttestationBinding,
    /// `public_keys` attestation did not verify, or the key set did not match.
    #[error("public_keys attestation did not verify")]
    Attestation,
    /// A stdout signature was missing, extra, or did not verify.
    #[error("{scheme} signature did not verify")]
    Signature {
        /// Scheme whose signature failed.
        scheme: SignatureScheme,
    },
    /// A returned public key failed length or decoding validation.
    #[error("{scheme} public key did not decode")]
    PublicKey {
        /// Scheme whose public key failed.
        scheme: SignatureScheme,
    },
    /// An attested scheme needs a crate feature this build does not enable.
    #[error("{scheme} verification is not enabled in this build")]
    UnsupportedScheme {
        /// Scheme this build cannot verify.
        scheme: SignatureScheme,
    },
    /// `run` stdout did not equal the supplied `expected_stdout`.
    #[error("stdout did not match the expected bytes")]
    Stdout,
    /// `deploy` returned a VK that did not match `BuiltDeploy::vk`.
    #[error("deployed vk did not match the request")]
    DeployVk,
}

/// HPKE seal failure.
#[cfg(feature = "prove")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// `encryption_key` was not a 1665-byte MLKEM1024-P384 public key.
    #[error("encryption key is not an MLKEM1024-P384 public key")]
    EncryptionKey,
    /// HPKE seal failed after the key decoded.
    #[error("HPKE seal failed")]
    Failed,
}

/// Failure from a client call or an offline check.
///
/// Without the `prove` feature only [`Self::Argument`] and [`Self::Verification`] exist.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    /// Local argument check failed.
    #[error(transparent)]
    Argument(#[from] ArgumentError),
    /// Transport or URL failure. The string is the transport message.
    #[cfg(feature = "prove")]
    #[error("transport: {0}")]
    Transport(String),
    /// Candid encode or decode failed.
    #[cfg(feature = "prove")]
    #[error("candid decode failed")]
    Decode,
    /// teeVM canister returned an error.
    #[cfg(feature = "prove")]
    #[error("teevm: {0}")]
    Canister(#[from] crate::types::Error),
    /// `prepare` returned an error.
    ///
    /// When the canister includes an encryption key, it is in
    /// [`crate::PrepareError::encryption_key`].
    #[cfg(feature = "prove")]
    #[error("prepare: {0:?}")]
    Prepare(crate::types::PrepareError),
    /// Ledger canister returned an error.
    #[cfg(feature = "prove")]
    #[error("ledger: {0}")]
    Ledger(#[from] crate::types::LedgerError),
    /// [`crate::seal`] failed.
    #[cfg(feature = "prove")]
    #[error(transparent)]
    Seal(#[from] SealError),
    /// An offline check failed.
    #[error(transparent)]
    Verification(#[from] VerificationFailure),
    /// Ledger balance or credited amount did not fit in its integer range.
    #[cfg(feature = "prove")]
    #[error("balance does not fit in i64")]
    BalanceRange,
}

#[cfg(feature = "prove")]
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

#[cfg(feature = "prove")]
impl std::fmt::Display for crate::types::LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized(text)
            | Self::InvalidArgument(text)
            | Self::NotAccepted(text)
            | Self::PaymentFailed(text) => f.write_str(text),
            Self::NoAccount => f.write_str("no account"),
            Self::NothingToClaim => f.write_str("nothing to claim"),
            Self::PurchaseTooSmall(amount) => write!(f, "purchase too small ({} microcents)", amount.0),
        }
    }
}

#[cfg(feature = "prove")]
impl std::error::Error for crate::types::Error {}
#[cfg(feature = "prove")]
impl std::error::Error for crate::types::LedgerError {}
