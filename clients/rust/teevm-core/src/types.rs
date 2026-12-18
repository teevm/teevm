use std::fmt;

use candid::{CandidType, Int, Nat};
use serde::Deserialize;
use serde_bytes::ByteBuf;

/// Signature scheme labels are the Candid variant names.
///
/// Ordered by [`SignatureScheme::id`] in ascending UTF-8 byte order, so maps, sets, and the
/// `public_keys` attestation share one canonical order.
#[allow(non_camel_case_types)]
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureScheme {
    /// Raw 32-byte prehash. No extra SHA-256. Verifiers check a digest they computed.
    Ecdsa_Secp256k1,
    /// BIP-340.
    Schnorr_Secp256k1,
    Ed25519,
    /// fn-dsa 0.4.0, degree 1024. Run stdout and signed deploys use `fn_dsa::DOMAIN_NONE`.
    /// `public_keys` attestations use `teevm/v0/public-keys`.
    Fn_Dsa_1024_V0_4_0,
}

impl std::cmp::Ord for SignatureScheme {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.id().cmp(other.id())
    }
}

impl std::cmp::PartialOrd for SignatureScheme {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl SignatureScheme {
    pub const ALL: [SignatureScheme; 4] = [
        SignatureScheme::Ecdsa_Secp256k1,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ed25519,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
    ];

    /// Official scheme string. Replacing `_` with `-` and lowercasing the variant name.
    ///
    /// The string is mixed into signing-key derivation and into `public_keys` attestations.
    pub const fn id(self) -> &'static str {
        match self {
            SignatureScheme::Ecdsa_Secp256k1 => "ecdsa-secp256k1",
            SignatureScheme::Schnorr_Secp256k1 => "schnorr-secp256k1",
            SignatureScheme::Ed25519 => "ed25519",
            SignatureScheme::Fn_Dsa_1024_V0_4_0 => "fn-dsa-1024-v0-4-0",
        }
    }
}

/// Developer signature for an updatable module under one immutable `(signature_scheme, public_key)`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// At least 1 on the first deploy. On an update, not lower than the stored version.
    /// An equal version replaces the module. `u32::MAX` freezes it.
    pub version: u32,
    pub signature_scheme: SignatureScheme,
    pub public_key: ByteBuf,
    /// `None` on the first deploy. `Some` is BLAKE3 of the Wasm stored at this VK.
    pub previous_hash: Option<ByteBuf>,
    /// Signature of [`crate::signed_message`] under `signature_scheme`.
    /// `fn-dsa-1024-v0-4-0` uses `HASH_ID_RAW` and `fn_dsa::DOMAIN_NONE`.
    pub signature: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeployRequest {
    /// WASI preview 1 command module, raw or gzipped (magic `0x1f 0x8b`, at most 10 MiB decompressed).
    pub wasm_module: ByteBuf,
    /// 32-byte module identifier. BLAKE3 of the decompressed Wasm when immutable, or
    /// BLAKE3 of `scheme_id || public_key` when updatable.
    pub vk: ByteBuf,
    /// `None` deploys an immutable module. `Some` deploys or updates a developer-signed module.
    pub signed: Option<Signed>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeployResponse {
    pub vk: ByteBuf,
}

pub type DeployResult = Result<DeployResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ModuleMetadataRequest {
    pub vk: ByteBuf,
}

/// Uncertified query result. `Immutable` binds the VK to the Wasm hash. `Updatable` reports the
/// stored developer key. A null `previous_hash` means the signature covers the version and the
/// program hash. Version `u32::MAX` is frozen.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ModuleMetadata {
    Immutable,
    Updatable {
        version: u32,
        signature_scheme: SignatureScheme,
        public_key: ByteBuf,
        previous_hash: Option<ByteBuf>,
        signature: ByteBuf,
    },
}

pub type ModuleMetadataResult = Result<ModuleMetadata, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyRequest {
    pub vk: ByteBuf,
    /// 32-byte public label mixed into each scheme's signing-key derivation.
    /// It is not mixed into the stdout signature.
    pub signing_nonce: ByteBuf,
    pub schemes: std::collections::BTreeSet<SignatureScheme>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyResponse {
    /// Requested keys, ordered by ascending UTF-8 byte order of [`SignatureScheme::id`].
    pub keys: std::collections::BTreeMap<SignatureScheme, ByteBuf>,
    /// 1280-byte Falcon-1024 signature over the canonical `(vk, signing_nonce, canister_id, keys)`
    /// encoding. Context `teevm/v0/public-keys`, `HASH_ID_RAW`.
    pub attestation: ByteBuf,
}

pub type PublicKeyResult = Result<PublicKeyResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AttestationKeyResponse {
    /// 1793-byte Falcon-1024 verifying key.
    pub public_key: ByteBuf,
    /// CBOR IC state-tree certificate. `/canister/<canister_id>/certified_data` is
    /// `SHA-256("teevm/v0/certified-attestation-key" || public_key)`.
    pub certificate: ByteBuf,
}

pub type AttestationKeyResult = Result<AttestationKeyResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareRequest {
    pub vk: ByteBuf,
    pub nonce: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareResponse {
    /// MLKEM1024-P384 HPKE public key, 1665 bytes.
    pub encryption_key: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareError {
    pub error: Error,
    /// Set when the only problem is that the module is not deployed yet.
    pub encryption_key: Option<ByteBuf>,
}

pub type PrepareResult = Result<PrepareResponse, PrepareError>;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunRequest {
    pub vk: ByteBuf,
    /// 32-byte prepare nonce. Selects the HPKE input key. Not a signing nonce.
    pub nonce: ByteBuf,
    /// Private input sealed to the `prepare` key for `(vk, nonce)` with the caller in HPKE `info`.
    pub encrypted_input: ByteBuf,
    pub schemes: std::collections::BTreeSet<SignatureScheme>,
    /// 32-byte public label mixed into signing-key derivation. Not part of the signed stdout.
    pub signing_nonce: ByteBuf,
    /// Expected stdout. Required when `schemes` includes [`SignatureScheme::Ecdsa_Secp256k1`].
    /// When present, the guest stdout must equal these bytes.
    pub committed: Option<ByteBuf>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunResponse {
    pub committed: ByteBuf,
    /// Signatures over `committed`, ordered by ascending UTF-8 byte order of [`SignatureScheme::id`].
    pub signatures: std::collections::BTreeMap<SignatureScheme, ByteBuf>,
}

pub type RunResult = Result<RunResponse, Error>;

/// What each paid method costs, in microcents ($10⁻⁸).
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    pub deploy_base: u64,
    pub deploy_per_byte: u64,
    pub prepare: u64,
    pub public_key: u64,
    pub run_base: u64,
    pub run_instruction_numerator: u64,
    pub run_instruction_denominator: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidArgument(String),
    InvalidModule(String),
    ModuleNotFound,
    NotReady,
    KeyDerivationFailed(String),
    DecryptionFailed,
    GuestFailed(String),
    OutputTooLarge,
    InvalidOutput(String),
    Unauthorized(String),
    NoCreditAccount,
    BillingFailed(String),
}

/// Ledger `balance_of` errors. Variant set matches the ledger so a reply decodes.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    Unauthorized(String),
    InvalidArgument(String),
    NoAccount,
    NotAccepted(String),
    PaymentFailed(String),
    NothingToClaim,
    PurchaseTooSmall(Nat),
}

pub type BalanceResult = Result<Int, LedgerError>;
