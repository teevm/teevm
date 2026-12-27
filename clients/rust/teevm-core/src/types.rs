use std::fmt;

#[cfg(feature = "prove")]
use candid::{CandidType, Int, Nat};
#[cfg(feature = "prove")]
use serde::Deserialize;
#[cfg(feature = "prove")]
use serde_bytes::ByteBuf;

/// Signature scheme labels are the Candid variant names.
///
/// Ordered by [`SignatureScheme::id`] in ascending UTF-8 byte order, so maps, sets, and the
/// `public_keys` attestation share one canonical order.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "prove", derive(CandidType, Deserialize))]
pub enum SignatureScheme {
    /// Raw 32-byte prehash. No extra SHA-256. Verifiers check a digest they computed.
    Ecdsa_Secp256k1,
    /// BIP-340.
    Schnorr_Secp256k1,
    /// Pure Ed25519 over the signed bytes.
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
    /// Every supported signature scheme.
    ///
    /// This array follows the enum declaration order. Maps, sets, and
    /// `public_keys` attestations sort by [`SignatureScheme::id`].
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

    /// Parses a scheme id. `falcon` is an alias for `fn-dsa-1024-v0-4-0`.
    pub fn parse(id: &str) -> Option<Self> {
        match id {
            "ecdsa-secp256k1" => Some(Self::Ecdsa_Secp256k1),
            "schnorr-secp256k1" => Some(Self::Schnorr_Secp256k1),
            "ed25519" => Some(Self::Ed25519),
            "fn-dsa-1024-v0-4-0" | "falcon" => Some(Self::Fn_Dsa_1024_V0_4_0),
            _ => None,
        }
    }

    /// Default scheme set for `run` and `public_keys`: Falcon-1024.
    pub fn default_set() -> std::collections::BTreeSet<Self> {
        std::collections::BTreeSet::from([Self::Fn_Dsa_1024_V0_4_0])
    }
}

/// Developer signature for an updatable module under one immutable `(signature_scheme, public_key)`.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// At least 1 on the first deploy. On an update, not lower than the stored version.
    /// An equal version replaces the module. `u32::MAX` freezes it.
    pub version: u32,
    /// Scheme of [`Self::public_key`] and [`Self::signature`].
    pub signature_scheme: SignatureScheme,
    /// Developer verifying key for [`Self::signature_scheme`].
    pub public_key: ByteBuf,
    /// `None` on the first deploy. `Some` is BLAKE3 of the Wasm stored at this VK.
    pub previous_hash: Option<ByteBuf>,
    /// Signature of [`crate::signed_message`] under `signature_scheme`.
    /// `fn-dsa-1024-v0-4-0` uses `HASH_ID_RAW` and `fn_dsa::DOMAIN_NONE`.
    pub signature: ByteBuf,
}

/// Candid argument of the teeVM `deploy` method.
#[cfg(feature = "prove")]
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

/// Candid success reply of the teeVM `deploy` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeployResponse {
    /// 32-byte VK stored for this deploy.
    pub vk: ByteBuf,
}

/// Candid result of the teeVM `deploy` method.
#[cfg(feature = "prove")]
pub type DeployResult = Result<DeployResponse, Error>;

/// Candid argument of the teeVM `module_metadata` query.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ModuleMetadataRequest {
    /// 32-byte VK to look up.
    pub vk: ByteBuf,
}

/// Uncertified query result. `Immutable` binds the VK to the Wasm hash. `Updatable` reports the
/// stored developer key. A null `previous_hash` means the signature covers the version and the
/// program hash. Version `u32::MAX` is frozen.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ModuleMetadata {
    /// The VK is BLAKE3 of the stored Wasm.
    Immutable,
    /// The VK is bound to one developer verifying key.
    Updatable {
        /// Stored version. `u32::MAX` means the module is frozen.
        version: u32,
        /// Scheme of `public_key` and `signature`.
        signature_scheme: SignatureScheme,
        /// Developer verifying key.
        public_key: ByteBuf,
        /// `None` on the first stored deploy. `Some` is BLAKE3 of the Wasm this signature replaced.
        previous_hash: Option<ByteBuf>,
        /// Developer signature over [`crate::signed_message`].
        signature: ByteBuf,
    },
}

/// Candid result of the teeVM `module_metadata` query.
#[cfg(feature = "prove")]
pub type ModuleMetadataResult = Result<ModuleMetadata, Error>;

/// Candid argument of the teeVM `public_keys` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyRequest {
    /// 32-byte module VK.
    pub vk: ByteBuf,
    /// 32-byte public label mixed into each scheme's signing-key derivation.
    /// It is not mixed into the stdout signature.
    pub signing_nonce: ByteBuf,
    /// Schemes to derive. The set must not be empty.
    pub schemes: std::collections::BTreeSet<SignatureScheme>,
}

/// Candid success reply of the teeVM `public_keys` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyResponse {
    /// Requested keys, ordered by ascending UTF-8 byte order of [`SignatureScheme::id`].
    pub keys: std::collections::BTreeMap<SignatureScheme, ByteBuf>,
    /// 1280-byte Falcon-1024 signature over the canonical `(vk, signing_nonce, canister_id, keys)`
    /// encoding. Context `teevm/v0/public-keys`, `HASH_ID_RAW`.
    pub attestation: ByteBuf,
}

/// Candid result of the teeVM `public_keys` method.
#[cfg(feature = "prove")]
pub type PublicKeyResult = Result<PublicKeyResponse, Error>;

/// Candid success reply of the teeVM `attestation_key` query.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AttestationKeyResponse {
    /// 1793-byte Falcon-1024 verifying key.
    pub public_key: ByteBuf,
    /// CBOR IC state-tree certificate. `/canister/<canister_id>/certified_data` is
    /// `SHA-256("teevm/v0/certified-attestation-key" || public_key)`.
    pub certificate: ByteBuf,
}

/// Candid result of the teeVM `attestation_key` query.
#[cfg(feature = "prove")]
pub type AttestationKeyResult = Result<AttestationKeyResponse, Error>;

/// Candid argument of the teeVM `prepare` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareRequest {
    /// 32-byte module VK.
    pub vk: ByteBuf,
    /// 32-byte prepare nonce.
    pub nonce: ByteBuf,
}

/// Candid success reply of the teeVM `prepare` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareResponse {
    /// MLKEM1024-P384 HPKE public key, 1665 bytes.
    pub encryption_key: ByteBuf,
}

/// Candid error reply of the teeVM `prepare` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareError {
    /// Canister error.
    pub error: Error,
    /// Set when the only problem is that the module is not deployed yet.
    pub encryption_key: Option<ByteBuf>,
}

/// Candid result of the teeVM `prepare` method.
#[cfg(feature = "prove")]
pub type PrepareResult = Result<PrepareResponse, PrepareError>;

/// Candid argument of the teeVM `run` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunRequest {
    /// 32-byte module VK.
    pub vk: ByteBuf,
    /// 32-byte prepare nonce. Selects the HPKE input key. Not a signing nonce.
    pub nonce: ByteBuf,
    /// Private input sealed to the `prepare` key for `(vk, nonce)` with the caller in HPKE `info`.
    pub encrypted_input: ByteBuf,
    /// Schemes that sign stdout.
    pub schemes: std::collections::BTreeSet<SignatureScheme>,
    /// 32-byte public label mixed into signing-key derivation. Not part of the signed stdout.
    pub signing_nonce: ByteBuf,
    /// Expected stdout. Required when `schemes` includes [`SignatureScheme::Ecdsa_Secp256k1`].
    /// When present, the guest stdout must equal these bytes.
    pub committed: Option<ByteBuf>,
}

/// Candid success reply of the teeVM `run` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunResponse {
    /// Guest stdout bytes that the signatures cover.
    pub committed: ByteBuf,
    /// Signatures over `committed`, ordered by ascending UTF-8 byte order of [`SignatureScheme::id`].
    pub signatures: std::collections::BTreeMap<SignatureScheme, ByteBuf>,
}

/// Candid result of the teeVM `run` method.
#[cfg(feature = "prove")]
pub type RunResult = Result<RunResponse, Error>;

/// What each paid method costs, in microcents ($10⁻⁸).
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    /// Fixed `deploy` charge.
    pub deploy_base: u64,
    /// Extra `deploy` charge per Wasm byte.
    pub deploy_per_byte: u64,
    /// Fixed `prepare` charge.
    pub prepare: u64,
    /// Minimum `public_keys` charge floor.
    pub public_key: u64,
    /// Fixed `run` charge.
    pub run_base: u64,
    /// Guest instructions included in `run_base` before per-instruction billing starts.
    pub run_included_instructions: u64,
    /// Numerator of the `run` instruction price.
    pub run_instruction_numerator: u64,
    /// Denominator of the `run` instruction price, in instructions.
    pub run_instruction_denominator: u64,
    /// Upfront ledger reservation for `run`, in microcents.
    pub run_reservation: u64,
}

/// teeVM canister error.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Request argument was rejected. The string is the canister message.
    InvalidArgument(String),
    /// Wasm module was rejected. The string is the canister message.
    InvalidModule(String),
    /// No module is stored at this VK.
    ModuleNotFound,
    /// The canister is not ready. Hedge secret or attestation key is unset.
    NotReady,
    /// Key derivation failed. The string is the canister message.
    KeyDerivationFailed(String),
    /// HPKE open of the private input failed.
    DecryptionFailed,
    /// Guest trap, panic, or instruction-limit reject. The string is the canister message.
    GuestFailed(String),
    /// Guest stdout exceeded the canister limit.
    OutputTooLarge,
    /// Guest stdout failed a canister check. The string is the canister message.
    InvalidOutput(String),
    /// Caller is not allowed. The string is the canister message.
    Unauthorized(String),
    /// Caller has no credit account.
    NoCreditAccount,
    /// Ledger charge or settle failed. The string is the canister message.
    BillingFailed(String),
}

/// Ledger canister errors. Variant set matches the ledger so a reply decodes.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    /// Caller is not allowed. The string is the ledger message.
    Unauthorized(String),
    /// Request argument was rejected. The string is the ledger message.
    InvalidArgument(String),
    /// Account does not exist.
    NoAccount,
    /// Ledger did not accept the request. The string is the ledger message.
    NotAccepted(String),
    /// Payment failed. The string is the ledger message.
    PaymentFailed(String),
    /// Nothing to claim.
    NothingToClaim,
    /// Purchase amount was below the ledger minimum.
    PurchaseTooSmall(Nat),
}

/// Candid result of the ledger `balance_of` query.
#[cfg(feature = "prove")]
pub type BalanceResult = Result<Int, LedgerError>;

/// Candid result of the ledger `deposit_address` method.
#[cfg(feature = "prove")]
pub type DepositAddressResult = Result<String, LedgerError>;

/// Candid success reply of the ledger `claim_deposits` method.
#[cfg(feature = "prove")]
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PurchaseResponse {
    /// Microcents added to the caller's balance.
    pub credited: Nat,
    /// Caller's balance in microcents afterwards.
    pub balance: Int,
}

/// Candid result of the ledger `claim_deposits` method.
#[cfg(feature = "prove")]
pub type PurchaseResult = Result<PurchaseResponse, LedgerError>;

/// Credited amount and resulting balance from [`crate::Client::claim_deposits`], in microcents.
#[cfg(feature = "prove")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Purchase {
    /// Microcents added to the caller's balance.
    pub credited: u64,
    /// Caller's balance in microcents afterwards.
    pub balance: i64,
}
