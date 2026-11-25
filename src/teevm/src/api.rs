//! Candid types of the canister interface.

use candid::{CandidType, Deserialize, Principal};
use serde::Serialize;
use serde_bytes::ByteBuf;

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitArgs {
    /// vetKD master key name: `key_1` in production, `test_key_1` for testing.
    pub vetkd_key_name: String,
    /// Principals allowed to make paid calls: the x402 gateways. On upgrade, null keeps the
    /// current list.
    pub gateways: Option<Vec<Principal>>,
}

/// The variant names are also the Candid labels.
#[allow(non_camel_case_types)]
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureAlgorithm {
    Ecdsa_Secp256k1,
    /// BIP-340.
    Schnorr_Secp256k1,
    Ed25519,
    Falcon_1024,
}

impl SignatureAlgorithm {
    pub const ALL: [SignatureAlgorithm; 4] = [
        SignatureAlgorithm::Ecdsa_Secp256k1,
        SignatureAlgorithm::Schnorr_Secp256k1,
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::Falcon_1024,
    ];

    /// The `<signing_algo>` segment of the key derivation path `v0/<wasm_hash>/<signing_algo>`:
    /// the variant name in lowercase, with `-` for `_`. It is bound into every derived key and
    /// sealed secret, so changing it changes the module's keys.
    pub fn path_segment(self) -> &'static str {
        match self {
            SignatureAlgorithm::Ecdsa_Secp256k1 => "ecdsa-secp256k1",
            SignatureAlgorithm::Schnorr_Secp256k1 => "schnorr-secp256k1",
            SignatureAlgorithm::Ed25519 => "ed25519",
            SignatureAlgorithm::Falcon_1024 => "falcon-1024",
        }
    }
}

/// A payment the gateway verified for this call. The canister trusts the gateway's word for it.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    /// 32 bytes, unique per x402 payment. A retry of the same request may reuse it; any other
    /// request may not.
    pub id: ByteBuf,
    /// The amount the payer authorized, in USDC base units (10^-6 USDC).
    pub amount: u64,
}

/// A paid operation.
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Deploy,
    Prepare,
    PublicKey,
    Run,
    ExtendStorage,
}

impl Operation {
    pub fn label(self) -> &'static str {
        match self {
            Operation::Deploy => "deploy",
            Operation::Prepare => "prepare",
            Operation::PublicKey => "public_key",
            Operation::Run => "run",
            Operation::ExtendStorage => "extend_storage",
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
    /// Public keys in `SignatureAlgorithm::ALL` order.
    pub public_keys: Vec<PublicKey>,
    /// When the module's paid storage runs out, in nanoseconds since the Unix epoch.
    pub expires_at: u64,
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
    /// When the module's paid storage runs out, or null if no module is deployed under the VK.
    pub expires_at: Option<u64>,
}

pub type PrepareResult = Result<PrepareResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct RunRequest {
    pub vk: ByteBuf,
    pub nonce: ByteBuf,
    /// Private input sealed to the key `prepare` returns for the same `vk` and `nonce`.
    pub encrypted_input: ByteBuf,
    /// Hex-encoded; passed to the guest as its only argument and must equal its stdout.
    pub public_input: Option<String>,
    pub algorithm: SignatureAlgorithm,
    /// Fuel limit in units of 1,000,000 Wasmi fuel, from 1 to 300. The run is charged for all of
    /// it, used or not.
    pub mega_fuel_limit: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunResponse {
    /// The guest's stdout.
    pub committed: ByteBuf,
    pub signature: ByteBuf,
    /// Wasmi fuel the guest used. The same module on the same inputs always uses the same amount.
    pub fuel_used: u64,
}

pub type RunResult = Result<RunResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct ExtendStorageRequest {
    pub vk: ByteBuf,
    pub days: u32,
}

/// The new expiry, in nanoseconds since the Unix epoch.
pub type ExtendStorageResult = Result<u64, Error>;

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleState {
    Live,
    /// Storage ran out. Only `deploy` and `extend_storage` accept the module until it is deleted.
    Expired,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ModuleStatus {
    pub state: ModuleState,
    /// When paid storage runs out, in nanoseconds since the Unix epoch.
    pub expires_at: u64,
    /// When the module is deleted unless renewed first.
    pub deleted_at: u64,
}

pub type ModuleStatusResult = Result<ModuleStatus, Error>;

/// A payment the canister has consumed.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PaymentReceipt {
    pub operation: Operation,
    pub amount: u64,
    pub consumed_at: u64,
    /// Identifies the request the payment was consumed for.
    pub request_digest: ByteBuf,
}

pub type PaymentStatusResult = Result<Option<PaymentReceipt>, Error>;

/// Every error leaves the payment unconsumed, except a run's `GuestFailed`, `OutputTooLarge`,
/// and `PublicInputMismatch`: the guest ran, so the run is charged.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidArgument(String),
    InvalidModule(String),
    ModuleNotFound,
    /// A key this call needs is still being fetched; retry shortly.
    NotReady,
    KeyDerivationFailed(String),
    DecryptionFailed,
    GuestFailed(String),
    OutputTooLarge,
    PublicInputMismatch,
    /// The caller is not a payment gateway. Paid calls go through an x402 gateway.
    PaymentRequired,
    /// Amounts in USDC base units.
    InsufficientPayment {
        required: u64,
        paid: u64,
    },
    /// The payment was already consumed by a different request.
    PaymentAlreadyUsed,
    /// The module's storage ran out. Renew it with `extend_storage` or `deploy` before
    /// `deleted_at`.
    ModuleExpired {
        expired_at: u64,
        deleted_at: u64,
    },
    /// The extension would reach past the storage horizon. At most `max_days` can be added now.
    StorageHorizonExceeded {
        max_days: u32,
    },
}

impl Error {
    /// Whether a call that returns this error still consumes its payment.
    pub fn is_charged(&self) -> bool {
        match self {
            Error::GuestFailed(_) | Error::OutputTooLarge | Error::PublicInputMismatch => true,
            Error::InvalidArgument(_)
            | Error::InvalidModule(_)
            | Error::ModuleNotFound
            | Error::NotReady
            | Error::KeyDerivationFailed(_)
            | Error::DecryptionFailed
            | Error::PaymentRequired
            | Error::InsufficientPayment { .. }
            | Error::PaymentAlreadyUsed
            | Error::ModuleExpired { .. }
            | Error::StorageHorizonExceeded { .. } => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_is_the_variant_name_in_kebab_case() {
        for algorithm in SignatureAlgorithm::ALL {
            assert_eq!(
                algorithm.path_segment(),
                format!("{algorithm:?}").to_lowercase().replace('_', "-")
            );
        }
        assert_eq!(
            SignatureAlgorithm::ALL.map(SignatureAlgorithm::path_segment),
            ["ecdsa-secp256k1", "schnorr-secp256k1", "ed25519", "falcon-1024"]
        );
    }
}
