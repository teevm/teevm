//! Candid types of the canister interface.

use candid::{CandidType, Deserialize, Int};
use serde::Serialize;
use serde_bytes::ByteBuf;
use teevm_ledger_api::{CENT, DOLLAR};

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitArgs {
    /// vetKD master key name: `key_1` in production, `test_key_1` for testing.
    pub vetkd_key_name: String,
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
    /// The guest's fuel in millions of Wasmi fuel units, from 1 to 300. The run is charged for all
    /// of it, used or not.
    pub mega_fuel_limit: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunResponse {
    /// The guest's stdout.
    pub committed: ByteBuf,
    pub signature: ByteBuf,
}

pub type RunResult = Result<RunResponse, Error>;

/// What each paid method costs, in microcents ($10⁻⁸). Variable parts are whole microcents per byte
/// or per mega-fuel, so a charge is never rounded.
#[derive(CandidType, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    pub deploy_base: u64,
    /// Per byte of Wasm. 100 is $1.00 per MB of 10⁶ bytes, and 50 is $0.50.
    pub deploy_per_byte: u64,
    pub prepare: u64,
    pub public_key: u64,
    pub run_base: u64,
    /// Per mega-fuel of the run's `mega_fuel_limit`.
    pub run_per_mega_fuel: u64,
}

impl Prices {
    /// Until a controller calls `set_prices`.
    pub const INITIAL: Prices = Prices {
        deploy_base: 70 * CENT,
        deploy_per_byte: DOLLAR / 1_000_000,
        prepare: CENT,
        public_key: CENT,
        run_base: 10 * CENT,
        run_per_mega_fuel: CENT,
    };

    pub fn deploy(&self, wasm_len: usize) -> u128 {
        u128::from(self.deploy_base) + u128::from(self.deploy_per_byte) * wasm_len as u128
    }

    pub fn run(&self, mega_fuel_limit: u32) -> u128 {
        u128::from(self.run_base) + u128::from(self.run_per_mega_fuel) * u128::from(mega_fuel_limit)
    }
}

impl Default for Prices {
    fn default() -> Self {
        Self::INITIAL
    }
}

pub type SetPricesResult = Result<(), Error>;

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
    /// Paid methods refuse the anonymous principal, and `set_prices` needs a controller.
    Unauthorized(String),
    /// The ledger has no account for the caller. A controller or granter must grant credits first.
    NoCreditAccount,
    /// The caller's balance, in microcents, is below zero. A grant must cover the debt first.
    BalanceBelowZero(Int),
    /// The caller has only bought credits, never received a grant, so its balance must cover the
    /// whole price. It holds this many microcents.
    InsufficientCredits(Int),
    /// teeVM could not charge the call through the ledger, so it did not do the work.
    BillingFailed(String),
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

    #[test]
    fn initial_prices_are_whole_microcents() {
        assert_eq!(DOLLAR, 100_000_000);
        assert_eq!(
            Prices::INITIAL,
            Prices {
                deploy_base: 70_000_000,
                deploy_per_byte: 100,
                prepare: 1_000_000,
                public_key: 1_000_000,
                run_base: 10_000_000,
                run_per_mega_fuel: 1_000_000,
            }
        );
    }

    #[test]
    fn initial_prices_charge_exactly_per_byte_and_per_mega_fuel() {
        let prices = Prices::INITIAL;
        let cents = |n: u128| n * u128::from(CENT);

        assert_eq!(prices.deploy(0), cents(70));
        assert_eq!(prices.deploy(1), cents(70) + 100);
        assert_eq!(prices.deploy(1_000_000), cents(170));
        assert_eq!(prices.deploy(1_234_567), cents(70) + 1_234_567 * 100);
        assert_eq!(u128::from(prices.prepare), cents(1));
        assert_eq!(u128::from(prices.public_key), cents(1));
        assert_eq!(prices.run(1), cents(11));
        assert_eq!(prices.run(300), cents(310));
    }

    #[test]
    fn the_largest_prices_do_not_overflow() {
        let prices = Prices {
            deploy_base: u64::MAX,
            deploy_per_byte: u64::MAX,
            prepare: u64::MAX,
            public_key: u64::MAX,
            run_base: u64::MAX,
            run_per_mega_fuel: u64::MAX,
        };
        let max = u128::from(u64::MAX);
        assert_eq!(prices.deploy(usize::MAX), max + max * usize::MAX as u128);
        assert_eq!(prices.run(u32::MAX), max + max * u128::from(u32::MAX));
    }
}
