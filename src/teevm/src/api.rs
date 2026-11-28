//! Candid types of the canister interface.

use candid::{CandidType, Deserialize, Int};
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
pub enum SignatureScheme {
    Ecdsa_Secp256k1,
    /// BIP-340.
    Schnorr_Secp256k1,
    Ed25519,
    Falcon_1024,
}

impl SignatureScheme {
    pub const ALL: [SignatureScheme; 4] = [
        SignatureScheme::Ecdsa_Secp256k1,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ed25519,
        SignatureScheme::Falcon_1024,
    ];

    /// The `<scheme>` segment of the key derivation path `v0/<wasm_hash>/<scheme>`:
    /// the variant name in lowercase, with `-` for `_`. It is bound into every derived key and
    /// sealed secret, so changing it changes the module's keys.
    pub fn path_segment(self) -> &'static str {
        match self {
            SignatureScheme::Ecdsa_Secp256k1 => "ecdsa-secp256k1",
            SignatureScheme::Schnorr_Secp256k1 => "schnorr-secp256k1",
            SignatureScheme::Ed25519 => "ed25519",
            SignatureScheme::Falcon_1024 => "falcon-1024",
        }
    }
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct DeployRequest {
    /// A WASI preview 1 command module.
    pub wasm_module: ByteBuf,
}

/// One signature scheme's public key for a deployed module.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub scheme: SignatureScheme,
    pub public_key: ByteBuf,
}

/// The module VK and a public key for every supported signature scheme.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeployResponse {
    /// BLAKE3 of the Wasm bytes.
    pub vk: ByteBuf,
    /// Public keys in [`SignatureScheme::ALL`] order.
    pub public_keys: Vec<PublicKey>,
}

pub type DeployResult = Result<DeployResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct PublicKeyRequest {
    pub vk: ByteBuf,
    /// Signature schemes, in the order of the public keys to return. At least one is required.
    /// An empty list is rejected before any key is read and is not charged. Each scheme may appear
    /// only once; a repeat is rejected the same way.
    pub schemes: Vec<SignatureScheme>,
}

pub type PublicKeyResult = Result<Vec<ByteBuf>, Error>;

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
    /// Signature schemes, in the order of the signatures to return. At least one is required.
    /// An empty list is rejected before the guest starts and is not charged. Each scheme may appear
    /// only once; a repeat is rejected the same way.
    pub schemes: Vec<SignatureScheme>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunResponse {
    /// The guest's stdout.
    pub committed: ByteBuf,
    /// One signature per requested scheme, over `committed`, in request order.
    pub signatures: Vec<ByteBuf>,
}

pub type RunResult = Result<RunResponse, Error>;

/// Instructions one update message may execute on an application subnet.
pub const MESSAGE_INSTRUCTION_LIMIT: u64 = 40_000_000_000;

/// Message executions in `run` that have already contributed, or can still contribute, to the
/// call-context instruction counter when it is read after the guest.
///
/// A cold decryption key awaits `raw_rand`, `vetkd_public_key`, and `vetkd_derive_key`. With the
/// opening balance read, the $5 balance read, and the upfront charge, that is six awaits, so seven
/// executions including the one that runs the guest. Each execution can reach
/// [`MESSAGE_INSTRUCTION_LIMIT`]. A warm key skips the three vetKD awaits and observes less.
pub const RUN_MEASUREMENT_EXECUTIONS: u64 = 7;

/// The most instructions [`ic_cdk::api::performance_counter`] (call context) can show immediately
/// after the guest returns.
pub const MAX_RUN_INSTRUCTIONS: u64 = MESSAGE_INSTRUCTION_LIMIT * RUN_MEASUREMENT_EXECUTIONS;

/// What each paid method costs, in microcents ($10⁻⁸).
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    pub deploy_base: u64,
    /// Per byte of Wasm. 100 is $1.00 per MB of 10⁶ bytes, and 50 is $0.50.
    pub deploy_per_byte: u64,
    pub prepare: u64,
    pub public_key: u64,
    pub run_base: u64,
    /// Numerator of the instruction price. With the denominator, one instruction costs this many
    /// microcents, rounded up. 1/11 keeps a tight loop's million units of Wasmi fuel near $0.01.
    pub run_instruction_numerator: u64,
    /// Denominator of the instruction price. The instruction term is
    /// `ceil(instructions * numerator / denominator)`.
    pub run_instruction_denominator: u64,
}

/// Minimum balance, in microcents, before a run's guest starts. $5. A later charge may leave less.
pub const MIN_RUN_BALANCE: u64 = 5 * DOLLAR;

const _: () = assert!(MIN_RUN_BALANCE == 500_000_000);

/// The prices teeVM charges. Only a new build changes them.
pub const PRICES: Prices = Prices {
    deploy_base: 70 * CENT,
    deploy_per_byte: DOLLAR / 1_000_000,
    prepare: CENT,
    public_key: CENT,
    run_base: 10 * CENT,
    run_instruction_numerator: 1,
    run_instruction_denominator: 11,
};

const _: () = assert!(PRICES.run_instruction_denominator > 0);
const _: () = assert!(PRICES.reservation(MAX_RUN_INSTRUCTIONS).is_some());

impl Prices {
    pub const fn deploy(&self, wasm_len: usize) -> u128 {
        self.deploy_base as u128 + self.deploy_per_byte as u128 * wasm_len as u128
    }

    /// The base plus the instruction term, rounded up so a fraction of a microcent is not free.
    pub const fn run(&self, instructions: u64) -> u128 {
        let term = (self.run_instruction_numerator as u128 * instructions as u128)
            .div_ceil(self.run_instruction_denominator as u128);
        self.run_base as u128 + term
    }

    /// `run(instructions)` when that price fits in the ledger's `i64` balance, otherwise `None`.
    pub const fn reservation(&self, instructions: u64) -> Option<u128> {
        let cap = self.run(instructions);
        if cap > i64::MAX as u128 { None } else { Some(cap) }
    }
}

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
    /// Paid methods refuse the anonymous principal.
    Unauthorized(String),
    /// The ledger has no account for the caller. The caller must buy credits or be granted them.
    NoCreditAccount,
    /// The caller's balance, in microcents, is not above zero, so the call did not start and nothing
    /// was charged. Zero is included. The ledger still applies a charge teeVM has already asked for
    /// when the balance is already below zero.
    BalanceBelowZero(Int),
    /// A run needs at least [`MIN_RUN_BALANCE`] microcents ($5) before the guest starts. The balance
    /// is included. Nothing was charged.
    BalanceBelowRunMinimum(Int),
    /// teeVM could not check or charge the call through the ledger, or the run's reservation does
    /// not fit in a 64-bit balance. Nothing was charged. A credit that fails after the guest still
    /// returns the guest's result; this variant is not used for that.
    BillingFailed(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_is_the_variant_name_in_kebab_case() {
        for scheme in SignatureScheme::ALL {
            assert_eq!(
                scheme.path_segment(),
                format!("{scheme:?}").to_lowercase().replace('_', "-")
            );
        }
        assert_eq!(
            SignatureScheme::ALL.map(SignatureScheme::path_segment),
            ["ecdsa-secp256k1", "schnorr-secp256k1", "ed25519", "falcon-1024"]
        );
    }

    #[test]
    fn prices_are_whole_microcents() {
        assert_eq!(DOLLAR, 100_000_000);
        assert_eq!(
            PRICES,
            Prices {
                deploy_base: 70_000_000,
                deploy_per_byte: 100,
                prepare: 1_000_000,
                public_key: 1_000_000,
                run_base: 10_000_000,
                run_instruction_numerator: 1,
                run_instruction_denominator: 11,
            }
        );
        assert_eq!(MAX_RUN_INSTRUCTIONS, 280_000_000_000);
    }

    #[test]
    fn prices_charge_per_byte_and_round_instructions_up() {
        let prices = PRICES;
        let cents = |n: u128| n * u128::from(CENT);

        assert_eq!(prices.deploy(0), cents(70));
        assert_eq!(prices.deploy(1), cents(70) + 100);
        assert_eq!(prices.deploy(1_000_000), cents(170));
        assert_eq!(prices.deploy(1_234_567), cents(70) + 1_234_567 * 100);
        assert_eq!(u128::from(prices.prepare), cents(1));
        assert_eq!(u128::from(prices.public_key), cents(1));
        assert_eq!(prices.run(0), cents(10));
        assert_eq!(prices.run(1), cents(10) + 1, "a fraction of a microcent rounds up");
        assert_eq!(
            prices.run(prices.run_instruction_denominator),
            cents(10) + u128::from(prices.run_instruction_numerator)
        );
        assert_eq!(prices.run_instruction_numerator, 1);
        assert_eq!(prices.run_instruction_denominator, 11);
        assert_eq!(prices.reservation(MAX_RUN_INSTRUCTIONS), Some(25_464_545_455));
    }

    #[test]
    fn a_part_of_a_microcent_of_instructions_is_rounded_up() {
        let prices = Prices {
            run_base: 7,
            run_instruction_numerator: 3,
            run_instruction_denominator: 10,
            ..PRICES
        };
        assert_eq!(prices.run(0), 7);
        assert_eq!(prices.run(1), 8);
        assert_eq!(prices.run(3), 8);
        assert_eq!(prices.run(4), 9);
        assert_eq!(prices.run(10), 10);
        assert_eq!(prices.run(11), 11);
    }

    #[test]
    fn a_reservation_above_i64_max_is_refused() {
        let prices = Prices {
            run_base: 0,
            run_instruction_numerator: u64::MAX,
            run_instruction_denominator: 1,
            ..PRICES
        };
        assert_eq!(prices.reservation(0), Some(0));
        assert_eq!(prices.reservation(1), None, "u64::MAX does not fit in an i64 balance");
    }

    #[test]
    fn the_largest_prices_do_not_overflow_u128() {
        let prices = Prices {
            deploy_base: u64::MAX,
            deploy_per_byte: u64::MAX,
            prepare: u64::MAX,
            public_key: u64::MAX,
            run_base: u64::MAX,
            run_instruction_numerator: u64::MAX,
            run_instruction_denominator: 1,
        };
        let max = u128::from(u64::MAX);
        assert_eq!(prices.deploy(usize::MAX), max + max * usize::MAX as u128);
        assert_eq!(prices.run(u64::MAX), max + max * max);
    }
}
