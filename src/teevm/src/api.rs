//! Candid types of the canister interface.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use candid::{CandidType, Deserialize};
use serde::Serialize;
use serde_bytes::ByteBuf;
use teevm_ledger_api::{CENT, DOLLAR};

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitArgs {
    /// vetKD master key name: `key_1` in production, `test_key_1` for testing.
    pub vetkd_key_name: String,
}

/// The variant names are also the Candid labels.
///
/// Ordered by [`SignatureScheme::id`] in ascending UTF-8 byte order (`ecdsa-secp256k1` < `ed25519`
/// < `fn-dsa-1024-v0-4-0` < `schnorr-secp256k1`), so `BTreeSet<SignatureScheme>`,
/// `BTreeMap<SignatureScheme, _>`, Candid map serialization, and `public_keys` attestation
/// encoding share one canonical order independent of variant declaration order.
#[allow(non_camel_case_types)]
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureScheme {
    /// Raw 32-byte prehash (no extra SHA-256). Verifiers must check against a digest they computed themselves.
    Ecdsa_Secp256k1,
    /// BIP-340.
    Schnorr_Secp256k1,
    Ed25519,
    /// `fn-dsa-1024-v0-4-0`: fn-dsa 0.4.0, degree 1024, domain `fn_dsa::DOMAIN_NONE` (`b""`).
    /// Run stdout and signed programs both use that domain. The canister
    /// `public_keys` attestation uses `teevm/v0/public-keys`. Pre-1.0 best-guess FN-DSA draft;
    /// not round-3 Falcon and not FIPS 206. FIPS 206 will be a separate scheme with separate keys.
    Fn_Dsa_1024_V0_4_0,
}

impl Ord for SignatureScheme {
    fn cmp(&self, other: &Self) -> Ordering {
        self.id().cmp(other.id())
    }
}

impl PartialOrd for SignatureScheme {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl SignatureScheme {
    pub const ALL: [SignatureScheme; 4] = [
        SignatureScheme::Ecdsa_Secp256k1,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ed25519,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
    ];

    /// The official string for this scheme, derived from the variant name by replacing `_` with
    /// `-` and lowercasing. Used everywhere: error messages, local signing-key derivation
    /// (`teevm/v0/signing-nonce`), and length-prefixed `public_keys` attestation messages.
    ///
    /// Changing a variant's string changes that scheme's derived keys and attestation messages.
    pub const fn id(self) -> &'static str {
        match self {
            SignatureScheme::Ecdsa_Secp256k1 => "ecdsa-secp256k1",
            SignatureScheme::Schnorr_Secp256k1 => "schnorr-secp256k1",
            SignatureScheme::Ed25519 => "ed25519",
            SignatureScheme::Fn_Dsa_1024_V0_4_0 => "fn-dsa-1024-v0-4-0",
        }
    }

    pub const fn uses_aux_rand(self) -> bool {
        match self {
            SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Fn_Dsa_1024_V0_4_0 => true,
            SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Ed25519 => false,
        }
    }
}

/// Developer signature for an updatable module under one immutable `(signature_scheme, public_key)`.
#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Signed {
    /// At least 1 on the first deploy. On an update, the version must not be lower than the
    /// stored version. An equal version replaces the module.
    /// [`u32::MAX`] (`0xffffffff`) freezes the module, and a later deploy of that version is rejected.
    pub version: u32,
    /// Scheme of `public_key`. It is fixed for the VK, the same way the public key is.
    pub signature_scheme: SignatureScheme,
    /// Verifying key for `signature_scheme`. It defines the VK and never changes.
    pub public_key: ByteBuf,
    /// `None` on the first deploy. `Some` is BLAKE3 of the Wasm stored at `vk` when replacing it.
    /// A replacement that omits this is rejected before charging.
    pub previous_hash: Option<ByteBuf>,
    /// Developer signature of [`crate::program::signed_message`] under `signature_scheme`.
    /// With `previous_hash` absent, that message is `BLAKE3(u32be(version) || new_hash)`.
    /// With it present, the message also appends that previous hash.
    /// Every scheme signs those 32 bytes. `fn-dsa-1024-v0-4-0` uses `HASH_ID_RAW` and
    /// `fn_dsa::DOMAIN_NONE` (`b""`), the same domain as run stdout.
    pub signature: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct DeployRequest {
    /// WASI preview 1 command module, raw, gzipped (magic `0x1f 0x8b`), or xz-compressed
    /// (magic `0xfd 0x37 0x7a 0x58 0x5a 0x00`), up to [`crate::MAX_DECOMPRESSED_WASM_BYTES`]
    /// decompressed.
    pub wasm_module: ByteBuf,
    /// 32-byte module identifier: `BLAKE3(decompressed wasm)` when immutable, or
    /// `BLAKE3(scheme_id || public_key)` when updatable.
    pub vk: ByteBuf,
    /// `None` deploys an immutable module. `Some` deploys or updates a developer-signed module.
    pub signed: Option<Signed>,
}

/// Module VK returned by `deploy`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeployResponse {
    pub vk: ByteBuf,
}

pub type DeployResult = Result<DeployResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct ModuleMetadataRequest {
    pub vk: ByteBuf,
}

/// `Immutable` is a static module whose VK is BLAKE3 of its Wasm. `Updatable` reports the stored
/// signing key, its scheme, the developer signature, and the previous Wasm hash when there was one.
/// A null `previous_hash` means the signature covers the version and the program hash. Version
/// [`u32::MAX`] is frozen.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ModuleMetadata {
    Immutable,
    Updatable {
        version: u32,
        signature_scheme: SignatureScheme,
        public_key: ByteBuf,
        /// BLAKE3 of the Wasm this signature replaced. Null on a first deploy. That signature
        /// covers only the version and the program hash.
        previous_hash: Option<ByteBuf>,
        signature: ByteBuf,
    },
}

pub type ModuleMetadataResult = Result<ModuleMetadata, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct PublicKeyRequest {
    pub vk: ByteBuf,
    /// 32-byte public label mixed into each scheme's signing-key derivation.
    pub signing_nonce: ByteBuf,
    /// Non-empty set of signature schemes to derive public keys for.
    pub schemes: BTreeSet<SignatureScheme>,
}

/// Nonce-scoped public keys for a deployed module together with a canister attestation.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyResponse {
    /// Requested scheme public keys, ordered by ascending UTF-8 byte order of
    /// [`SignatureScheme::id`].
    pub keys: BTreeMap<SignatureScheme, ByteBuf>,
    /// 1280-byte Falcon-1024 signature from the canister attestation key (context
    /// `teevm/v0/public-keys`, `HASH_ID_RAW`) over the canonical
    /// `(vk, signing_nonce, canister_id, keys)` encoding.
    pub attestation: ByteBuf,
}

pub type PublicKeyResult = Result<PublicKeyResponse, Error>;

/// Canister-wide Falcon-1024 attestation verifying key and IC state-tree certificate binding
/// `/canister/<canister_id>/certified_data` to
/// `SHA-256("teevm/v0/certified-attestation-key" || public_key)`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AttestationKeyResponse {
    /// 1793-byte Falcon-1024 (`fn-dsa-1024-v0-4-0`) verifying key.
    pub public_key: ByteBuf,
    /// CBOR-encoded IC state-tree certificate from `ic_cdk::api::data_certificate()`.
    pub certificate: ByteBuf,
}

pub type AttestationKeyResult = Result<AttestationKeyResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct PrepareRequest {
    pub vk: ByteBuf,
    pub nonce: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrepareResponse {
    /// HPKE (MLKEM1024-P384 hybrid, HKDF-SHA256, ChaCha20-Poly1305) public key, 1665 bytes.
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
    /// 32-byte prepare nonce selecting the HPKE input key.
    pub nonce: ByteBuf,
    /// Private input sealed to the `prepare` key for `(vk, nonce)` with the caller principal in
    /// the HPKE `info`.
    pub encrypted_input: ByteBuf,
    /// Non-empty set of signature schemes to sign stdout with.
    pub schemes: BTreeSet<SignatureScheme>,
    /// 32-byte public label mixed into each scheme's signing-key derivation.
    pub signing_nonce: ByteBuf,
    /// Optional expected stdout. Required (32 bytes, non-zero mod secp256k1 order) when `schemes`
    /// includes [`SignatureScheme::Ecdsa_Secp256k1`]. When present, guest stdout must match these
    /// exact bytes to be signed.
    pub committed: Option<ByteBuf>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunResponse {
    /// The guest's raw stdout, which is the signed message.
    pub committed: ByteBuf,
    /// Map from each requested scheme to its signature over `committed`, encoded in Candid as
    /// `vec record { SignatureScheme; blob }` ordered by ascending UTF-8 byte order of
    /// [`SignatureScheme::id`].
    pub signatures: BTreeMap<SignatureScheme, ByteBuf>,
}

pub type RunResult = Result<RunResponse, Error>;

pub use teevm_hedge::canister::{HedgeState, HedgeStatus};

/// The 1665-byte MLKEM1024-P384 public key to seal S to.
pub type ProvisioningKeyResult = Result<ByteBuf, Error>;
pub type ProvisionResult = Result<HedgeStatus, Error>;
pub type HedgeStatusResult = Result<HedgeStatus, Error>;

/// Instructions one update-message execution may run on an application subnet.
///
/// `performance_counter(0)` counts from the start of the current message execution, and a new
/// execution starts after each await.
pub const MESSAGE_INSTRUCTION_LIMIT: u64 = 40_000_000_000;

pub const MAX_RUN_INSTRUCTIONS: u64 = MESSAGE_INSTRUCTION_LIMIT;

/// What each paid method costs, in microcents ($10⁻⁸).
#[derive(CandidType, Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    pub deploy_base: u64,
    /// Per byte of raw Wasm. 100 is $1.00 per MB of 10⁶ bytes, and 50 is $0.50.
    pub deploy_per_byte: u64,
    pub prepare: u64,
    pub public_key: u64,
    pub run_base: u64,
    /// Guest instructions included in `run_base` before per-instruction billing starts.
    pub run_included_instructions: u64,
    /// Numerator of the instruction price, in microcents. The term is
    /// `ceil(billable_instructions * numerator / denominator)`.
    pub run_instruction_numerator: u64,
    /// Denominator of the instruction price, in instructions (1,000,000 = one million instructions).
    pub run_instruction_denominator: u64,
    /// Upfront ledger reservation for `run`, in microcents. Settled usage is capped at this value.
    pub run_reservation: u64,
}

pub type SetPricesResult = Result<Prices, Error>;

/// Default prices teeVM charges before a controller updates them via `set_prices`.
pub const PRICES: Prices = Prices {
    deploy_base: 70 * CENT,
    deploy_per_byte: DOLLAR / 1_000_000,
    prepare: 0,
    public_key: CENT,
    run_base: 10 * CENT,
    run_included_instructions: 400_000_000,
    run_instruction_numerator: 25_000,
    run_instruction_denominator: 1_000_000,
    run_reservation: DOLLAR,
};

const _: () = assert!(PRICES.validate(crate::MAX_DECOMPRESSED_WASM_BYTES).is_ok());
const _: () = assert!(PRICES.run(0) == 10 * CENT);
const _: () = assert!(PRICES.run(400_000_000) == 10 * CENT);
const _: () = assert!(PRICES.run(4_000_000_000) == DOLLAR);
const _: () = assert!(PRICES.run(MAX_RUN_INSTRUCTIONS) == 10 * DOLLAR);
const _: () = assert!(PRICES.public_keys(MAX_RUN_INSTRUCTIONS) == 10 * DOLLAR);

impl Prices {
    pub const fn deploy(&self, wasm_len: usize) -> u64 {
        let total = self.deploy_base as u128 + self.deploy_per_byte as u128 * wasm_len as u128;
        saturating_u64(total)
    }

    /// The instruction term `ceil(instructions * numerator / denominator)`, rounded up so a
    /// fraction of a microcent is not free. `numerator * instructions` is computed in 128 bits.
    pub const fn instruction_term(&self, instructions: u64) -> u64 {
        let term = (self.run_instruction_numerator as u128 * instructions as u128)
            .div_ceil(self.run_instruction_denominator as u128);
        saturating_u64(term)
    }

    /// The base plus the instruction term for instructions strictly above
    /// `run_included_instructions`, rounded up so a fraction of a microcent is not free.
    /// `numerator * billable_instructions` is computed in 128 bits.
    pub const fn run(&self, instructions: u64) -> u64 {
        let billable = instructions.saturating_sub(self.run_included_instructions);
        saturating_u64(self.run_base as u128 + self.instruction_term(billable) as u128)
    }

    /// The `public_keys` price for `instructions`: the instruction term with a floor of
    /// `public_key`.
    pub const fn public_keys(&self, instructions: u64) -> u64 {
        let term = self.instruction_term(instructions);
        if term > self.public_key { term } else { self.public_key }
    }

    /// `run_reservation` when it fits in the ledger's `i64` balance, otherwise `None`.
    pub const fn reservation(&self) -> Option<u64> {
        if self.run_reservation > i64::MAX as u64 {
            None
        } else {
            Some(self.run_reservation)
        }
    }

    /// `public_keys(instructions)` when that price fits in the ledger's `i64` balance, otherwise
    /// `None`.
    pub const fn public_keys_reservation(&self, instructions: u64) -> Option<u64> {
        if self.run_instruction_denominator == 0 {
            return None;
        }
        let term = (self.run_instruction_numerator as u128 * instructions as u128)
            .div_ceil(self.run_instruction_denominator as u128);
        let cap = if term > self.public_key as u128 {
            term
        } else {
            self.public_key as u128
        };
        if cap > i64::MAX as u64 as u128 {
            None
        } else {
            Some(cap as u64)
        }
    }

    /// Validates that `self` has a positive instruction denominator and every fee and reservation
    /// fits within the ledger's `i64` balance.
    pub const fn validate(&self, max_deploy_bytes: usize) -> Result<(), &'static str> {
        let max_i64 = i64::MAX as u64 as u128;
        if self.run_instruction_denominator == 0 {
            return Err("run_instruction_denominator must be positive");
        }
        if self.deploy_base as u128 > max_i64 {
            return Err("deploy_base does not fit in a 64-bit balance");
        }
        let max_deploy = self.deploy_base as u128 + self.deploy_per_byte as u128 * max_deploy_bytes as u128;
        if max_deploy > max_i64 {
            return Err("deploy price at max Wasm size does not fit in a 64-bit balance");
        }
        if self.prepare as u128 > max_i64 {
            return Err("prepare price does not fit in a 64-bit balance");
        }
        if self.public_key as u128 > max_i64 {
            return Err("public_key price does not fit in a 64-bit balance");
        }
        if self.run_base as u128 > max_i64 {
            return Err("run_base price does not fit in a 64-bit balance");
        }
        if self.run_reservation as u128 > max_i64 {
            return Err("run_reservation does not fit in a 64-bit balance");
        }
        if self.run_reservation < self.run_base {
            return Err("run_reservation must be at least run_base");
        }
        if self.public_keys_reservation(MAX_RUN_INSTRUCTIONS).is_none() {
            return Err("public_keys reservation does not fit in a 64-bit balance");
        }
        Ok(())
    }
}

const fn saturating_u64(total: u128) -> u64 {
    if total > u64::MAX as u128 {
        u64::MAX
    } else {
        total as u64
    }
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidArgument(String),
    InvalidModule(String),
    ModuleNotFound,
    /// A key this call needs is still being fetched, or the operator has not provisioned the hedge
    /// secret yet; retry shortly.
    NotReady,
    KeyDerivationFailed(String),
    /// The private input did not decrypt for this caller, VK, and nonce. `run` charges the
    /// reservation first and settles `prices.run_base` (clamped to the reservation) for spam
    /// deterrence, refunding the remainder. `provision` returns it when the sealed hedge secret does
    /// not open.
    DecryptionFailed,
    GuestFailed(String),
    OutputTooLarge,
    /// The guest's stdout does not meet a requested scheme's requirement (e.g. ECDSA requires
    /// exactly 32 bytes).
    InvalidOutput(String),
    /// Paid methods refuse the anonymous principal. Controller-only methods (`set_prices` and the
    /// hedge methods) refuse every non-controller.
    Unauthorized(String),
    /// The ledger has no account for the caller. The caller must buy credits or be granted them.
    NoCreditAccount,
    /// Ledger charge failed or reservation exceeded available balance or `i64` limits.
    BillingFailed(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_ids_match_variant_names() {
        assert_eq!(
            SignatureScheme::ALL.map(SignatureScheme::id),
            ["ecdsa-secp256k1", "schnorr-secp256k1", "ed25519", "fn-dsa-1024-v0-4-0"]
        );
        for scheme in SignatureScheme::ALL {
            assert_eq!(
                scheme.id(),
                format!("{scheme:?}").to_lowercase().replace('_', "-"),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn scheme_ord_is_ascending_id_utf8_order() {
        let sorted: Vec<SignatureScheme> = BTreeSet::from(SignatureScheme::ALL).into_iter().collect();
        assert_eq!(
            sorted,
            [
                SignatureScheme::Ecdsa_Secp256k1,
                SignatureScheme::Ed25519,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
                SignatureScheme::Schnorr_Secp256k1,
            ]
        );
        for pair in sorted.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(pair[0].id().as_bytes() < pair[1].id().as_bytes());
        }
    }

    #[test]
    fn prices_are_whole_microcents() {
        assert_eq!(DOLLAR, 100_000_000);
        assert_eq!(
            PRICES,
            Prices {
                deploy_base: 70_000_000,
                deploy_per_byte: 100,
                prepare: 0,
                public_key: 1_000_000,
                run_base: 10_000_000,
                run_included_instructions: 400_000_000,
                run_instruction_numerator: 25_000,
                run_instruction_denominator: 1_000_000,
                run_reservation: 100_000_000,
            }
        );
        assert_eq!(MAX_RUN_INSTRUCTIONS, 40_000_000_000);
    }

    #[test]
    fn prices_charge_per_byte_and_round_instructions_up() {
        let prices = PRICES;
        let cents = |n: u64| n * CENT;

        assert_eq!(prices.deploy(0), cents(70));
        assert_eq!(prices.deploy(1), cents(70) + 100);
        assert_eq!(prices.deploy(1_000_000), cents(170));
        assert_eq!(prices.deploy(1_234_567), cents(70) + 1_234_567 * 100);
        assert_eq!(prices.prepare, 0);
        assert_eq!(prices.public_key, cents(1));
        assert_eq!(prices.run(0), cents(10), "the base stands with no instructions");
        assert_eq!(
            prices.run(400_000_000),
            cents(10),
            "0.4B guest instructions are included in run_base"
        );
        assert_eq!(
            prices.run(400_000_001),
            cents(10) + 1,
            "a fraction of a microcent above 0.4B rounds up"
        );
        assert_eq!(
            prices.run(400_000_040),
            cents(10) + 1,
            "40 instructions above 0.4B are one microcent"
        );
        assert_eq!(prices.run(400_000_041), cents(10) + 2);
        assert_eq!(
            prices.run(401_000_000),
            cents(10) + 25_000,
            "$0.000250 per million instructions above 0.4B"
        );
        assert_eq!(
            prices.run(1_400_000_000),
            cents(35),
            "1B instructions above 0.4B costs $0.10 + $0.25"
        );
        assert_eq!(
            prices.run(4_000_000_000),
            DOLLAR,
            "4B guest instructions hits the $1.00 reservation"
        );
        assert_eq!(prices.reservation(), Some(DOLLAR));
        assert_eq!(prices.public_keys(0), cents(1), "public_keys floor applies at zero");
        assert_eq!(
            prices.public_keys(40_000_000),
            cents(1),
            "40M instructions equals the $0.01 floor"
        );
        assert_eq!(
            prices.public_keys(40_000_001),
            cents(1) + 1,
            "above 40M instructions bills the instruction term"
        );
        assert_eq!(
            prices.public_keys_reservation(MAX_RUN_INSTRUCTIONS),
            Some(1_000_000_000)
        );
    }

    #[test]
    fn a_part_of_a_microcent_of_instructions_is_rounded_up() {
        let prices = Prices {
            run_base: 7,
            run_included_instructions: 0,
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
            run_reservation: i64::MAX as u64 + 1,
            ..PRICES
        };
        assert_eq!(
            prices.reservation(),
            None,
            "above i64::MAX does not fit in an i64 balance"
        );
        assert!(prices.validate(crate::MAX_DECOMPRESSED_WASM_BYTES).is_err());

        let zero_denom = Prices {
            run_instruction_denominator: 0,
            ..PRICES
        };
        assert_eq!(zero_denom.public_keys_reservation(MAX_RUN_INSTRUCTIONS), None);
        assert!(zero_denom.validate(crate::MAX_DECOMPRESSED_WASM_BYTES).is_err());

        let cap_under_base = Prices {
            run_base: 10 * CENT,
            run_reservation: 10 * CENT - 1,
            ..PRICES
        };
        assert!(cap_under_base.validate(crate::MAX_DECOMPRESSED_WASM_BYTES).is_err());

        let huge_deploy = Prices {
            deploy_per_byte: u64::MAX,
            ..PRICES
        };
        assert!(huge_deploy.validate(crate::MAX_DECOMPRESSED_WASM_BYTES).is_err());
    }

    #[test]
    fn the_instruction_product_is_widened_before_it_is_divided() {
        let prices = Prices {
            run_base: 0,
            run_included_instructions: 0,
            run_instruction_numerator: 1 << 32,
            run_instruction_denominator: 1 << 32,
            ..PRICES
        };
        assert_eq!(prices.run(1 << 32), 1 << 32);
        assert_eq!(prices.public_keys_reservation(1 << 32), Some(1 << 32));
    }
}
