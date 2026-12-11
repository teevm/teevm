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
    /// Run stdout and updatable-program approval both use that domain. The canister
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

/// One signature over one immutable public key. A group uses its own threshold scheme and
/// publishes the single verifying key.
#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Signed {
    /// At least 1 on the first deploy, and strictly greater than the stored version on an update.
    /// [`u32::MAX`] (`0xffffffff`) freezes the module: no later version is greater.
    pub version: u32,
    /// Scheme of `public_key`. It is fixed for the VK, the same way the public key is.
    pub signature_scheme: SignatureScheme,
    /// Verifying key for `signature_scheme`. It defines the VK and never changes.
    pub public_key: ByteBuf,
    /// Signature of `BLAKE3(u32be(version) || BLAKE3(decompressed wasm))` under `signature_scheme`.
    /// Every scheme signs those 32 bytes. `fn-dsa-1024-v0-4-0` uses `HASH_ID_RAW` and
    /// `fn_dsa::DOMAIN_NONE` (`b""`), the same domain as run stdout. An external authorizing key
    /// should be dedicated to approvals. A dedicated `signing_nonce` does not isolate the approval
    /// key, because the caller chooses the nonce after the guest finishes and the guest cannot see
    /// it. The guest must treat every successful output as an approval, or use a separate
    /// approval-only program.
    pub signature: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct DeployRequest {
    /// A WASI preview 1 command module, raw or gzipped (magic `0x1f 0x8b`).
    /// Gzipped input is charged `deploy_base` before decompression up to
    /// [`crate::MAX_DECOMPRESSED_WASM_BYTES`], then the remaining raw-byte fee before validation,
    /// hashing, and raw storage.
    pub wasm_module: ByteBuf,
    /// Immutable: BLAKE3 of the decompressed Wasm. Updatable: BLAKE3 of the scheme id concatenated
    /// with `signed.public_key`.
    pub vk: ByteBuf,
    /// Absent for an immutable module. Present to deploy or update an updatable module.
    /// A VK deployed with `None` can never later be `Some`, and the reverse is forbidden.
    pub signed: Option<Signed>,
}

/// The module VK. Deploy derives and seals the module's signing seed once and returns no public keys.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeployResponse {
    /// Immutable: BLAKE3 of the raw Wasm. Updatable: BLAKE3 of the scheme id and signing public key.
    pub vk: ByteBuf,
}

pub type DeployResult = Result<DeployResponse, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct ModuleMetadataRequest {
    pub vk: ByteBuf,
}

/// `Immutable` is a static module whose VK is BLAKE3 of its Wasm. `Updatable` reports the stored
/// signing key, its scheme, the signature over `BLAKE3(version || BLAKE3(wasm))`, and the version. Version
/// [`u32::MAX`] is frozen.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ModuleMetadata {
    Immutable,
    Updatable {
        version: u32,
        signature_scheme: SignatureScheme,
        public_key: ByteBuf,
        signature: ByteBuf,
    },
}

pub type ModuleMetadataResult = Result<ModuleMetadata, Error>;

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct PublicKeyRequest {
    pub vk: ByteBuf,
    /// 32-byte public label mixed into each scheme's signing-key derivation. Any caller may use
    /// any nonce; a signature attests that this module produced this stdout, not who asked for it.
    /// Any other length is rejected before a key is derived and is not charged. The same module,
    /// scheme, and nonce always yield the same key. A different nonce yields a different key.
    pub signing_nonce: ByteBuf,
    /// Set of signature schemes to derive public keys for. At least one is required. An empty set
    /// is rejected before any key is derived and is not charged. Encoded in Candid as
    /// `vec SignatureScheme`; order does not matter and repeated wire entries deduplicate.
    pub schemes: BTreeSet<SignatureScheme>,
}

/// Nonce-scoped public keys for a deployed module together with a canister-wide attestation.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyResponse {
    /// Map from each requested scheme to its public key, encoded in Candid as
    /// `vec record { SignatureScheme; blob }` ordered by ascending UTF-8 byte order of
    /// [`SignatureScheme::id`].
    pub keys: BTreeMap<SignatureScheme, ByteBuf>,
    /// 1280-byte Falcon-1024 (`fn-dsa-1024-v0-4-0`, `HASH_ID_RAW`, context `teevm/v0/public-keys`)
    /// signature from the canister's attestation key (returned by `attestation_key`) over:
    ///
    /// `vk (32) || signing_nonce (32) || u8(canister_id.len()) || canister_id || u8(keys.len()) || (u8(scheme_id.len()) || scheme_id || u16be(key.len()) || key)...`
    ///
    /// with map entries ordered by ascending UTF-8 byte order of `scheme_id` (`ecdsa-secp256k1`,
    /// `ed25519`, `fn-dsa-1024-v0-4-0`, `schnorr-secp256k1`), where `canister_id` is
    /// `Principal::as_slice()` and `scheme_id` is the UTF-8 bytes of [`SignatureScheme::id`]. The
    /// keys are deterministic: identical `(canister_id, vk, signing_nonce, schemes)` under the
    /// same `S` always yield the same keys map regardless of Candid wire order. The attestation
    /// signature is hedged with that call's consensus `raw_rand`, so a repeated call signs the
    /// same message with a fresh signature.
    ///
    /// Verifiers supply their own expected `canister_id`, `vk`, and `signing_nonce`,
    /// verify that `keys` contains the expected schemes, and check each key's length against its scheme.
    /// An output signature does not carry a module kind: an immutable program is checked by
    /// comparing `vk` with BLAKE3 of the program binary.
    /// Before trusting the pinned verifying key from a certified `attestation_key` call, verifiers
    /// pin the canister principal and verify its `module_hash` and controller set.
    ///
    /// Trust assumption: the attestation key identifies `(canister_id, vetkd_key_name, S)`, not
    /// code. It survives upgrades and a same-`S` reinstall reproduces it, so a bad upgrade keeps
    /// the same pin; the controller set is part of the trust root and verifiers must re-check
    /// `module_hash` per release. Rotating `S` requires a reinstall and changes the pinned key.
    pub attestation: ByteBuf,
}

pub type PublicKeyResult = Result<PublicKeyResponse, Error>;

/// The canister-wide Falcon-1024 (`fn-dsa-1024-v0-4-0`) attestation verifying key together with
/// the IC state-tree certificate binding it to `/canister/<canister_id>/certified_data`.
///
/// Served from an uncharged query so anonymous callers cannot burn canister cycles on repeated
/// reads. Before trusting `public_key`, verifiers must verify `certificate` against the IC root
/// public key (checking subnet delegation and canister range for the pinned canister principal),
/// check `/canister/<canister_id>/certified_data` equals
/// `SHA-256("teevm/v0/certified-attestation-key" || public_key)`, and check the canister's
/// `module_hash` and controller set via certified state.
///
/// The key identifies the canister and `S`, not code: it survives upgrades and a same-`S`
/// reinstall reproduces it, so a bad upgrade keeps the same pin. The controller set is part of
/// the trust root, and verifiers should re-check `module_hash` (and re-fetch the pin after any
/// `S` rotation) on each release. Rotating `S` requires a reinstall and changes this key.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AttestationKeyResponse {
    /// 1793-byte Falcon-1024 (`fn-dsa-1024-v0-4-0`) verifying key that signs `public_keys`
    /// responses under context `teevm/v0/public-keys`.
    pub public_key: ByteBuf,
    /// CBOR-encoded IC state-tree certificate (`ic_cdk::api::data_certificate()`) certifying
    /// `/canister/<canister_id>/certified_data = SHA-256("teevm/v0/certified-attestation-key" || public_key)`.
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
    /// Prepare nonce: selects the HPKE input key. It is not a signing nonce and it is not the
    /// guest PRNG seed.
    pub nonce: ByteBuf,
    /// Private input sealed to the key `prepare` returns for the same `vk` and `nonce`,
    /// with this caller's principal in the HPKE `info`.
    pub encrypted_input: ByteBuf,
    /// Set of signature schemes to sign stdout with. At least one is required. An empty set is
    /// rejected before the guest starts and is not charged. Encoded in Candid as
    /// `vec SignatureScheme`; order does not matter and repeated wire entries deduplicate.
    pub schemes: BTreeSet<SignatureScheme>,
    /// 32-byte public label mixed into each scheme's signing-key derivation, the same nonce
    /// `public_keys` uses. Any caller may use any nonce; not binding it to the caller is
    /// intentional, because a signature attests that this module produced this stdout, not who
    /// asked for it. Any other length is rejected before the guest starts and is not charged. It
    /// is not the prepare nonce, not stdin, not argv, and not the guest PRNG seed.
    pub signing_nonce: ByteBuf,
    /// Optional expected stdout. Required and must be 32 bytes, and not zero modulo the secp256k1
    /// order, when `schemes` includes [`SignatureScheme::Ecdsa_Secp256k1`]. That rules out 32 zero
    /// bytes and the 32-byte encoding of the order. For other schemes, if present, it may be up to
    /// the stdout limit. A missing ECDSA value, an out-of-bounds length, or a zero scalar with
    /// ECDSA is rejected before the guest starts and is not charged. It is not passed to the
    /// guest. Whenever `committed` is provided, the guest's stdout must equal these exact bytes
    /// after the guest finishes or the run fails with no signature, regardless of scheme.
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

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum HedgeState {
    /// The provisioning key is still being drawn; retry shortly.
    WaitingForProvisioningKey,
    /// `provisioning_key` returns the key to seal S to.
    AwaitingSecret,
    /// S is set. Rotating it requires a reinstall.
    Ready,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HedgeStatus {
    pub state: HedgeState,
    /// `BLAKE3-KDF("teevm/v0/hedge-check", S)`, set when `state` is `Ready`.
    pub check_value: Option<ByteBuf>,
}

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
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    pub deploy_base: u64,
    /// Per byte of raw Wasm. 100 is $1.00 per MB of 10⁶ bytes, and 50 is $0.50.
    pub deploy_per_byte: u64,
    pub prepare: u64,
    pub public_key: u64,
    pub run_base: u64,
    /// Numerator of the instruction price, in microcents. The term is
    /// `ceil(instructions * numerator / denominator)`.
    pub run_instruction_numerator: u64,
    /// Denominator of the instruction price. 1,000,000 instructions is one megacycle.
    pub run_instruction_denominator: u64,
}

/// The prices teeVM charges. Only a new build changes them.
pub const PRICES: Prices = Prices {
    deploy_base: 70 * CENT,
    deploy_per_byte: DOLLAR / 1_000_000,
    prepare: CENT,
    public_key: CENT,
    run_base: 10 * CENT,
    run_instruction_numerator: 25_000,
    run_instruction_denominator: 1_000_000,
};

const _: () = assert!(PRICES.run_instruction_denominator > 0);
const _: () = assert!(PRICES.run(MAX_RUN_INSTRUCTIONS) == PRICES.run_base + 10 * DOLLAR);
const _: () = assert!(PRICES.public_keys(MAX_RUN_INSTRUCTIONS) == 10 * DOLLAR);

impl Prices {
    pub const fn deploy(&self, wasm_len: usize) -> u64 {
        let total = self.deploy_base as u128 + self.deploy_per_byte as u128 * wasm_len as u128;
        fit_u64(total)
    }

    /// The instruction term `ceil(instructions * numerator / denominator)`, rounded up so a
    /// fraction of a microcent is not free. `numerator * instructions` is computed in 128 bits.
    pub const fn instruction_term(&self, instructions: u64) -> u64 {
        let term = (self.run_instruction_numerator as u128 * instructions as u128)
            .div_ceil(self.run_instruction_denominator as u128);
        fit_u64(term)
    }

    /// The base plus the instruction term, rounded up so a fraction of a microcent is not free.
    /// `numerator * instructions` is computed in 128 bits, then the price is returned as `u64`.
    pub const fn run(&self, instructions: u64) -> u64 {
        fit_u64(self.run_base as u128 + self.instruction_term(instructions) as u128)
    }

    /// The `public_keys` price for `instructions`: the instruction term with a floor of
    /// `public_key`.
    pub const fn public_keys(&self, instructions: u64) -> u64 {
        let term = self.instruction_term(instructions);
        if term > self.public_key { term } else { self.public_key }
    }

    /// `run(instructions)` when that price fits in the ledger's `i64` balance, otherwise `None`.
    pub const fn reservation(&self, instructions: u64) -> Option<u64> {
        let cap = self.run(instructions);
        if cap > i64::MAX as u64 { None } else { Some(cap) }
    }

    /// `public_keys(instructions)` when that price fits in the ledger's `i64` balance, otherwise
    /// `None`.
    pub const fn public_keys_reservation(&self, instructions: u64) -> Option<u64> {
        let cap = self.public_keys(instructions);
        if cap > i64::MAX as u64 { None } else { Some(cap) }
    }
}

const fn fit_u64(total: u128) -> u64 {
    assert!(total <= u64::MAX as u128, "price fits in u64");
    total as u64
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
    /// reservation first and credits back the unused part, so the caller pays the base fee plus
    /// the instructions used. `provision` returns it when the sealed hedge secret does not open.
    DecryptionFailed,
    GuestFailed(String),
    OutputTooLarge,
    /// The guest's stdout does not meet a requested scheme's requirement (e.g. ECDSA requires
    /// exactly 32 bytes).
    InvalidOutput(String),
    /// Paid methods refuse the anonymous principal. The hedge methods refuse every non-controller.
    Unauthorized(String),
    /// The ledger has no account for the caller. The caller must buy credits or be granted them.
    NoCreditAccount,
    /// teeVM could not check or charge the call through the ledger, the run's reservation does not
    /// fit in a 64-bit balance, or the charge would take the balance below zero. Nothing was
    /// charged, except on a gzipped `deploy` whose second (per-byte) charge fails after
    /// `deploy_base` was already debited; in that case `deploy_base` stays charged. A credit that
    /// fails after decryption or the guest still returns that result; this variant is not used for
    /// that.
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
                prepare: 1_000_000,
                public_key: 1_000_000,
                run_base: 10_000_000,
                run_instruction_numerator: 25_000,
                run_instruction_denominator: 1_000_000,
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
        assert_eq!(prices.prepare, cents(1));
        assert_eq!(prices.public_key, cents(1));
        assert_eq!(prices.run(0), cents(10), "the base stands with no instructions");
        assert_eq!(prices.run(1), cents(10) + 1, "a fraction of a microcent rounds up");
        assert_eq!(prices.run(40), cents(10) + 1, "40 instructions are one microcent");
        assert_eq!(prices.run(41), cents(10) + 2);
        assert_eq!(
            prices.run(1_000_000),
            cents(10) + 25_000,
            "$0.000250 per million instructions"
        );
        assert_eq!(prices.reservation(MAX_RUN_INSTRUCTIONS), Some(1_010_000_000));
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
    fn the_instruction_product_is_widened_before_it_is_divided() {
        // `(1 << 32) * (1 << 32)` does not fit in `u64`. Dividing that product by `1 << 32`
        // does, and a wrapping multiply would return 0.
        let prices = Prices {
            run_base: 0,
            run_instruction_numerator: 1 << 32,
            run_instruction_denominator: 1 << 32,
            ..PRICES
        };
        assert_eq!(prices.run(1 << 32), 1 << 32);
        assert_eq!(prices.reservation(1 << 32), Some(1 << 32));
    }
}
