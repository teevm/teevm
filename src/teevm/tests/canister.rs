//! End-to-end tests of the canister on PocketIC, with a real vetKD test key and the credit ledger.
//!
//! They need the canister, ledger, and guest builds; `scripts/test.sh` builds them and runs
//! everything.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    ops::Neg,
    path::PathBuf,
    time::Duration,
};

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    consensus::{deserialize, serialize},
    hashes::{Hash as _, hash160, sha256},
    key::XOnlyPublicKey,
    locktime::absolute::LockTime,
    opcodes::all::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160},
    script::Builder as ScriptBuilder,
    secp256k1::{self, Message, PublicKey as SecpPublicKey, ecdsa::Signature as SecpSignature, schnorr},
    sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash, TaprootBuilder},
    transaction::Version,
};
use bitcoinconsensus::Utxo;
use candid::{CandidType, Deserialize, Int, Nat, Principal, decode_one, encode_args, encode_one};
use flate2::{Compression, write::GzEncoder};
use fn_dsa::{DOMAIN_NONE, DomainContext, HASH_ID_RAW, VerifyingKey as _, VerifyingKey1024};
use hpke::{
    Deserializable, HpkeError, Kem as _, OpModeS, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::{MlKem1024P384, X25519HkdfSha256},
};
use p384::{
    AffinePoint,
    elliptic_curve::sec1::{FromSec1Point, ToSec1Point},
};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, RejectResponse, query_candid, query_candid_as,
    update_candid_as,
};
use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use teevm::{
    MAX_DECOMPRESSED_WASM_BYTES,
    api::{
        AttestationKeyResponse, AttestationKeyResult, DeployRequest, DeployResponse, DeployResult, Error, HedgeState,
        HedgeStatus, HedgeStatusResult, InitArgs, MAX_RUN_INSTRUCTIONS, ModuleMetadata, ModuleMetadataRequest,
        ModuleMetadataResult, PRICES, PrepareError, PrepareRequest, PrepareResponse, PrepareResult, Prices,
        ProvisionResult, ProvisioningKeyResult, PublicKeyRequest, PublicKeyResponse, PublicKeyResult, RunRequest,
        RunResponse, RunResult, SignatureScheme, Signed,
    },
    envelope, hedge, module_hash,
    program::{self, FROZEN_VERSION},
    signing,
};
use teevm_ledger_api::{
    BalanceResult, CENT, DOLLAR, Error as LedgerError, GrantRequest, LEDGER_ID_VAR, SettleRequest, TEEVM_ID_VAR,
};

const KEY_NAME: &str = "test_key_1";
const SECRET: &[u8] = b"correct horse battery staple";

/// The operator's hedge secret S that [`TeeVm::install`] provisions.
const TEST_HEDGE_SECRET: [u8; 32] = [0x11; 32];
/// Default signing nonce for tests that do not compare two nonces. It is not the prepare nonce.
const SIGNING_NONCE: [u8; 32] = [0x51; 32];
/// `BLAKE3-KDF("teevm/v0/hedge-check", TEST_HEDGE_SECRET)`, pinned in the hedge spec.
const TEST_HEDGE_CHECK: &str = "9d5eafac1c55ca76d5e2bdf178d9d57be3e678c18dce73367b4a0cb326ee6d4e";
const OTHER_HEDGE_SECRET: [u8; 32] = [0x22; 32];

/// A WASI command that copies stdin to stdout.
const CAT: &str = r#"(module
    (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start")
        (local $n i32)
        (loop $copy
            (i32.store (i32.const 0) (i32.const 64))
            (i32.store (i32.const 4) (i32.const 1024))
            (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
            (local.set $n (i32.load (i32.const 8)))
            (if (local.get $n)
                (then
                    (i32.store (i32.const 4) (local.get $n))
                    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                    (br $copy))))))"#;

/// A WASI command that prints `argv`, which is `guest` and a trailing NUL.
const ARGV: &str = r#"(module
    (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_get" (func $get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start")
        (if (call $sizes (i32.const 0) (i32.const 4)) (then unreachable))
        (if (call $get (i32.const 8) (i32.const 64)) (then unreachable))
        (i32.store (i32.const 16) (i32.const 64))
        (i32.store (i32.const 20) (i32.load (i32.const 4)))
        (drop (call $fd_write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24)))))"#;

/// A WASI command that prints stdin (up to 256 bytes) XORed with as many `random_get` bytes.
const XOR_PAD: &str = r#"(module
    (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func (export "_start")
        (local $n i32) (local $i i32)
        (i32.store (i32.const 0) (i32.const 1024))
        (i32.store (i32.const 4) (i32.const 256))
        (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
        (local.set $n (i32.load (i32.const 8)))
        (drop (call $random_get (i32.const 2048) (local.get $n)))
        (block $done
            (loop $xor
                (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
                (i32.store8 (i32.add (i32.const 1024) (local.get $i))
                    (i32.xor (i32.load8_u (i32.add (i32.const 1024) (local.get $i)))
                             (i32.load8_u (i32.add (i32.const 2048) (local.get $i)))))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $xor)))
        (i32.store (i32.const 4) (local.get $n))
        (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

/// A WASI command that reads the realtime and monotonic clocks twice each and prints the four
/// little-endian times. A failed read traps.
const CLOCKS: &str = r#"(module
    (import "wasi_snapshot_preview1" "clock_time_get" (func $time (param i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (func $read (param $id i32) (param $out i32)
        (if (call $time (local.get $id) (i64.const 1) (local.get $out)) (then unreachable)))
    (func (export "_start")
        (call $read (i32.const 0) (i32.const 64))
        (call $read (i32.const 1) (i32.const 72))
        (call $read (i32.const 0) (i32.const 80))
        (call $read (i32.const 1) (i32.const 88))
        (i32.store (i32.const 0) (i32.const 64))
        (i32.store (i32.const 4) (i32.const 32))
        (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

/// A WASI command that never exits.
const SPIN: &str = r#"(module (memory (export "memory") 1) (func (export "_start") (loop $l (br $l))))"#;

/// A WASI command that counts down from two million and prints nothing.
const COUNTDOWN: &str = r#"(module
    (memory (export "memory") 1)
    (func (export "_start") (local $n i32)
        (local.set $n (i32.const 2000000))
        (loop $l (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))))"#;

fn artifact(env: &str, relative: &str) -> Vec<u8> {
    let path = std::env::var_os(env).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(relative)
    });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set {env}",
            path.display()
        )
    })
}

fn canister_wasm() -> Vec<u8> {
    artifact("TEEVM_WASM", "wasm32-unknown-unknown/release/teevm.wasm")
}

fn ledger_wasm() -> Vec<u8> {
    artifact("TEEVM_LEDGER_WASM", "wasm32-unknown-unknown/release/teevm_ledger.wasm")
}

/// The ledger at `8719e40`. Its `charge` still applies below zero, and it has no `settle`.
fn ledger_base_wasm() -> Vec<u8> {
    artifact(
        "TEEVM_LEDGER_BASE_WASM",
        "wasm32-unknown-unknown/release/teevm_ledger_8719e40.wasm",
    )
}

/// Reads a preimage on stdin and prints its SHA-256.
fn sha256_guest() -> Vec<u8> {
    artifact("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm")
}

/// Computes Bitcoin BIP-143 and BIP-341/342 sighashes from stdin and prints the 32-byte digest.
fn btc_sighash_guest() -> Vec<u8> {
    artifact("BTC_SIGHASH_WASM", "wasm32-wasip1/release/btc-sighash.wasm")
}

fn init_args() -> InitArgs {
    InitArgs {
        vetkd_key_name: KEY_NAME.to_string(),
    }
}

fn bytes(slice: &[u8]) -> ByteBuf {
    ByteBuf::from(slice.to_vec())
}

fn principal(tag: u8) -> Principal {
    Principal::self_authenticating([tag])
}

fn cents(n: i128) -> i128 {
    n * i128::from(CENT)
}

/// The reservation taken before a guest starts: the base plus the instruction term at
/// [`MAX_RUN_INSTRUCTIONS`].
fn run_cap() -> i128 {
    i128::from(PRICES.run(MAX_RUN_INSTRUCTIONS))
}

fn reservation() -> u64 {
    u64::try_from(run_cap()).expect("the reservation fits in a u64")
}

/// `charge` refused because the debit would leave a negative balance.
fn uncovered() -> Error {
    Error::BillingFailed("the balance would be below zero".to_string())
}

fn hedge_already_set() -> Error {
    Error::InvalidArgument("hedge secret already set".to_string())
}

fn awaiting_secret() -> HedgeStatus {
    HedgeStatus {
        state: HedgeState::AwaitingSecret,
        check_value: None,
    }
}

fn test_secret_ready() -> HedgeStatus {
    HedgeStatus {
        state: HedgeState::Ready,
        check_value: Some(ByteBuf::from(hex::decode(TEST_HEDGE_CHECK).unwrap())),
    }
}

fn seal_hedge_secret(provisioning_key: &[u8], canister: Principal, secret: &[u8]) -> Vec<u8> {
    hedge::seal_provision(
        provisioning_key,
        canister.as_slice(),
        secret,
        &mut ChaCha20Rng::from_seed([0x33; 32]),
    )
    .unwrap()
}

fn assert_guest_hit_instruction_limit(result: RunResult) {
    assert_eq!(
        result,
        Err(Error::GuestFailed("the guest hit the instruction limit".to_string()))
    );
}

struct TeeVm {
    pic: PocketIc,
    id: Principal,
    ledger: Principal,
    /// Controls both canisters.
    controller: Principal,
    /// The funded identity the helpers without `_as` call as.
    user: Principal,
}

impl TeeVm {
    fn install() -> Self {
        Self::install_with(canister_wasm(), ledger_wasm())
    }

    /// Installs, provisions [`TEST_HEDGE_SECRET`], and waits until teeVM is ready.
    fn install_with(wasm: Vec<u8>, ledger_module: Vec<u8>) -> Self {
        let teevm = Self::install_with_unprovisioned(wasm, ledger_module);
        teevm.provision_and_wait(&TEST_HEDGE_SECRET);
        teevm
    }

    fn install_unprovisioned() -> Self {
        Self::install_with_unprovisioned(canister_wasm(), ledger_wasm())
    }

    fn install_unprovisioned_with_key_name(vetkd_key_name: &str) -> Self {
        Self::install_with_unprovisioned_and_key_name(canister_wasm(), ledger_wasm(), vetkd_key_name, None)
    }

    /// Installs and provisions teeVM with exactly `cycles`, not the usual 100T plus another 100T.
    fn install_with_cycle_budget(cycles: u128) -> Self {
        let teevm =
            Self::install_with_unprovisioned_and_key_name(canister_wasm(), ledger_wasm(), KEY_NAME, Some(cycles));
        teevm.provision_and_wait(&TEST_HEDGE_SECRET);
        teevm
    }

    /// Installs teeVM with its ledger, each told the other's ID the way `icp deploy` does it, and
    /// grants [`TeeVm::user`] $1,000. Sets no S and runs no round after the install.
    fn install_with_unprovisioned(wasm: Vec<u8>, ledger_module: Vec<u8>) -> Self {
        Self::install_with_unprovisioned_and_key_name(wasm, ledger_module, KEY_NAME, None)
    }

    fn install_with_unprovisioned_and_key_name(
        wasm: Vec<u8>,
        ledger_module: Vec<u8>,
        vetkd_key_name: &str,
        teevm_cycles: Option<u128>,
    ) -> Self {
        let pic = PocketIcBuilder::new()
            .with_test_threshold_keys_subnet()
            .with_application_subnet()
            .build();
        let controller = principal(0xC0);
        let id = match teevm_cycles {
            None => {
                let id = pic.create_canister_with_settings(Some(controller), None);
                pic.add_cycles(id, 100_000_000_000_000);
                id
            }
            Some(cycles) => pic
                .create_canister_with_params(
                    Some(controller),
                    pocket_ic::CreateCanisterParams {
                        cycles: Some(cycles),
                        ..Default::default()
                    },
                )
                .expect("create teeVM"),
        };
        let ledger = pic.create_canister_with_settings(Some(controller), None);
        let teevm = Self {
            pic,
            id,
            ledger,
            controller,
            user: principal(0x05),
        };
        teevm.set_env_var(id, LEDGER_ID_VAR, Some(ledger));
        teevm.set_env_var(ledger, TEEVM_ID_VAR, Some(id));
        teevm
            .pic
            .install_canister(ledger, ledger_module, encode_args(()).unwrap(), Some(controller));
        teevm.grant(teevm.user, 1_000 * DOLLAR).unwrap();
        let args = InitArgs {
            vetkd_key_name: vetkd_key_name.to_string(),
        };
        teevm
            .pic
            .install_canister(id, wasm, encode_one(args).unwrap(), Some(controller));
        teevm
    }

    /// Sets `canister`'s only environment variable, or removes it.
    fn set_env_var(&self, canister: Principal, name: &str, value: Option<Principal>) {
        let variables = value.map(|value| EnvironmentVariable {
            name: name.to_string(),
            value: value.to_text(),
        });
        let settings = CanisterSettings {
            environment_variables: Some(variables.into_iter().collect()),
            ..CanisterSettings::default()
        };
        self.pic
            .update_canister_settings(canister, Some(self.controller), settings)
            .unwrap();
    }

    fn grant(&self, account: Principal, amount: u64) -> BalanceResult {
        self.grant_as(self.controller, account, amount)
    }

    fn grant_as(&self, sender: Principal, account: Principal, amount: u64) -> BalanceResult {
        let request = GrantRequest {
            account,
            amount: Nat::from(amount),
        };
        update_candid_as::<_, (BalanceResult,)>(&self.pic, self.ledger, sender, "grant", (request,))
            .unwrap()
            .0
    }

    /// The account's ledger balance in microcents, read as the ledger's controller.
    fn credits(&self, account: Principal) -> Option<i128> {
        let balance =
            query_candid_as::<_, (BalanceResult,)>(&self.pic, self.ledger, self.controller, "balance_of", (account,))
                .unwrap()
                .0;
        match balance {
            Ok(balance) => Some(i128::from(i64::try_from(balance.0).expect("a balance fits in an i64"))),
            Err(LedgerError::NoAccount) => None,
            Err(error) => panic!("a controller reads every balance: {error:?}"),
        }
    }

    /// teeVM holds no open reservation for `account`. A settle of one microcent is the smallest
    /// charge that could still be sitting there.
    fn assert_nothing_reserved(&self, account: Principal) {
        let request = SettleRequest {
            account,
            reserved: Nat::from(1u64),
            used: Nat::from(0u64),
        };
        let result = update_candid_as::<_, (BalanceResult,)>(&self.pic, self.ledger, self.id, "settle", (request,))
            .unwrap()
            .0;
        assert!(
            matches!(result, Err(LedgerError::InvalidArgument(_))),
            "teeVM still holds a reservation for {account}: {result:?}"
        );
    }

    fn prices(&self) -> Prices {
        query_candid::<_, (Prices,)>(&self.pic, self.id, "prices", ())
            .unwrap()
            .0
    }

    /// Waits for the decryption key, which a timer fetches after install and upgrade. teeVM is
    /// ready once it holds that key and S.
    fn wait_until_ready(&self) {
        for _ in 0..100 {
            match self.prepare(&[0; 32], &[0; 32]) {
                Err(PrepareError {
                    error: Error::NotReady, ..
                }) => self.pic.tick(),
                _ => return,
            }
        }
        panic!("the decryption key never arrived");
    }

    fn upgrade(&self, args: Vec<u8>) -> Result<(), RejectResponse> {
        self.upgrade_to(canister_wasm(), args)?;
        self.wait_until_ready();
        Ok(())
    }

    /// Upgrades without waiting until ready.
    fn upgrade_to(&self, wasm: Vec<u8>, args: Vec<u8>) -> Result<(), RejectResponse> {
        self.pic.upgrade_canister(self.id, wasm, args, Some(self.controller))
    }

    /// Wipes stable memory, S included, and installs again. Runs no round after the install.
    fn reinstall(&self, wasm: Vec<u8>, args: Vec<u8>) {
        self.pic
            .reinstall_canister(self.id, wasm, args, Some(self.controller))
            .unwrap();
    }

    fn provisioning_key(&self) -> ProvisioningKeyResult {
        self.provisioning_key_as(self.controller)
    }

    fn provisioning_key_as(&self, sender: Principal) -> ProvisioningKeyResult {
        update_candid_as::<_, (ProvisioningKeyResult,)>(&self.pic, self.id, sender, "provisioning_key", ())
            .unwrap()
            .0
    }

    fn provision(&self, sealed: &[u8]) -> ProvisionResult {
        self.provision_as(self.controller, sealed)
    }

    fn provision_as(&self, sender: Principal, sealed: &[u8]) -> ProvisionResult {
        update_candid_as::<_, (ProvisionResult,)>(&self.pic, self.id, sender, "provision", (bytes(sealed),))
            .unwrap()
            .0
    }

    fn hedge_status(&self) -> HedgeStatusResult {
        self.hedge_status_as(self.controller)
    }

    fn hedge_status_as(&self, sender: Principal) -> HedgeStatusResult {
        update_candid_as::<_, (HedgeStatusResult,)>(&self.pic, self.id, sender, "hedge_status", ())
            .unwrap()
            .0
    }

    /// The provisioning public key, drawn on demand by `provisioning_key`.
    fn wait_for_provisioning_key(&self) -> Vec<u8> {
        for _ in 0..100 {
            match self.provisioning_key() {
                Ok(key) => return key.into_vec(),
                Err(Error::NotReady) => self.pic.tick(),
                Err(error) => panic!("provisioning_key failed: {error:?}"),
            }
        }
        panic!("the provisioning key was never drawn");
    }

    fn seal_secret(&self, provisioning_key: &[u8], secret: &[u8]) -> Vec<u8> {
        seal_hedge_secret(provisioning_key, self.id, secret)
    }

    fn provision_secret(&self, secret: &[u8; 32]) -> HedgeStatus {
        let provisioning_key = self.wait_for_provisioning_key();
        self.provision(&self.seal_secret(&provisioning_key, secret))
            .expect("provision")
    }

    fn provision_and_wait(&self, secret: &[u8; 32]) -> HedgeStatus {
        let status = self.provision_secret(secret);
        self.wait_until_ready();
        status
    }

    /// Submits `calls` as `sender` and runs one round. Panics on a call that has not finished, as a
    /// call that awaits a vetKey from the key subnet has not.
    fn in_one_round<const N: usize>(&self, sender: Principal, calls: [(&str, Vec<u8>); N]) -> [Vec<u8>; N] {
        let submitted =
            calls.map(|(method, arg)| (method, self.pic.submit_call(self.id, sender, method, arg).unwrap()));
        self.pic.tick();
        submitted.map(|(method, id)| {
            self.pic
                .ingress_status(id)
                .unwrap_or_else(|| panic!("{method} did not finish in one round"))
                .unwrap()
        })
    }

    /// `deploy`, `prepare`, `run`, and `public_keys` for `vk` all fail with `error`, uncharged.
    /// They run in one round, so no key arrives between them.
    fn assert_refused_before_charge(&self, vk: &[u8; 32], error: &Error) {
        let nonce = [0x5a; 32];
        let guest = sha256_guest();
        let deploy = DeployRequest {
            wasm_module: bytes(&guest),
            vk: bytes(&module_hash(&guest)),
            signed: None,
        };
        let prepare = PrepareRequest {
            vk: bytes(vk),
            nonce: bytes(&nonce),
        };
        let run = RunRequest {
            vk: bytes(vk),
            nonce: bytes(&nonce),
            encrypted_input: bytes(&[0; 64]),
            schemes: BTreeSet::from(SignatureScheme::ALL),
            signing_nonce: bytes(&SIGNING_NONCE),
            committed: Some(bytes(&[0x44; 32])),
        };
        let public_keys = PublicKeyRequest {
            vk: bytes(vk),
            signing_nonce: bytes(&SIGNING_NONCE),
            schemes: BTreeSet::from(SignatureScheme::ALL),
        };
        let balance = self.credits(self.user);
        let [deploy, prepare, run, public_keys] = self.in_one_round(
            self.user,
            [
                ("deploy", encode_one(deploy).unwrap()),
                ("prepare", encode_one(prepare).unwrap()),
                ("run", encode_one(run).unwrap()),
                ("public_keys", encode_one(public_keys).unwrap()),
            ],
        );
        assert_eq!(
            decode_one::<DeployResult>(&deploy).unwrap(),
            Err(error.clone()),
            "deploy"
        );
        assert_eq!(
            decode_one::<PrepareResult>(&prepare).unwrap(),
            Err(PrepareError {
                error: error.clone(),
                encryption_key: None,
            }),
            "prepare"
        );
        assert_eq!(decode_one::<RunResult>(&run).unwrap(), Err(error.clone()), "run");
        assert_eq!(
            decode_one::<PublicKeyResult>(&public_keys).unwrap(),
            Err(error.clone()),
            "public_keys"
        );
        assert_eq!(self.credits(self.user), balance, "a refused call is not charged");
    }

    fn deploy(&self, wasm: &[u8]) -> DeployResult {
        self.deploy_with_vk(self.user, wasm, &module_hash(wasm))
    }

    fn deploy_as(&self, sender: Principal, wasm: &[u8]) -> DeployResult {
        self.deploy_with_vk(sender, wasm, &module_hash(wasm))
    }

    fn deploy_with_vk(&self, sender: Principal, wasm: &[u8], vk: &[u8]) -> DeployResult {
        let request = DeployRequest {
            wasm_module: bytes(wasm),
            vk: bytes(vk),
            signed: None,
        };
        update_candid_as::<_, (DeployResult,)>(&self.pic, self.id, sender, "deploy", (request,))
            .unwrap()
            .0
    }

    fn attestation_key_response(&self) -> AttestationKeyResult {
        self.attestation_key_response_as(self.user)
    }

    fn attestation_key_response_as(&self, sender: Principal) -> AttestationKeyResult {
        query_candid_as::<_, (AttestationKeyResult,)>(&self.pic, self.id, sender, "attestation_key", ())
            .unwrap()
            .0
    }

    fn attestation_key(&self) -> Result<ByteBuf, Error> {
        self.attestation_key_as(self.user)
    }

    fn attestation_key_as(&self, sender: Principal) -> Result<ByteBuf, Error> {
        let response = self.attestation_key_response_as(sender)?;
        assert_certified_attestation_key(&response, self.id.as_slice());
        Ok(response.public_key)
    }

    fn public_keys(&self, vk: &[u8], schemes: &[SignatureScheme]) -> PublicKeyResult {
        self.public_keys_for(self.user, vk, &SIGNING_NONCE, schemes)
    }

    fn public_keys_as(&self, sender: Principal, vk: &[u8], schemes: &[SignatureScheme]) -> PublicKeyResult {
        self.public_keys_for(sender, vk, &SIGNING_NONCE, schemes)
    }

    fn public_keys_for(
        &self,
        sender: Principal,
        vk: &[u8],
        signing_nonce: &[u8],
        schemes: &[SignatureScheme],
    ) -> PublicKeyResult {
        let request = PublicKeyRequest {
            vk: bytes(vk),
            signing_nonce: bytes(signing_nonce),
            schemes: schemes.iter().copied().collect(),
        };
        update_candid_as::<_, (PublicKeyResult,)>(&self.pic, self.id, sender, "public_keys", (request,))
            .unwrap()
            .0
    }

    fn public_key(&self, vk: &[u8], scheme: SignatureScheme) -> Result<ByteBuf, Error> {
        self.public_key_as(self.user, vk, scheme)
    }

    fn public_key_as(&self, sender: Principal, vk: &[u8], scheme: SignatureScheme) -> Result<ByteBuf, Error> {
        self.public_keys_as(sender, vk, &[scheme]).map(|mut response| {
            assert_eq!(response.keys.len(), 1, "one scheme returns one public key");
            response
                .keys
                .remove(&scheme)
                .expect("one scheme returns its own public key")
        })
    }

    fn prepare(&self, vk: &[u8], nonce: &[u8]) -> PrepareResult {
        self.prepare_as(self.user, vk, nonce)
    }

    fn prepare_as(&self, sender: Principal, vk: &[u8], nonce: &[u8]) -> PrepareResult {
        let request = PrepareRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
        };
        update_candid_as::<_, (PrepareResult,)>(&self.pic, self.id, sender, "prepare", (request,))
            .unwrap()
            .0
    }

    fn run(&self, request: RunRequest) -> RunResult {
        self.run_as(self.user, request)
    }

    fn run_as(&self, sender: Principal, request: RunRequest) -> RunResult {
        self.run_raw(sender, request).expect("run was rejected")
    }

    fn run_raw(&self, sender: Principal, request: RunRequest) -> Result<RunResult, RejectResponse> {
        update_candid_as::<_, (RunResult,)>(&self.pic, self.id, sender, "run", (request,)).map(|(result,)| result)
    }

    /// The client flow: get the encryption key, seal the private input to it, run.
    fn prove(&self, vk: &[u8; 32], nonce: &[u8; 32], private_input: &[u8], scheme: SignatureScheme) -> RunResult {
        self.prove_with(vk, nonce, private_input, &[scheme])
    }

    /// Signs `scheme`. When it is ECDSA, `digest` is the precommit and must be what the guest prints.
    fn prove_digest(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        scheme: SignatureScheme,
        digest: &[u8],
    ) -> RunResult {
        if scheme == SignatureScheme::Ecdsa_Secp256k1 {
            self.prove_precommit(vk, nonce, private_input, scheme, digest)
        } else {
            self.prove(vk, nonce, private_input, scheme)
        }
    }

    /// Like [`Self::prove`], and precommits `committed` (required for ECDSA).
    fn prove_precommit(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        scheme: SignatureScheme,
        committed: &[u8],
    ) -> RunResult {
        self.run(self.sealed_signing(
            self.user,
            vk,
            nonce,
            private_input,
            &[scheme],
            &SIGNING_NONCE,
            Some(committed),
        ))
    }

    fn prove_with(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        schemes: &[SignatureScheme],
    ) -> RunResult {
        self.prove_with_precommit(vk, nonce, private_input, schemes, None)
    }

    fn prove_with_precommit(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        schemes: &[SignatureScheme],
        committed: Option<&[u8]>,
    ) -> RunResult {
        self.run(self.sealed_signing(self.user, vk, nonce, private_input, schemes, &SIGNING_NONCE, committed))
    }

    fn sealed_request(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        scheme: SignatureScheme,
    ) -> RunRequest {
        self.sealed_request_with(vk, nonce, private_input, &[scheme])
    }

    fn sealed_request_with(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        schemes: &[SignatureScheme],
    ) -> RunRequest {
        self.sealed_for(self.user, vk, nonce, private_input, schemes)
    }

    /// Prepares as the funded user. The encryption key does not depend on the caller; the
    /// ciphertext is bound to `sender`, who must be the principal that calls `run`.
    fn sealed_request_as(
        &self,
        sender: Principal,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        scheme: SignatureScheme,
    ) -> RunRequest {
        self.sealed_for(sender, vk, nonce, private_input, &[scheme])
    }

    fn sealed_for(
        &self,
        sender: Principal,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        schemes: &[SignatureScheme],
    ) -> RunRequest {
        self.sealed_signing(sender, vk, nonce, private_input, schemes, &SIGNING_NONCE, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn sealed_signing(
        &self,
        sender: Principal,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        schemes: &[SignatureScheme],
        signing_nonce: &[u8; 32],
        committed: Option<&[u8]>,
    ) -> RunRequest {
        let PrepareResponse { encryption_key } = self.prepare(vk, nonce).expect("the module is deployed");
        RunRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
            encrypted_input: bytes(&seal(&encryption_key, vk, nonce, &sender, private_input)),
            schemes: schemes.iter().copied().collect(),
            signing_nonce: bytes(signing_nonce),
            committed: committed.map(bytes),
        }
    }
}

fn negate_p384_y(point: &mut [u8]) {
    let x = point[1..49].to_vec();
    let affine = AffinePoint::from_sec1_bytes(point).expect("uncompressed point on the curve");
    point.copy_from_slice(&affine.neg().to_uncompressed_point());
    assert_eq!(
        &point[1..49],
        x.as_slice(),
        "negation keeps x and replaces y with p - y"
    );
}

fn seal(encryption_key: &[u8], vk: &[u8; 32], nonce: &[u8; 32], caller: &Principal, plaintext: &[u8]) -> Vec<u8> {
    envelope::seal(
        encryption_key,
        vk,
        nonce,
        caller.as_slice(),
        plaintext,
        &mut ChaCha20Rng::from_seed(*nonce),
    )
    .unwrap()
}

/// Pre-caller-binding HPKE `info` (`"teevm/v0/private-input" || vk || nonce`), parameterized by
/// KEM so the current `MlKem1024P384` caller-binding test and the old-format X25519 rejection
/// test share one helper.
fn seal_without_caller<K: hpke::Kem>(
    encryption_key: &[u8],
    vk: &[u8; 32],
    nonce: &[u8; 32],
    plaintext: &[u8],
) -> Vec<u8> {
    let public_key = K::PublicKey::from_bytes(encryption_key).unwrap();
    let info = [b"teevm/v0/private-input".as_slice(), vk, nonce].concat();
    let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, K>(
        &OpModeS::Base,
        &public_key,
        &info,
        plaintext,
        &[],
        &mut ChaCha20Rng::from_seed(*nonce),
    )
    .unwrap();
    [encapped.to_bytes().as_slice(), ciphertext.as_slice()].concat()
}

fn vk_of(response: &DeployResponse) -> [u8; 32] {
    response.vk.as_slice().try_into().expect("vk is 32 bytes")
}

fn deployed_vk(teevm: &TeeVm, wasm: &[u8]) -> [u8; 32] {
    vk_of(&teevm.deploy(wasm).unwrap())
}

fn scheme_key(teevm: &TeeVm, vk: &[u8], scheme: SignatureScheme) -> ByteBuf {
    teevm.public_key(vk, scheme).expect("public key")
}

fn signature_follows_aux(scheme: SignatureScheme) -> bool {
    match scheme {
        SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Fn_Dsa_1024_V0_4_0 => true,
        SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Ed25519 => false,
    }
}

fn assert_repeated_signature(scheme: SignatureScheme, public_key: &[u8], message: &[u8], first: &[u8], again: &[u8]) {
    assert!(signing::verify(scheme, public_key, message, first), "{scheme:?}");
    assert!(signing::verify(scheme, public_key, message, again), "{scheme:?}");
    if signature_follows_aux(scheme) {
        assert_ne!(first, again, "{scheme:?}");
    } else {
        assert_eq!(first, again, "{scheme:?}");
    }
}

fn assert_same_keys_fresh_attestation(
    teevm: &TeeVm,
    vk: &[u8; 32],
    nonce: &[u8; 32],
    left: &PublicKeyResponse,
    right: &PublicKeyResponse,
) {
    assert_eq!(left.keys, right.keys);
    assert_ne!(left.attestation, right.attestation);
    let att = teevm.attestation_key().unwrap();
    for response in [left, right] {
        assert!(signing::verify_public_keys_attestation(
            &att,
            vk,
            nonce,
            teevm.id.as_slice(),
            &response.keys,
            &response.attestation,
        ));
    }
}

fn assert_signed(scheme: SignatureScheme, public_key: impl AsRef<[u8]>, response: &RunResponse) {
    let public_key = public_key.as_ref();
    assert_eq!(
        response.signatures.len(),
        1,
        "{scheme:?} should return one signature, got {}",
        response.signatures.len()
    );
    let signature = response
        .signatures
        .get(&scheme)
        .unwrap_or_else(|| panic!("{scheme:?} missing from signatures map"));
    assert!(!signature.is_empty(), "{scheme:?} signature is empty");
    assert!(
        signing::verify(scheme, public_key, &response.committed, signature),
        "{scheme:?} signature does not verify over raw stdout"
    );
}

fn expected_public_key_len(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => 33,
        SignatureScheme::Schnorr_Secp256k1 => 32,
        SignatureScheme::Ed25519 => 32,
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => 1793,
    }
}

#[test]
fn deploy_returns_the_vk_and_no_public_keys() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let absent = [0xab; 32];

    assert_eq!(
        teevm.public_key(&absent, SignatureScheme::Ed25519),
        Err(Error::ModuleNotFound)
    );

    let deployed = teevm.deploy(&guest).unwrap();
    let vk = vk_of(&deployed);
    assert_eq!(vk, module_hash(&guest));
    assert_eq!(teevm.deploy(&guest).unwrap(), deployed);

    for scheme in SignatureScheme::ALL {
        let key = teevm.public_key(&vk, scheme).unwrap();
        assert_eq!(key.len(), expected_public_key_len(scheme), "{scheme:?}");
        assert_eq!(teevm.public_key(&vk, scheme).unwrap(), key, "{scheme:?} is stable");
    }

    assert!(matches!(teevm.deploy(b"not wasm"), Err(Error::InvalidModule(_))));
    let not_wasi =
        wat::parse_str(r#"(module (import "env" "f" (func)) (memory (export "memory") 1) (func (export "_start")))"#)
            .unwrap();
    assert!(matches!(teevm.deploy(&not_wasi), Err(Error::InvalidModule(_))));
    let not_a_command = wat::parse_str(r#"(module (memory (export "memory") 1))"#).unwrap();
    assert!(matches!(teevm.deploy(&not_a_command), Err(Error::InvalidModule(_))));
}

#[test]
fn signing_nonce_selects_the_key_and_ecdsa_must_precommit() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let digest: [u8; 32] = Sha256::digest(SECRET).into();
    let nonce_a = [0x61; 32];
    let nonce_b = [0x62; 32];
    let scheme = SignatureScheme::Ed25519;

    let short_nonce = RunRequest {
        signing_nonce: bytes(&[0x11; 31]),
        ..teevm.sealed_request(&vk, &[1; 32], SECRET, scheme)
    };
    let missing_commit = teevm.sealed_signing(
        teevm.user,
        &vk,
        &[2; 32],
        SECRET,
        &[SignatureScheme::Ecdsa_Secp256k1],
        &nonce_a,
        None,
    );
    let bad_commit = teevm.sealed_signing(
        teevm.user,
        &vk,
        &[3; 32],
        SECRET,
        &[SignatureScheme::Ecdsa_Secp256k1],
        &nonce_a,
        Some(&[0x11; 31]),
    );
    let zero_commit = teevm.sealed_signing(
        teevm.user,
        &vk,
        &[0x30; 32],
        SECRET,
        &[SignatureScheme::Ecdsa_Secp256k1],
        &nonce_a,
        Some(&[0; 32]),
    );
    let order_commit = teevm.sealed_signing(
        teevm.user,
        &vk,
        &[0x31; 32],
        SECRET,
        &[SignatureScheme::Ecdsa_Secp256k1],
        &nonce_a,
        Some(&[
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
            0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
        ]),
    );
    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.public_keys_for(teevm.user, &vk, &[0x11; 31], &[scheme]),
        Err(Error::InvalidArgument(
            "signing_nonce must be 32 bytes, got 31".to_string()
        ))
    );
    assert_eq!(
        teevm.run(short_nonce),
        Err(Error::InvalidArgument(
            "signing_nonce must be 32 bytes, got 31".to_string()
        ))
    );
    assert_eq!(
        teevm.run(missing_commit),
        Err(Error::InvalidArgument(
            "committed is required for ecdsa-secp256k1".to_string()
        ))
    );
    assert_eq!(
        teevm.run(bad_commit),
        Err(Error::InvalidArgument(
            "committed must be 32 bytes for ecdsa-secp256k1, got 31".to_string()
        ))
    );
    assert_eq!(
        teevm.run(zero_commit),
        Err(Error::InvalidArgument(
            "committed must not be zero modulo the secp256k1 order for ecdsa-secp256k1".to_string()
        ))
    );
    assert_eq!(
        teevm.run(order_commit),
        Err(Error::InvalidArgument(
            "committed must not be zero modulo the secp256k1 order for ecdsa-secp256k1".to_string()
        ))
    );
    assert_eq!(teevm.credits(teevm.user), Some(balance), "bad requests are not charged");

    let att_key = teevm.attestation_key().unwrap();
    let resp_a = teevm
        .public_keys_for(teevm.user, &vk, &nonce_a, &SignatureScheme::ALL)
        .unwrap();
    let resp_a_again = teevm
        .public_keys_for(teevm.user, &vk, &nonce_a, &SignatureScheme::ALL)
        .unwrap();
    assert_same_keys_fresh_attestation(&teevm, &vk, &nonce_a, &resp_a, &resp_a_again);
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce_a,
        teevm.id.as_slice(),
        &resp_a.keys,
        &resp_a.attestation,
    ));
    let resp_b = teevm
        .public_keys_for(teevm.user, &vk, &nonce_b, &SignatureScheme::ALL)
        .unwrap();
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce_b,
        teevm.id.as_slice(),
        &resp_b.keys,
        &resp_b.attestation,
    ));
    let keys_a = &resp_a.keys;
    let keys_b = &resp_b.keys;
    assert_ne!(keys_a, keys_b);
    for check_scheme in SignatureScheme::ALL {
        assert_ne!(keys_a[&check_scheme], keys_b[&check_scheme], "{check_scheme:?}");
    }

    let signed = teevm
        .run(teevm.sealed_signing(teevm.user, &vk, &[4; 32], SECRET, &[scheme], &nonce_a, None))
        .unwrap();
    assert!(signing::verify(
        scheme,
        &keys_a[&scheme],
        &signed.committed,
        &signed.signatures[&scheme]
    ));
    assert!(!signing::verify(
        scheme,
        &keys_b[&scheme],
        &signed.committed,
        &signed.signatures[&scheme]
    ));

    for check_scheme in SignatureScheme::ALL {
        let before = teevm.credits(teevm.user).unwrap();
        let mismatch = teevm.sealed_signing(
            teevm.user,
            &vk,
            &[5; 32],
            SECRET,
            &[check_scheme],
            &nonce_a,
            Some(&[0x11; 32]),
        );
        assert!(
            matches!(teevm.run(mismatch), Err(Error::InvalidOutput(_))),
            "{check_scheme:?} must reject a mismatched committed"
        );
        let paid = before - teevm.credits(teevm.user).unwrap();
        assert!(
            paid > cents(10) && paid < run_cap(),
            "{check_scheme:?} mismatch is charged and refunded ({paid})"
        );
    }

    let matched = teevm
        .run(teevm.sealed_signing(
            teevm.user,
            &vk,
            &[6; 32],
            SECRET,
            &[SignatureScheme::Ecdsa_Secp256k1],
            &nonce_a,
            Some(&digest),
        ))
        .unwrap();
    assert_eq!(matched.committed.as_slice(), digest.as_slice());
    assert!(signing::verify(
        SignatureScheme::Ecdsa_Secp256k1,
        &keys_a[&SignatureScheme::Ecdsa_Secp256k1],
        &matched.committed,
        &matched.signatures[&SignatureScheme::Ecdsa_Secp256k1]
    ));
    assert!(!signing::verify(
        SignatureScheme::Ecdsa_Secp256k1,
        &keys_b[&SignatureScheme::Ecdsa_Secp256k1],
        &matched.committed,
        &matched.signatures[&SignatureScheme::Ecdsa_Secp256k1]
    ));

    let xor = deployed_vk(&teevm, &wat::parse_str(XOR_PAD).unwrap());
    let omitted = teevm
        .run(teevm.sealed_signing(teevm.user, &xor, &[7; 32], SECRET, &[scheme], &nonce_a, None))
        .unwrap();
    let with_commit = teevm
        .run(teevm.sealed_signing(
            teevm.user,
            &xor,
            &[7; 32],
            SECRET,
            &[scheme],
            &nonce_a,
            Some(omitted.committed.as_slice()),
        ))
        .unwrap();
    assert_eq!(with_commit.committed, omitted.committed);
    assert_eq!(with_commit.signatures, omitted.signatures);
    assert_ne!(omitted.committed.as_slice(), SECRET);
    assert!(matches!(
        teevm.run(teevm.sealed_signing(
            teevm.user,
            &xor,
            &[7; 32],
            SECRET,
            &[scheme],
            &nonce_a,
            Some(&[0x99; 32]),
        )),
        Err(Error::InvalidOutput(_))
    ));

    let other_signing_nonce = teevm
        .run(teevm.sealed_signing(teevm.user, &xor, &[7; 32], SECRET, &[scheme], &nonce_b, None))
        .unwrap();
    assert_eq!(
        other_signing_nonce.committed, omitted.committed,
        "the signing nonce is not the guest PRNG"
    );
    assert_ne!(other_signing_nonce.signatures, omitted.signatures);

    let argv = deployed_vk(&teevm, &wat::parse_str(ARGV).unwrap());
    let args = teevm
        .run(teevm.sealed_signing(teevm.user, &argv, &[8; 32], b"", &[scheme], &nonce_a, Some(b"guest\0")))
        .unwrap();
    assert_eq!(args.committed.as_slice(), b"guest\0");
    assert!(matches!(
        teevm.run(teevm.sealed_signing(teevm.user, &argv, &[8; 32], b"", &[scheme], &nonce_a, Some(&digest))),
        Err(Error::InvalidOutput(_))
    ));
}

#[test]
fn vetkd_runs_only_in_deploy_not_public_keys_or_run() {
    const ONE_VETKD_CALL_CYCLES: u128 = 10_000_000_000;

    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let digest: [u8; 32] = Sha256::digest(SECRET).into();
    let nonce_a = [0x71; 32];
    let nonce_b = [0x72; 32];

    let before_first_deploy = teevm.pic.cycle_balance(teevm.id);
    let derivations_before = signing_seed_derivations(&teevm);
    let vk = vk_of(&teevm.deploy(&guest).unwrap());
    let first_deploy_cycles = before_first_deploy - teevm.pic.cycle_balance(teevm.id);
    let peer = print_guest("vetkd-peer");
    let before_peer = teevm.pic.cycle_balance(teevm.id);
    let _peer = vk_of(&teevm.deploy(&peer).unwrap());
    let peer_cycles = before_peer - teevm.pic.cycle_balance(teevm.id);
    let gap = first_deploy_cycles.abs_diff(peer_cycles);
    assert!(
        gap < ONE_VETKD_CALL_CYCLES / 2,
        "two first deploys differ by {gap}, so each calls vetKD once ({first_deploy_cycles} vs {peer_cycles})"
    );
    assert!(
        first_deploy_cycles > ONE_VETKD_CALL_CYCLES,
        "a first deploy pays for a program canister as well as vetKD ({first_deploy_cycles})"
    );
    assert_eq!(
        signing_seed_derivations(&teevm),
        derivations_before + 2,
        "each first deploy derives the signing seed once"
    );

    let before_redeploy = teevm.pic.cycle_balance(teevm.id);
    let credits_before_redeploy = teevm.credits(teevm.user).unwrap();
    assert_eq!(vk_of(&teevm.deploy(&guest).unwrap()), vk);
    let redeploy_cycles = before_redeploy - teevm.pic.cycle_balance(teevm.id);
    assert!(
        redeploy_cycles < ONE_VETKD_CALL_CYCLES / 10,
        "redeploying an existing module does not call vetKD (spent {redeploy_cycles} cycles)"
    );
    assert_eq!(
        credits_before_redeploy - teevm.credits(teevm.user).unwrap(),
        i128::from(PRICES.deploy(guest.len())),
        "a repeat deploy is still charged the deploy fee"
    );

    let before_att_key = teevm.pic.cycle_balance(teevm.id);
    let att_key = teevm.attestation_key().unwrap();
    let first_att_key_cycles = before_att_key - teevm.pic.cycle_balance(teevm.id);
    assert_eq!(
        first_att_key_cycles, 0,
        "attestation_key query burns zero canister cycles"
    );

    let before_second_att_key = teevm.pic.cycle_balance(teevm.id);
    assert_eq!(teevm.attestation_key().unwrap(), att_key);
    let second_att_key_cycles = before_second_att_key - teevm.pic.cycle_balance(teevm.id);
    assert_eq!(
        second_att_key_cycles, 0,
        "subsequent attestation_key query burns zero canister cycles"
    );

    let before_public_keys = teevm.pic.cycle_balance(teevm.id);
    let resp_a = teevm
        .public_keys_for(teevm.user, &vk, &nonce_a, &SignatureScheme::ALL)
        .unwrap();
    let resp_b = teevm
        .public_keys_for(teevm.user, &vk, &nonce_b, &SignatureScheme::ALL)
        .unwrap();
    let public_keys_cycles = before_public_keys - teevm.pic.cycle_balance(teevm.id);
    assert!(
        public_keys_cycles < ONE_VETKD_CALL_CYCLES / 2,
        "public_keys for all schemes across two nonces must not call vetKD (spent {public_keys_cycles} cycles)"
    );
    assert_ne!(resp_a.keys, resp_b.keys);
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce_a,
        teevm.id.as_slice(),
        &resp_a.keys,
        &resp_a.attestation,
    ));
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce_b,
        teevm.id.as_slice(),
        &resp_b.keys,
        &resp_b.attestation,
    ));

    let request = teevm.sealed_signing(
        teevm.user,
        &vk,
        &[9; 32],
        SECRET,
        &SignatureScheme::ALL,
        &nonce_a,
        Some(&digest),
    );
    let before_run = teevm.pic.cycle_balance(teevm.id);
    let response = teevm.run(request).unwrap();
    let run_cycles = before_run - teevm.pic.cycle_balance(teevm.id);
    assert!(
        run_cycles < ONE_VETKD_CALL_CYCLES / 10,
        "run for all schemes must not call vetKD (spent {run_cycles} cycles)"
    );
    assert_eq!(response.signatures.len(), SignatureScheme::ALL.len());
    for scheme in SignatureScheme::ALL {
        assert!(
            signing::verify(
                scheme,
                &resp_a.keys[&scheme],
                &response.committed,
                &response.signatures[&scheme]
            ),
            "{scheme:?}"
        );
    }
}

#[test]
fn prepare_before_deploy_returns_the_error_and_the_key() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let vk = module_hash(&guest);
    let nonce = [1; 32];

    let Err(PrepareError {
        error: Error::ModuleNotFound,
        encryption_key: Some(early_key),
    }) = teevm.prepare(&vk, &nonce)
    else {
        panic!("prepare before deploy must return ModuleNotFound with the key");
    };
    assert_eq!(early_key.len(), 1665);
    let sealed_early = seal(&early_key, &vk, &nonce, &teevm.user, SECRET);

    teevm.deploy(&guest).unwrap();
    assert_eq!(
        teevm.prepare(&vk, &nonce),
        Ok(PrepareResponse {
            encryption_key: early_key.clone()
        })
    );
    assert_ne!(teevm.prepare(&vk, &[2; 32]).unwrap().encryption_key, early_key);

    let response = teevm
        .run(RunRequest {
            vk: bytes(&vk),
            nonce: bytes(&nonce),
            encrypted_input: bytes(&sealed_early),
            schemes: BTreeSet::from([SignatureScheme::Ed25519]),
            signing_nonce: bytes(&SIGNING_NONCE),
            committed: None,
        })
        .unwrap();
    assert_eq!(response.committed.as_slice(), Sha256::digest(SECRET).as_slice());

    assert_eq!(
        teevm.prepare(&vk[..31], &nonce),
        Err(PrepareError {
            error: Error::InvalidArgument("vk must be 32 bytes, got 31".to_string()),
            encryption_key: None,
        })
    );
}

#[test]
fn run_commits_stdout_and_signs_it_with_the_module_key() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let deployed = teevm.deploy(&guest).unwrap();
    let vk = vk_of(&deployed);
    let digest = Sha256::digest(SECRET);

    for scheme in SignatureScheme::ALL {
        let public_key = scheme_key(&teevm, &vk, scheme);
        let response = if scheme == SignatureScheme::Ecdsa_Secp256k1 {
            teevm
                .prove_precommit(&vk, &[3; 32], SECRET, scheme, digest.as_slice())
                .unwrap()
        } else {
            teevm.prove(&vk, &[3; 32], SECRET, scheme).unwrap()
        };
        assert_eq!(response.committed.as_slice(), digest.as_slice());
        assert_signed(scheme, &public_key, &response);

        let again = if scheme == SignatureScheme::Ecdsa_Secp256k1 {
            teevm
                .prove_precommit(&vk, &[4; 32], SECRET, scheme, digest.as_slice())
                .unwrap()
        } else {
            teevm.prove(&vk, &[4; 32], SECRET, scheme).unwrap()
        };
        assert_eq!(again.committed, response.committed);
        assert_repeated_signature(
            scheme,
            &public_key,
            &response.committed,
            &response.signatures[&scheme],
            &again.signatures[&scheme],
        );
    }
}

/// A scheme the canister's Candid type does not define.
#[derive(CandidType)]
enum UnknownScheme {
    NotAScheme,
}

#[derive(CandidType)]
struct UnknownRunRequest {
    vk: ByteBuf,
    nonce: ByteBuf,
    encrypted_input: ByteBuf,
    schemes: Vec<UnknownScheme>,
    signing_nonce: ByteBuf,
    committed: Option<ByteBuf>,
}

#[derive(CandidType)]
struct UnknownPublicKeyRequest {
    vk: ByteBuf,
    signing_nonce: ByteBuf,
    schemes: Vec<UnknownScheme>,
}

/// Raw Candid wire representation of `RunRequest`, allowing callers to supply arbitrary wire order
/// or duplicate schemes to exercise `BTreeSet` deserialization across the canister boundary.
#[derive(CandidType)]
struct WireRunRequest {
    vk: ByteBuf,
    nonce: ByteBuf,
    encrypted_input: ByteBuf,
    schemes: Vec<SignatureScheme>,
    signing_nonce: ByteBuf,
    committed: Option<ByteBuf>,
}

/// Raw Candid wire representation of `PublicKeyRequest`.
#[derive(CandidType)]
struct WirePublicKeyRequest {
    vk: ByteBuf,
    signing_nonce: ByteBuf,
    schemes: Vec<SignatureScheme>,
}

#[test]
fn run_signs_each_requested_scheme_over_the_same_stdout() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&sha256_guest()).unwrap();
    let vk = vk_of(&deployed);
    let digest = Sha256::digest(SECRET);
    let schemes = [
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        SignatureScheme::Ed25519,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ecdsa_Secp256k1,
    ];

    let response = teevm
        .prove_with_precommit(&vk, &[51; 32], SECRET, &schemes, Some(digest.as_slice()))
        .unwrap();
    assert_eq!(response.committed.as_slice(), digest.as_slice());
    assert_eq!(response.signatures.len(), schemes.len());
    for (&scheme, signature) in &response.signatures {
        assert!(
            signing::verify(
                scheme,
                scheme_key(&teevm, &vk, scheme).as_slice(),
                &response.committed,
                signature
            ),
            "{scheme:?}"
        );
    }

    let empty = teevm.sealed_request_with(&vk, &[52; 32], SECRET, &[]);
    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.run(empty),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "an empty set does not start the guest and is not charged"
    );
    assert_eq!(
        teevm.run(RunRequest {
            vk: bytes(&[0xab; 32]),
            nonce: bytes(&[55; 32]),
            encrypted_input: ByteBuf::from(vec![]),
            schemes: BTreeSet::new(),
            signing_nonce: bytes(&SIGNING_NONCE),
            committed: None,
        }),
        Err(Error::InvalidArgument("schemes must name at least one".to_string())),
        "an empty set is rejected before the module is loaded"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "rejecting an empty set for a missing module is not charged"
    );

    let balance = teevm.credits(teevm.user).unwrap();
    let unknown = UnknownRunRequest {
        vk: bytes(&vk),
        nonce: bytes(&[54; 32]),
        encrypted_input: ByteBuf::from(vec![]),
        schemes: vec![UnknownScheme::NotAScheme],
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: None,
    };
    let reply = teevm
        .pic
        .update_call(teevm.id, teevm.user, "run", encode_one(unknown).unwrap());
    assert!(
        reply.is_err(),
        "an unknown scheme fails the call before the guest starts: {reply:?}"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "an unknown scheme is not charged"
    );
}

#[test]
fn public_keys_return_scheme_map_and_attestation() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&sha256_guest()).unwrap();
    let vk = vk_of(&deployed);
    let schemes = [
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        SignatureScheme::Ed25519,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ecdsa_Secp256k1,
    ];

    let before = teevm.credits(teevm.user).unwrap();
    let PublicKeyResponse { keys, attestation } = teevm.public_keys(&vk, &schemes).unwrap();
    let count = recorded_instructions(&teevm, "public_keys");
    assert_eq!(
        before - teevm.credits(teevm.user).unwrap(),
        i128::from(PRICES.public_keys(count)),
        "count {count}"
    );
    let att_key = teevm.attestation_key().unwrap();
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &keys,
        &attestation,
    ));
    assert_eq!(keys.len(), schemes.len());
    for (&scheme, key) in &keys {
        assert_eq!(key.as_slice(), scheme_key(&teevm, &vk, scheme).as_slice(), "{scheme:?}");
    }

    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.public_keys(&vk, &[]),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "an empty set does not read a key and is not charged"
    );
    assert_eq!(
        teevm.public_keys(&[0xab; 32], &[]),
        Err(Error::InvalidArgument("schemes must name at least one".to_string())),
        "an empty set is rejected before the module is loaded"
    );

    let balance = teevm.credits(teevm.user).unwrap();
    let unknown = UnknownPublicKeyRequest {
        vk: bytes(&vk),
        signing_nonce: bytes(&SIGNING_NONCE),
        schemes: vec![UnknownScheme::NotAScheme],
    };
    let reply = teevm
        .pic
        .update_call(teevm.id, teevm.user, "public_keys", encode_one(unknown).unwrap());
    assert!(
        reply.is_err(),
        "an unknown scheme fails the call before any key is read: {reply:?}"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "an unknown scheme is not charged"
    );
}

#[derive(CandidType, Deserialize)]
struct WirePublicKeyResponse {
    keys: Vec<(SignatureScheme, ByteBuf)>,
    attestation: ByteBuf,
}

#[derive(CandidType, Deserialize)]
struct WireRunResponse {
    committed: ByteBuf,
    signatures: Vec<(SignatureScheme, ByteBuf)>,
}

#[test]
fn wire_scheme_order_and_duplicates_collapse_to_a_set() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let digest = Sha256::digest(SECRET);

    let canonical_pk = teevm
        .public_keys(&vk, &[SignatureScheme::Ed25519, SignatureScheme::Fn_Dsa_1024_V0_4_0])
        .unwrap();
    let reversed_and_dup_pk = WirePublicKeyRequest {
        vk: bytes(&vk),
        signing_nonce: bytes(&SIGNING_NONCE),
        schemes: vec![
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            SignatureScheme::Ed25519,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            SignatureScheme::Ed25519,
        ],
    };
    let pk_reply = teevm
        .pic
        .update_call(
            teevm.id,
            teevm.user,
            "public_keys",
            encode_one(reversed_and_dup_pk).unwrap(),
        )
        .unwrap();
    let pk_result = decode_one::<PublicKeyResult>(&pk_reply).unwrap().unwrap();
    assert_same_keys_fresh_attestation(&teevm, &vk, &SIGNING_NONCE, &canonical_pk, &pk_result);

    let single_ed_pk = teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap();
    let many_dup_pk = teevm
        .pic
        .update_call(
            teevm.id,
            teevm.user,
            "public_keys",
            encode_one(WirePublicKeyRequest {
                vk: bytes(&vk),
                signing_nonce: bytes(&SIGNING_NONCE),
                schemes: vec![SignatureScheme::Ed25519; 4_000],
            })
            .unwrap(),
        )
        .unwrap();
    let many_dup_result = decode_one::<PublicKeyResult>(&many_dup_pk).unwrap().unwrap();
    assert_same_keys_fresh_attestation(&teevm, &vk, &SIGNING_NONCE, &single_ed_pk, &many_dup_result);

    let all_pk_reply = teevm
        .pic
        .update_call(
            teevm.id,
            teevm.user,
            "public_keys",
            encode_one(WirePublicKeyRequest {
                vk: bytes(&vk),
                signing_nonce: bytes(&SIGNING_NONCE),
                schemes: vec![
                    SignatureScheme::Schnorr_Secp256k1,
                    SignatureScheme::Fn_Dsa_1024_V0_4_0,
                    SignatureScheme::Ed25519,
                    SignatureScheme::Ecdsa_Secp256k1,
                ],
            })
            .unwrap(),
        )
        .unwrap();
    let wire_pk = decode_one::<Result<WirePublicKeyResponse, Error>>(&all_pk_reply)
        .unwrap()
        .unwrap();
    let wire_pk_order: Vec<SignatureScheme> = wire_pk.keys.iter().map(|(scheme, _)| *scheme).collect();
    assert_eq!(
        wire_pk_order,
        [
            SignatureScheme::Ecdsa_Secp256k1,
            SignatureScheme::Ed25519,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            SignatureScheme::Schnorr_Secp256k1,
        ]
    );

    let canonical_run = teevm
        .prove_with_precommit(&vk, &[56; 32], SECRET, &SignatureScheme::ALL, Some(digest.as_slice()))
        .unwrap();
    let encryption_key = teevm.prepare(&vk, &[57; 32]).unwrap().encryption_key;
    let encrypted_input = bytes(&seal(&encryption_key, &vk, &[57; 32], &teevm.user, SECRET));
    let reversed_and_dup_run = WireRunRequest {
        vk: bytes(&vk),
        nonce: bytes(&[57; 32]),
        encrypted_input,
        schemes: vec![
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            SignatureScheme::Ed25519,
            SignatureScheme::Ecdsa_Secp256k1,
            SignatureScheme::Schnorr_Secp256k1,
        ],
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: Some(bytes(digest.as_slice())),
    };
    let run_reply = teevm
        .pic
        .update_call(teevm.id, teevm.user, "run", encode_one(reversed_and_dup_run).unwrap())
        .unwrap();
    let run_result = decode_one::<RunResult>(&run_reply).unwrap().unwrap();
    assert_eq!(run_result.committed, canonical_run.committed);
    let keys = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap().keys;
    for scheme in SignatureScheme::ALL {
        assert_repeated_signature(
            scheme,
            &keys[&scheme],
            &canonical_run.committed,
            &canonical_run.signatures[&scheme],
            &run_result.signatures[&scheme],
        );
    }
    let wire_run = decode_one::<Result<WireRunResponse, Error>>(&run_reply)
        .unwrap()
        .unwrap();
    let wire_run_order: Vec<SignatureScheme> = wire_run.signatures.iter().map(|(scheme, _)| *scheme).collect();
    assert_eq!(
        wire_run_order,
        [
            SignatureScheme::Ecdsa_Secp256k1,
            SignatureScheme::Ed25519,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            SignatureScheme::Schnorr_Secp256k1,
        ]
    );
}

#[test]
fn run_rejects_bad_inputs() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let nonce = [5; 32];
    let scheme = SignatureScheme::Ed25519;

    let encryption_key = teevm.prepare(&vk, &nonce).unwrap().encryption_key;
    let sealed = bytes(&seal(&encryption_key, &vk, &nonce, &teevm.user, SECRET));
    let request = |vk: &[u8; 32], nonce: &[u8; 32]| RunRequest {
        vk: bytes(vk),
        nonce: bytes(nonce),
        encrypted_input: sealed.clone(),
        schemes: BTreeSet::from([scheme]),
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: None,
    };
    assert_eq!(teevm.run(request(&vk, &[6; 32])), Err(Error::DecryptionFailed));
    assert_eq!(teevm.run(request(&[9; 32], &nonce)), Err(Error::ModuleNotFound));
}

#[test]
fn keys_are_bound_to_the_module() {
    let teevm = TeeVm::install();
    let sha256 = teevm.deploy(&sha256_guest()).unwrap();
    let cat = teevm.deploy(&wat::parse_str(CAT).unwrap()).unwrap();
    let scheme = SignatureScheme::Schnorr_Secp256k1;

    let hashed = teevm.prove(&vk_of(&sha256), &[7; 32], SECRET, scheme).unwrap();
    let echoed = teevm.prove(&vk_of(&cat), &[7; 32], SECRET, scheme).unwrap();

    assert_eq!(echoed.committed.as_slice(), SECRET);
    assert_signed(scheme, scheme_key(&teevm, &vk_of(&cat), scheme), &echoed);
    assert_signed(scheme, scheme_key(&teevm, &vk_of(&sha256), scheme), &hashed);
    assert_ne!(
        scheme_key(&teevm, &vk_of(&cat), scheme),
        scheme_key(&teevm, &vk_of(&sha256), scheme)
    );
}

#[test]
fn reusing_a_nonce_with_other_input_draws_other_randomness() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(XOR_PAD).unwrap());
    let nonce = [11; 32];
    let padded = |private_input: &[u8]| {
        teevm
            .prove(&vk, &nonce, private_input, SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .into_vec()
    };

    let victim = padded(SECRET);
    assert_ne!(victim, SECRET);
    assert_eq!(padded(SECRET), victim, "the same inputs must draw the same bytes");
    assert_eq!(
        teevm
            .prove(&vk, &[12; 32], SECRET, SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        victim,
        "changing only the nonce must not change the guest random stream"
    );

    let attacker_pad = padded(&vec![0; SECRET.len()]);
    let recovered: Vec<u8> = victim.iter().zip(&attacker_pad).map(|(a, b)| a ^ b).collect();
    assert_ne!(recovered, SECRET);
}

#[test]
fn guest_clocks_read_zero_whatever_the_ic_time() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(CLOCKS).unwrap());
    assert_ne!(teevm.pic.get_time().as_nanos_since_unix_epoch(), 0);

    for nonce in [[13; 32], [14; 32]] {
        let response = teevm.prove(&vk, &nonce, b"", SignatureScheme::Ed25519).unwrap();
        assert_eq!(response.committed.as_slice(), [0; 32]);
        teevm.pic.advance_time(Duration::from_secs(3600));
    }
}

#[test]
fn a_guest_that_loops_until_the_instruction_limit_is_charged_the_cap_and_releases_the_reservation() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    let before = teevm.credits(teevm.user).unwrap();
    let request = teevm.sealed_request(&vk, &[8; 32], b"", SignatureScheme::Ed25519);

    let prepared = teevm.credits(teevm.user).unwrap();
    assert_eq!(prepared, before - cents(1));
    teevm.assert_nothing_reserved(teevm.user);
    assert_guest_hit_instruction_limit(teevm.run_raw(teevm.user, request).unwrap());
    assert_eq!(
        teevm.credits(teevm.user),
        Some(prepared - run_cap()),
        "the caller pays the whole cap"
    );
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn a_guest_that_traps_is_charged_the_cap_and_releases_the_reservation() {
    let teevm = TeeVm::install();
    let trap = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start") unreachable))"#).unwrap();
    let vk = deployed_vk(&teevm, &trap);
    let request = teevm.sealed_request(&vk, &[0x21; 32], b"x", SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user).unwrap();
    teevm.assert_nothing_reserved(teevm.user);

    let result = teevm.run(request);
    assert!(
        matches!(result, Err(Error::GuestFailed(ref reason)) if reason.contains("trap")),
        "{result:?}"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(before - run_cap()),
        "a trapped guest pays the whole cap"
    );
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn a_normal_run_settles_the_instructions_it_used_and_releases_the_reservation() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let request = teevm.sealed_request(&vk, &[0x22; 32], SECRET, SignatureScheme::Ed25519);
    teevm.run(request.clone()).unwrap();
    teevm.assert_nothing_reserved(teevm.user);
    let before = teevm.credits(teevm.user).unwrap();
    let response = teevm.run(request).unwrap();
    assert_eq!(response.committed.as_slice(), Sha256::digest(SECRET).as_slice());
    let count = recorded_run_instructions(&teevm);
    let paid = before - teevm.credits(teevm.user).unwrap();
    assert_eq!(paid, i128::from(PRICES.run(count)), "count {count}");
    assert!(paid > cents(10) && paid < run_cap(), "{paid}");
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn exec_guest_is_not_exported() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let mut arg = Vec::with_capacity(64 + b"secret input".len());
    arg.extend_from_slice(&vk);
    arg.extend_from_slice(&[9; 32]);
    arg.extend_from_slice(b"secret input");
    for sender in [teevm.user, teevm.controller, Principal::anonymous()] {
        let rejected = teevm
            .pic
            .update_call(teevm.id, sender, "exec_guest", arg.clone())
            .unwrap_err();
        assert!(
            rejected.reject_message.contains("has no update method 'exec_guest'"),
            "{sender} {rejected:?}"
        );
    }
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn modules_keys_and_encryption_keys_survive_upgrade() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&sha256_guest()).unwrap();
    let vk = vk_of(&deployed);
    let nonce = [9; 32];
    let digest: [u8; 32] = Sha256::digest(SECRET).into();
    let before_keys = SignatureScheme::ALL.map(|scheme| teevm.public_key(&vk, scheme).unwrap());
    let before = SignatureScheme::ALL.map(|scheme| teevm.prove_digest(&vk, &nonce, SECRET, scheme, &digest).unwrap());
    let encryption_key = teevm.prepare(&vk, &nonce).unwrap();

    for args in [encode_one(init_args()).unwrap(), encode_one(None::<InitArgs>).unwrap()] {
        teevm.upgrade_to(canister_wasm(), args).unwrap();
        assert_eq!(
            teevm.hedge_status(),
            Ok(test_secret_ready()),
            "S survives the upgrade, so the operator provisions nothing"
        );
        teevm.wait_until_ready();
    }

    assert_eq!(teevm.prepare(&vk, &nonce).unwrap(), encryption_key);
    assert_eq!(teevm.deploy(&sha256_guest()), Ok(deployed.clone()));
    for (scheme, key) in SignatureScheme::ALL.into_iter().zip(before_keys) {
        assert_eq!(teevm.public_key(&vk, scheme).unwrap(), key, "{scheme:?} key changed");
    }
    for (scheme, before) in SignatureScheme::ALL.into_iter().zip(before) {
        let after = teevm.prove_digest(&vk, &nonce, SECRET, scheme, &digest).unwrap();
        let public_key = scheme_key(&teevm, &vk, scheme);
        assert_repeated_signature(
            scheme,
            &public_key,
            &before.committed,
            &before.signatures[&scheme],
            &after.signatures[&scheme],
        );
    }

    let other_key = InitArgs {
        vetkd_key_name: "key_1".to_string(),
    };
    assert!(teevm.upgrade(encode_one(other_key).unwrap()).is_err());
}

#[test]
fn nothing_is_served_or_charged_while_dk0_is_missing() {
    let teevm = TeeVm::install_unprovisioned();
    let guest = sha256_guest();
    let vk = module_hash(&guest);
    let provisioning_key = teevm.wait_for_provisioning_key();
    assert_eq!(
        teevm.provision(&teevm.seal_secret(&provisioning_key, &TEST_HEDGE_SECRET)),
        Ok(test_secret_ready())
    );
    teevm.assert_refused_before_charge(&vk, &Error::NotReady);
    assert_eq!(teevm.hedge_status(), Ok(test_secret_ready()));

    teevm.wait_until_ready();
    let balance = teevm.credits(teevm.user).unwrap();
    let _deployed = teevm.deploy(&guest).unwrap();
    let response = teevm.prove(&vk, &[0x71; 32], SECRET, SignatureScheme::Ed25519).unwrap();
    assert_signed(
        SignatureScheme::Ed25519,
        scheme_key(&teevm, &vk, SignatureScheme::Ed25519),
        &response,
    );
    let public_keys = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap();
    assert!(teevm.credits(teevm.user).unwrap() < balance, "served calls are charged");

    teevm
        .upgrade_to(canister_wasm(), encode_one(init_args()).unwrap())
        .unwrap();
    teevm.assert_refused_before_charge(&vk, &Error::NotReady);
    teevm.wait_until_ready();
    let again = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap();
    assert_same_keys_fresh_attestation(&teevm, &vk, &SIGNING_NONCE, &public_keys, &again);
}

#[test]
fn nothing_is_served_or_charged_until_s_is_set() {
    let teevm = TeeVm::install_unprovisioned();
    let vk = module_hash(&sha256_guest());
    let provisioning_key = teevm.wait_for_provisioning_key();
    for _ in 0..20 {
        teevm.pic.tick();
    }
    teevm.assert_refused_before_charge(&vk, &Error::NotReady);
    assert_eq!(teevm.hedge_status(), Ok(awaiting_secret()));

    assert_eq!(
        teevm.provision(&teevm.seal_secret(&provisioning_key, &TEST_HEDGE_SECRET)),
        Ok(test_secret_ready())
    );
    let prepare = PrepareRequest {
        vk: bytes(&vk),
        nonce: bytes(&[0x72; 32]),
    };
    let [prepared] = teevm.in_one_round(teevm.user, [("prepare", encode_one(prepare).unwrap())]);
    assert!(
        matches!(
            decode_one::<PrepareResult>(&prepared).unwrap(),
            Err(PrepareError {
                error: Error::ModuleNotFound,
                encryption_key: Some(_),
            })
        ),
        "DK₀ was already held, so S alone made teeVM ready"
    );
}

#[test]
fn only_a_controller_can_read_or_provision_the_hedge() {
    let teevm = TeeVm::install_unprovisioned();
    assert_eq!(
        teevm.hedge_status(),
        Ok(HedgeStatus {
            state: HedgeState::WaitingForProvisioningKey,
            check_value: None,
        })
    );
    let provisioning_key = teevm.wait_for_provisioning_key();
    assert_eq!(teevm.hedge_status(), Ok(awaiting_secret()));
    let sealed = teevm.seal_secret(&provisioning_key, &TEST_HEDGE_SECRET);

    let assert_refused = |when: &str| {
        for sender in [teevm.user, principal(0x51), Principal::anonymous()] {
            assert!(
                matches!(teevm.provisioning_key_as(sender), Err(Error::Unauthorized(_))),
                "provisioning_key as {sender} {when}"
            );
            assert!(
                matches!(teevm.provision_as(sender, &sealed), Err(Error::Unauthorized(_))),
                "provision as {sender} {when}"
            );
            assert!(
                matches!(teevm.hedge_status_as(sender), Err(Error::Unauthorized(_))),
                "hedge_status as {sender} {when}"
            );
        }
    };
    assert_refused("before S is set");
    assert_eq!(
        teevm.hedge_status(),
        Ok(awaiting_secret()),
        "a refused provision sets nothing"
    );

    assert_eq!(teevm.provision(&sealed), Ok(test_secret_ready()));
    assert_eq!(teevm.hedge_status(), Ok(test_secret_ready()));
    assert_refused("after S is set");
}

#[test]
fn a_bad_sealed_secret_is_rejected_and_s_stays_unset() {
    let teevm = TeeVm::install_unprovisioned();
    let provisioning_key = teevm.wait_for_provisioning_key();
    let sealed = teevm.seal_secret(&provisioning_key, &TEST_HEDGE_SECRET);
    assert_eq!(sealed.len(), 1713);

    let mut long = sealed.clone();
    long.push(0);
    let wrong_lengths = [
        Vec::new(),
        sealed[..1712].to_vec(),
        long,
        teevm.seal_secret(&provisioning_key, &TEST_HEDGE_SECRET[..31]),
    ];
    for bad in &wrong_lengths {
        assert!(
            matches!(teevm.provision(bad), Err(Error::InvalidArgument(_))),
            "{} bytes",
            bad.len()
        );
    }

    let flipped = |offset: usize| {
        let mut tampered = sealed.clone();
        tampered[offset] ^= 1;
        tampered
    };
    let mut off_curve = sealed.clone();
    let mut point = [0u8; 97];
    point[0] = 0x04;
    point[48] = 1;
    point[96] = 1;
    off_curve[1568..1665].copy_from_slice(&point);
    let other_key = hedge::EphemeralProvisioningKey::from_seed(&[0x22; 32]);
    let undecryptable = [
        ("ML-KEM ciphertext start", flipped(0)),
        ("ML-KEM ciphertext end", flipped(1567)),
        ("P-384 point prefix", flipped(1568)),
        ("P-384 point Y", flipped(1664)),
        ("sealed S", flipped(1665)),
        ("tag", flipped(1712)),
        ("off-curve P-384 point", off_curve),
        (
            "another provisioning key",
            teevm.seal_secret(other_key.public_key(), &TEST_HEDGE_SECRET),
        ),
        (
            "another canister",
            seal_hedge_secret(&provisioning_key, teevm.ledger, &TEST_HEDGE_SECRET),
        ),
    ];
    for (case, bad) in &undecryptable {
        assert_eq!(bad.len(), 1713, "{case}");
        assert_eq!(teevm.provision(bad), Err(Error::DecryptionFailed), "{case}");
    }

    assert_eq!(teevm.hedge_status(), Ok(awaiting_secret()));
    teevm.assert_refused_before_charge(&module_hash(&sha256_guest()), &Error::NotReady);

    assert_eq!(teevm.provision(&sealed), Ok(test_secret_ready()));
    teevm.wait_until_ready();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let response = teevm.prove(&vk, &[0x73; 32], SECRET, SignatureScheme::Ed25519).unwrap();
    assert_signed(
        SignatureScheme::Ed25519,
        teevm.public_key(&vk, SignatureScheme::Ed25519).unwrap(),
        &response,
    );
}

#[test]
fn s_is_write_once() {
    let teevm = TeeVm::install_unprovisioned();
    let initial_key = teevm.wait_for_provisioning_key();
    let initial_sealed = teevm.seal_secret(&initial_key, &TEST_HEDGE_SECRET);
    assert_eq!(teevm.provision(&initial_sealed), Ok(test_secret_ready()));
    teevm.wait_until_ready();
    let deployed = teevm.deploy(&sha256_guest()).unwrap();
    let vk = vk_of(&deployed);
    let nonce = [0x74; 32];
    let encryption_key = teevm.prepare(&vk, &nonce).unwrap();

    for _ in 0..20 {
        teevm.pic.tick();
    }
    assert_eq!(teevm.provision(&initial_sealed), Err(Error::NotReady));

    let retry_key = teevm.wait_for_provisioning_key();
    assert_eq!(retry_key.len(), 1665);
    assert_ne!(retry_key, initial_key);
    assert_eq!(teevm.provision(&initial_sealed), Err(Error::DecryptionFailed));
    let in_session = teevm.provision(&teevm.seal_secret(&retry_key, &TEST_HEDGE_SECRET));
    assert_eq!(
        in_session,
        Ok(test_secret_ready()),
        "the same S sealed fresh to a new provisioning key returns Ok"
    );
    assert_eq!(
        in_session.unwrap().check_value,
        teevm.hedge_status().unwrap().check_value
    );
    assert_eq!(
        teevm.provision(&teevm.seal_secret(&retry_key, &OTHER_HEDGE_SECRET)),
        Err(Error::NotReady),
        "the key pair that opened S is dropped when provision succeeds"
    );
    let mismatch_key = teevm.wait_for_provisioning_key();
    assert_ne!(mismatch_key, retry_key);
    assert_eq!(
        teevm.provision(&teevm.seal_secret(&mismatch_key, &OTHER_HEDGE_SECRET)),
        Err(hedge_already_set())
    );
    assert_eq!(teevm.hedge_status(), Ok(test_secret_ready()));

    teevm
        .upgrade_to(canister_wasm(), encode_one(init_args()).unwrap())
        .unwrap();
    teevm.wait_until_ready();
    for _ in 0..20 {
        teevm.pic.tick();
    }
    assert_eq!(teevm.hedge_status(), Ok(test_secret_ready()));
    assert_eq!(
        teevm.provision(&teevm.seal_secret(&mismatch_key, &TEST_HEDGE_SECRET)),
        Err(Error::NotReady),
        "no ephemeral key is drawn on upgrade while S is set"
    );
    let post_upgrade_key = teevm.wait_for_provisioning_key();
    assert_eq!(post_upgrade_key.len(), 1665);
    assert_ne!(post_upgrade_key, mismatch_key);
    assert_eq!(
        teevm.provision(&teevm.seal_secret(&mismatch_key, &TEST_HEDGE_SECRET)),
        Err(Error::DecryptionFailed)
    );
    let after_upgrade = teevm.provision(&teevm.seal_secret(&post_upgrade_key, &TEST_HEDGE_SECRET));
    assert_eq!(
        after_upgrade,
        Ok(test_secret_ready()),
        "the same S sealed fresh after an upgrade returns Ok with the check value"
    );
    assert_eq!(
        after_upgrade.unwrap().check_value,
        teevm.hedge_status().unwrap().check_value
    );
    let post_upgrade_mismatch_key = teevm.wait_for_provisioning_key();
    assert_ne!(post_upgrade_mismatch_key, post_upgrade_key);
    assert_eq!(
        teevm.provision(&teevm.seal_secret(&post_upgrade_mismatch_key, &OTHER_HEDGE_SECRET)),
        Err(hedge_already_set())
    );
    assert_eq!(teevm.hedge_status(), Ok(test_secret_ready()));

    assert_eq!(teevm.prepare(&vk, &nonce), Ok(encryption_key));
    assert_eq!(teevm.deploy(&sha256_guest()), Ok(deployed.clone()));
    let digest: [u8; 32] = Sha256::digest(SECRET).into();
    for scheme in SignatureScheme::ALL {
        let response = teevm.prove_digest(&vk, &nonce, SECRET, scheme, &digest).unwrap();
        assert_signed(scheme, scheme_key(&teevm, &vk, scheme), &response);
    }
}

#[test]
fn a_reinstall_with_the_same_s_reproduces_every_key() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let nonce = [0x75; 32];
    let digest: [u8; 32] = Sha256::digest(SECRET).into();
    let keys = |teevm: &TeeVm| {
        let deployed = teevm.deploy(&guest).unwrap();
        let vk = vk_of(&deployed);
        let encryption_key = teevm.prepare(&vk, &nonce).unwrap().encryption_key;
        let public_keys = SignatureScheme::ALL.map(|scheme| teevm.public_key(&vk, scheme).unwrap());
        let signatures = SignatureScheme::ALL.map(|scheme| {
            teevm
                .prove_digest(&vk, &nonce, SECRET, scheme, &digest)
                .unwrap()
                .signatures
        });
        (encryption_key, public_keys, signatures)
    };
    let first = keys(&teevm);

    teevm.reinstall(canister_wasm(), encode_one(init_args()).unwrap());
    assert_eq!(teevm.provision_and_wait(&TEST_HEDGE_SECRET), test_secret_ready());
    let (encryption_key, public_keys, signatures) = keys(&teevm);
    assert_eq!(encryption_key, first.0);
    assert_eq!(public_keys, first.1);
    for (index, scheme) in SignatureScheme::ALL.into_iter().enumerate() {
        assert_repeated_signature(
            scheme,
            &public_keys[index],
            &digest,
            &first.2[index][&scheme],
            &signatures[index][&scheme],
        );
    }

    teevm.reinstall(canister_wasm(), encode_one(init_args()).unwrap());
    let other = teevm.provision_and_wait(&OTHER_HEDGE_SECRET);
    assert_eq!(other.state, HedgeState::Ready);
    assert_ne!(other.check_value, test_secret_ready().check_value);
    let (encryption_key, public_keys, _) = keys(&teevm);
    assert_ne!(encryption_key, first.0);
    for (scheme, (left, right)) in SignatureScheme::ALL.into_iter().zip(public_keys.iter().zip(&first.1)) {
        assert_ne!(left, right, "{scheme:?}");
    }
}

#[test]
fn hedge_status_waits_for_provisioning_key_until_a_controller_draws_it() {
    let teevm = TeeVm::install_unprovisioned();
    let waiting = HedgeStatus {
        state: HedgeState::WaitingForProvisioningKey,
        check_value: None,
    };
    assert_eq!(teevm.hedge_status(), Ok(waiting.clone()));
    for _ in 0..20 {
        teevm.pic.tick();
    }
    assert_eq!(
        teevm.hedge_status(),
        Ok(waiting.clone()),
        "install does not draw a provisioning key until a controller calls provisioning_key"
    );
    let before_upgrade = teevm.provisioning_key().unwrap().into_vec();
    assert_eq!(teevm.hedge_status(), Ok(awaiting_secret()));

    teevm
        .upgrade_to(canister_wasm(), encode_one(init_args()).unwrap())
        .unwrap();
    for _ in 0..20 {
        teevm.pic.tick();
    }
    assert_eq!(
        teevm.hedge_status(),
        Ok(waiting),
        "post_upgrade does not draw a provisioning key until a controller calls provisioning_key"
    );
    let after_upgrade = teevm.provisioning_key().unwrap().into_vec();
    assert_eq!(teevm.hedge_status(), Ok(awaiting_secret()));
    assert_ne!(after_upgrade, before_upgrade);
}

#[test]
fn the_provisioning_key_is_on_the_heap_until_s_is_set() {
    let teevm = TeeVm::install_unprovisioned();
    let before_upgrade = teevm.wait_for_provisioning_key();
    assert_eq!(before_upgrade.len(), 1665);
    assert_eq!(teevm.provisioning_key(), Ok(ByteBuf::from(before_upgrade.clone())));
    assert_eq!(teevm.hedge_status(), Ok(awaiting_secret()));

    teevm
        .upgrade_to(canister_wasm(), encode_one(init_args()).unwrap())
        .unwrap();
    let after_upgrade = teevm.wait_for_provisioning_key();
    assert_eq!(after_upgrade.len(), 1665);
    assert_ne!(
        after_upgrade, before_upgrade,
        "the upgrade lost the key pair, so stable memory did not hold it"
    );
    assert_eq!(
        teevm.provision(&teevm.seal_secret(&before_upgrade, &TEST_HEDGE_SECRET)),
        Err(Error::DecryptionFailed)
    );
    assert_eq!(teevm.hedge_status(), Ok(awaiting_secret()));

    let sealed = teevm.seal_secret(&after_upgrade, &TEST_HEDGE_SECRET);
    assert_eq!(teevm.provision(&sealed), Ok(test_secret_ready()));
    assert_eq!(
        teevm.provision(&sealed),
        Err(Error::NotReady),
        "the initial key pair is dropped once S is set"
    );
    let after_provision = teevm.wait_for_provisioning_key();
    assert_eq!(after_provision.len(), 1665);
    assert_ne!(
        after_provision, after_upgrade,
        "a later provisioning_key call draws a fresh ephemeral key on the heap"
    );
    assert_eq!(teevm.provision(&sealed), Err(Error::DecryptionFailed));
    assert_eq!(
        teevm.provision(&teevm.seal_secret(&after_provision, &TEST_HEDGE_SECRET)),
        Ok(test_secret_ready())
    );
    assert_eq!(teevm.hedge_status(), Ok(test_secret_ready()));
}

#[test]
fn anonymous_callers_are_refused() {
    let teevm = TeeVm::install();
    let anonymous = Principal::anonymous();
    let guest = sha256_guest();
    let vk = deployed_vk(&teevm, &guest);
    let nonce = [30; 32];
    let request = teevm.sealed_request(&vk, &nonce, SECRET, SignatureScheme::Ed25519);

    assert!(matches!(
        teevm.deploy_as(anonymous, &guest),
        Err(Error::Unauthorized(_))
    ));
    assert!(matches!(
        teevm.public_key_as(anonymous, &vk, SignatureScheme::Ed25519),
        Err(Error::Unauthorized(_))
    ));
    assert!(matches!(
        teevm.prepare_as(anonymous, &vk, &nonce),
        Err(PrepareError {
            error: Error::Unauthorized(_),
            encryption_key: None
        })
    ));
    assert!(matches!(teevm.run_as(anonymous, request), Err(Error::Unauthorized(_))));
}

#[test]
fn callers_need_credits_from_a_controller() {
    let teevm = TeeVm::install();
    let stranger = principal(0x51);
    let guest = sha256_guest();
    let vk = module_hash(&guest);
    let nonce = [31; 32];
    let scheme = SignatureScheme::Ed25519;

    assert_eq!(teevm.deploy_as(stranger, &guest), Err(Error::NoCreditAccount));
    assert_eq!(
        teevm.public_key(&vk, scheme),
        Err(Error::ModuleNotFound),
        "a refused deploy stores nothing"
    );
    assert_eq!(
        teevm.prepare_as(stranger, &vk, &nonce),
        Err(PrepareError {
            error: Error::NoCreditAccount,
            encryption_key: None
        })
    );
    teevm.deploy(&guest).unwrap();
    let request = teevm.sealed_request_as(stranger, &vk, &nonce, SECRET, scheme);
    assert_eq!(teevm.public_key_as(stranger, &vk, scheme), Err(Error::NoCreditAccount));
    assert_eq!(teevm.run_as(stranger, request.clone()), Err(Error::NoCreditAccount));
    assert_eq!(teevm.credits(stranger), None);

    for sender in [stranger, teevm.user, teevm.id] {
        assert!(
            matches!(
                teevm.grant_as(sender, stranger, DOLLAR),
                Err(LedgerError::Unauthorized(_))
            ),
            "{sender} is not a controller of the ledger"
        );
    }
    assert_eq!(teevm.grant(stranger, reservation()), Ok(Int::from(reservation())));

    let response = teevm.run_as(stranger, request).unwrap();
    assert_eq!(response.committed.as_slice(), Sha256::digest(SECRET).as_slice());
    let paid = i128::from(reservation()) - teevm.credits(stranger).unwrap();
    assert!(
        paid > cents(10) && paid < run_cap(),
        "the base plus the instructions this call had used, not the reservation ({paid})"
    );
}

#[test]
fn a_ciphertext_does_not_open_for_another_principal() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let nonce = [0x91; 32];
    let scheme = SignatureScheme::Ed25519;
    let alice = principal(0x91);
    let bob = principal(0x92);
    teevm.grant(alice, 100 * DOLLAR).unwrap();
    teevm.grant(bob, 100 * DOLLAR).unwrap();

    let request = teevm.sealed_request_as(alice, &vk, &nonce, SECRET, scheme);
    let first = teevm.run_as(alice, request.clone()).unwrap();
    assert_eq!(first.committed.as_slice(), Sha256::digest(SECRET).as_slice());
    assert_signed(scheme, teevm.public_key(&vk, scheme).unwrap(), &first);

    let bob_before = teevm.credits(bob).unwrap();
    assert_eq!(teevm.run_as(bob, request.clone()), Err(Error::DecryptionFailed));
    let count = recorded_run_instructions(&teevm);
    let bob_paid = bob_before - teevm.credits(bob).unwrap();
    assert_eq!(bob_paid, i128::from(PRICES.run(count)), "count {count}");
    assert!(
        bob_paid > cents(10) && bob_paid < run_cap(),
        "a ciphertext sealed for someone else is charged base plus instructions and refunded ({bob_paid})"
    );

    let again = teevm.run_as(alice, request).unwrap();
    assert_eq!(again.committed, first.committed);
    assert_eq!(again.signatures, first.signatures);
}

#[test]
fn a_pre_caller_binding_ciphertext_does_not_open() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let nonce = [0x72; 32];
    let encryption_key = teevm.prepare(&vk, &nonce).unwrap().encryption_key;
    let balance = teevm.credits(teevm.user).unwrap();
    let request = RunRequest {
        vk: bytes(&vk),
        nonce: bytes(&nonce),
        encrypted_input: bytes(&seal_without_caller::<MlKem1024P384>(
            &encryption_key,
            &vk,
            &nonce,
            SECRET,
        )),
        schemes: BTreeSet::from([SignatureScheme::Ed25519]),
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: None,
    };
    assert_eq!(teevm.run(request), Err(Error::DecryptionFailed));
    let count = recorded_run_instructions(&teevm);
    let paid = balance - teevm.credits(teevm.user).unwrap();
    assert_eq!(paid, i128::from(PRICES.run(count)), "count {count}");
    assert!(
        paid > cents(10) && paid < run_cap(),
        "a ciphertext sealed with the pre-caller info is charged base plus instructions and refunded ({paid})"
    );
}

#[test]
fn oversized_stdout_is_output_too_large() {
    let teevm = TeeVm::install();
    let wasm = wat::parse_str(
        r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (local $i i32)
                (loop
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 1024))
                    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if 0 (i32.lt_u (local.get $i) (i32.const 1025))))
                (call $exit (i32.const 0))))"#,
    )
    .unwrap();
    let vk = deployed_vk(&teevm, &wasm);
    let request = teevm.sealed_request(&vk, &[0x73; 32], b"", SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user).unwrap();
    assert_eq!(teevm.run(request), Err(Error::OutputTooLarge));
    let paid = before - teevm.credits(teevm.user).unwrap();
    assert!(
        paid > 0 && paid < run_cap(),
        "oversized output is charged for the instructions used ({paid})"
    );
}

#[test]
fn each_paid_method_charges_its_price() {
    let teevm = TeeVm::install();
    let alice = principal(0x61);
    teevm.grant(alice, 100 * DOLLAR).unwrap();
    let mut balance = teevm.credits(alice).unwrap();
    let mut charged = || {
        let now = teevm.credits(alice).unwrap();
        std::mem::replace(&mut balance, now) - now
    };

    let guest = sha256_guest();
    assert_ne!(guest.len() % 1_000_000, 0);
    let deploy_price = cents(70) + guest.len() as i128 * i128::from(DOLLAR) / 1_000_000;
    teevm.deploy_as(alice, &guest).unwrap();
    assert_eq!(
        charged(),
        deploy_price,
        "$0.70 plus $1.00 per 10^6 bytes, prorated per byte"
    );
    teevm.deploy_as(alice, &guest).unwrap();
    assert_eq!(
        charged(),
        deploy_price,
        "deploying a stored module again is charged again"
    );

    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let nonce = [32; 32];
    let scheme = SignatureScheme::Ed25519;
    assert_eq!(charged(), 0, "the user paid for that deploy");
    let encryption_key = teevm.prepare_as(alice, &vk, &nonce).unwrap().encryption_key;
    assert_eq!(charged(), cents(1));
    teevm.public_key_as(alice, &vk, scheme).unwrap();
    let ed25519_count = recorded_instructions(&teevm, "public_keys");
    let ed25519_paid = charged();
    assert_eq!(
        ed25519_paid,
        i128::from(PRICES.public_keys(ed25519_count)),
        "count {ed25519_count}"
    );
    assert!(
        ed25519_paid > cents(1) && ed25519_paid < public_keys_cap(),
        "Falcon-1024 attestation signing exceeds the $0.01 floor ({ed25519_paid})"
    );
    teevm
        .public_keys_as(
            alice,
            &vk,
            &[
                SignatureScheme::Ecdsa_Secp256k1,
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Ed25519,
            ],
        )
        .unwrap();
    let fast_schemes_count = recorded_instructions(&teevm, "public_keys");
    let fast_schemes_paid = charged();
    assert_eq!(
        fast_schemes_paid,
        i128::from(PRICES.public_keys(fast_schemes_count)),
        "count {fast_schemes_count}"
    );
    assert!(
        fast_schemes_paid > ed25519_paid && fast_schemes_paid < public_keys_cap(),
        "three EC schemes plus attestation bills slightly above Ed25519 alone ({fast_schemes_paid} vs {ed25519_paid})"
    );
    teevm.public_keys_as(alice, &vk, &SignatureScheme::ALL).unwrap();
    let all_keys_count = recorded_instructions(&teevm, "public_keys");
    let all_keys_paid = charged();
    assert_eq!(
        all_keys_paid,
        i128::from(PRICES.public_keys(all_keys_count)),
        "count {all_keys_count}"
    );
    assert!(
        all_keys_paid > fast_schemes_paid + cents(10) && all_keys_paid < public_keys_cap(),
        "Falcon-1024 derivation adds >$0.10 on top of fast schemes + attestation ({all_keys_paid} vs {fast_schemes_paid})"
    );
    assert_eq!(
        teevm.public_keys_as(alice, &vk, &[]),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert_eq!(charged(), 0, "an empty list is not charged");

    let request = |private_input: &[u8]| RunRequest {
        vk: bytes(&vk),
        nonce: bytes(&nonce),
        encrypted_input: bytes(&seal(&encryption_key, &vk, &nonce, &alice, private_input)),
        schemes: BTreeSet::from([scheme]),
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: None,
    };
    assert_eq!(
        teevm.run_as(alice, request(SECRET)).unwrap().committed.as_slice(),
        SECRET
    );
    let variable = charged() - cents(10);
    assert!(
        variable > 0 && cents(10) + variable < run_cap(),
        "the base plus this call's instructions, under the reservation ({variable})"
    );
    teevm.run_as(alice, request(SECRET)).unwrap();
    let again = charged();
    assert!(
        (again - (cents(10) + variable)).abs() < 100_000,
        "the same inputs cost the same, aside from canister bookkeeping ({again} vs {})",
        cents(10) + variable
    );
    let longer = SECRET.repeat(100);
    assert_eq!(
        teevm.run_as(alice, request(&longer)).unwrap().committed.as_slice(),
        longer
    );
    assert!(charged() > cents(10) + variable, "copying more input costs more");

    let spin = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    charged();
    let request = teevm.sealed_request_as(alice, &spin, &nonce, b"", scheme);
    charged();
    assert_guest_hit_instruction_limit(teevm.run_raw(alice, request).unwrap());
    assert_eq!(
        charged(),
        run_cap(),
        "a guest that hits the instruction limit pays the cap"
    );
    teevm.assert_nothing_reserved(alice);
}

#[test]
fn a_prepare_that_would_go_negative_writes_nothing() {
    let teevm = TeeVm::install();
    let alice = principal(0x62);
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let nonce = [33; 32];
    let request = teevm.sealed_request_as(alice, &vk, &nonce, SECRET, SignatureScheme::Ed25519);

    teevm.grant(alice, 1).unwrap();
    assert!(matches!(
        teevm.prepare_as(alice, &vk, &nonce),
        Err(PrepareError {
            error: Error::BillingFailed(_),
            ..
        })
    ));
    assert_eq!(teevm.credits(alice), Some(1));
    assert_eq!(teevm.run_as(alice, request.clone()), Err(uncovered()));
    assert!(matches!(
        teevm.deploy_as(alice, &sha256_guest()),
        Err(Error::BillingFailed(_))
    ));
    assert!(matches!(
        teevm.public_key_as(alice, &vk, SignatureScheme::Ed25519),
        Err(Error::BillingFailed(_))
    ));
    assert_eq!(teevm.credits(alice), Some(1), "a short balance is not charged");

    teevm.grant(alice, CENT - 1).unwrap();
    teevm.prepare_as(alice, &vk, &nonce).unwrap();
    assert_eq!(teevm.credits(alice), Some(0));
    assert_eq!(teevm.run_as(alice, request), Err(uncovered()));
    assert!(matches!(
        teevm.deploy_as(alice, &sha256_guest()),
        Err(Error::BillingFailed(_))
    ));
    assert!(matches!(
        teevm.prepare_as(alice, &vk, &nonce),
        Err(PrepareError {
            error: Error::BillingFailed(_),
            ..
        })
    ));
    assert_eq!(teevm.credits(alice), Some(0), "a zero balance is not charged");
}

#[test]
fn overlapping_prepares_stop_when_another_charge_would_go_negative() {
    let teevm = TeeVm::install();
    let alice = principal(0x63);
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    teevm.grant(alice, 2 * CENT + 1).unwrap();

    let calls: Vec<_> = (0..5u8)
        .map(|i| {
            let request = PrepareRequest {
                vk: bytes(&vk),
                nonce: bytes(&[40 + i; 32]),
            };
            teevm
                .pic
                .submit_call(teevm.id, alice, "prepare", encode_one(request).unwrap())
                .unwrap()
        })
        .collect();
    let results: Vec<PrepareResult> = calls
        .into_iter()
        .map(|call| decode_one(&teevm.pic.await_call(call).unwrap()).unwrap())
        .collect();

    let charged = results.iter().filter(|result| result.is_ok()).count();
    let refused = results
        .iter()
        .filter(|result| {
            matches!(
                result,
                Err(PrepareError {
                    error: Error::BillingFailed(_),
                    ..
                })
            )
        })
        .count();
    assert_eq!((charged, refused), (2, 3), "{results:?}");
    assert_eq!(teevm.credits(alice), Some(1));
}

#[test]
fn overlapping_paid_calls_from_one_caller_are_all_charged() {
    let teevm = TeeVm::install();
    let (alice, bob) = (principal(0x65), principal(0x66));
    let spin = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    let cat = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let nonce = [34; 32];
    let alice_request = teevm.sealed_request_as(alice, &spin, &nonce, b"", SignatureScheme::Ed25519);
    let bob_request = teevm.sealed_request_as(bob, &spin, &nonce, b"", SignatureScheme::Ed25519);
    let price = 2 * run_cap() + cents(1);
    teevm.grant(alice, u64::try_from(price).unwrap()).unwrap();
    teevm.grant(bob, reservation() - 1).unwrap();

    let submit = |sender, method: &str, arg: Vec<u8>| teevm.pic.submit_call(teevm.id, sender, method, arg).unwrap();
    let calls = [
        submit(alice, "run", encode_one(alice_request.clone()).unwrap()),
        submit(alice, "run", encode_one(alice_request).unwrap()),
        submit(
            alice,
            "prepare",
            encode_one(PrepareRequest {
                vk: bytes(&cat),
                nonce: bytes(&nonce),
            })
            .unwrap(),
        ),
        submit(bob, "run", encode_one(bob_request).unwrap()),
    ];
    let [first, second, prepare, other] = calls.map(|call| teevm.pic.await_call(call));
    assert_guest_hit_instruction_limit(decode_one(first.as_ref().unwrap()).unwrap());
    assert_guest_hit_instruction_limit(decode_one(second.as_ref().unwrap()).unwrap());
    assert!(decode_one::<PrepareResult>(prepare.as_ref().unwrap()).unwrap().is_ok());
    assert_eq!(
        decode_one::<RunResult>(other.as_ref().unwrap()).unwrap(),
        Err(uncovered())
    );
    assert_eq!(teevm.credits(alice), Some(0));
    assert_eq!(teevm.credits(bob), Some(run_cap() - 1), "bob's reservation did not fit");
}

#[test]
fn overlapping_runs_from_one_microcent_do_not_start() {
    let teevm = TeeVm::install();
    let alice = principal(0x67);
    let spin = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    let nonce = [37; 32];
    let request = teevm.sealed_request_as(alice, &spin, &nonce, b"", SignatureScheme::Ed25519);
    teevm.grant(alice, 1).unwrap();

    let submit = |arg: Vec<u8>| teevm.pic.submit_call(teevm.id, alice, "run", arg).unwrap();
    let calls = [
        submit(encode_one(request.clone()).unwrap()),
        submit(encode_one(request).unwrap()),
    ];
    let [first, second]: [Vec<u8>; 2] = calls.map(|call| teevm.pic.await_call(call).unwrap());
    let too_low = Err(uncovered());
    assert_eq!(decode_one::<RunResult>(&first).unwrap(), too_low.clone());
    assert_eq!(decode_one::<RunResult>(&second).unwrap(), too_low);
    assert_eq!(teevm.credits(alice), Some(1));
}

#[test]
fn a_run_reservation_that_does_not_fit_does_not_start() {
    let teevm = TeeVm::install();
    let alice = principal(0x68);
    let bob = principal(0x69);
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let spin = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    let nonce = [38; 32];
    let request = teevm.sealed_request_as(alice, &spin, &nonce, b"", SignatureScheme::Ed25519);

    teevm.grant(bob, reservation()).unwrap();
    let before = teevm.credits(bob).unwrap();
    assert_eq!(
        teevm
            .run_as(
                bob,
                teevm.sealed_request_as(bob, &vk, &nonce, SECRET, SignatureScheme::Ed25519)
            )
            .unwrap()
            .committed
            .as_slice(),
        SECRET
    );
    let count = recorded_run_instructions(&teevm);
    let paid = before - teevm.credits(bob).unwrap();
    assert_eq!(paid, i128::from(PRICES.run(count)), "count {count}");
    assert!(
        teevm.credits(bob).unwrap() > 0,
        "a reservation that lands on zero still refunds after the guest returns"
    );

    teevm.grant(alice, CENT).unwrap();
    teevm.prepare_as(alice, &vk, &nonce).unwrap();
    assert_eq!(teevm.credits(alice), Some(0));
    assert_eq!(teevm.run_as(alice, request.clone()), Err(uncovered()));
    assert_eq!(teevm.credits(alice), Some(0), "a zero balance is not charged");

    teevm.grant(alice, 1).unwrap();
    assert!(matches!(
        teevm.prepare_as(alice, &vk, &[39; 32]),
        Err(PrepareError {
            error: Error::BillingFailed(_),
            ..
        })
    ));
    assert_eq!(teevm.credits(alice), Some(1), "one microcent does not pay for prepare");

    let short = run_cap() - 1;
    teevm.grant(alice, u64::try_from(short - 1).unwrap()).unwrap();
    assert_eq!(teevm.credits(alice), Some(short));
    assert_eq!(teevm.run_as(alice, request.clone()), Err(uncovered()));
    assert_eq!(
        teevm.credits(alice),
        Some(short),
        "one microcent short of the reservation does not start a run"
    );

    teevm.grant(alice, 1).unwrap();
    assert_eq!(teevm.credits(alice), Some(run_cap()));
    assert_guest_hit_instruction_limit(teevm.run_raw(alice, request.clone()).unwrap());
    assert_eq!(
        teevm.credits(alice),
        Some(0),
        "the reservation is spent and released, so the balance stays at zero"
    );
    teevm.assert_nothing_reserved(alice);
    assert_eq!(teevm.run_as(alice, request), Err(uncovered()));
    assert_eq!(teevm.credits(alice), Some(0), "zero after a run is not charged again");
}

#[test]
fn checks_before_the_charge_are_free_and_a_failed_guest_is_charged() {
    let teevm = TeeVm::install();
    let alice = principal(0x64);
    let junk = b"not wasm";
    let junk_fee = 70 * CENT + junk.len() as u64 * 100;
    teevm
        .grant(alice, u64::try_from(3 * run_cap()).unwrap() + 2 * junk_fee)
        .unwrap();
    let cat = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let countdown = deployed_vk(&teevm, &wat::parse_str(COUNTDOWN).unwrap());
    let spin = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    let scheme = SignatureScheme::Ed25519;
    let nonce = [35; 32];
    let request = |vk: &[u8; 32]| teevm.sealed_request_as(alice, vk, &nonce, SECRET, scheme);
    let start = teevm.credits(alice).unwrap();

    let missing = RunRequest {
        vk: bytes(&[9; 32]),
        ..request(&cat)
    };
    assert_eq!(teevm.run_as(alice, missing), Err(Error::ModuleNotFound));
    assert_eq!(teevm.public_key_as(alice, &[9; 32], scheme), Err(Error::ModuleNotFound));
    assert_eq!(
        teevm.public_keys_as(alice, &cat, &[]),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert_eq!(
        teevm.run_as(
            alice,
            RunRequest {
                schemes: BTreeSet::new(),
                ..request(&cat)
            }
        ),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert!(matches!(
        teevm.prepare_as(alice, &[9; 31], &nonce),
        Err(PrepareError {
            error: Error::InvalidArgument(_),
            ..
        })
    ));
    assert_eq!(
        teevm.credits(alice),
        Some(start),
        "requests refused before the charge are free"
    );

    let junk_price = i128::from(junk_fee);
    assert!(matches!(teevm.deploy_as(alice, junk), Err(Error::InvalidModule(_))));
    assert_eq!(
        teevm.credits(alice),
        Some(start - junk_price),
        "an invalid module costs the deploy fee"
    );
    assert_eq!(
        teevm.public_key(&module_hash(junk), scheme),
        Err(Error::ModuleNotFound),
        "a refused module is not stored"
    );
    assert!(matches!(teevm.deploy_as(alice, junk), Err(Error::InvalidModule(_))));
    assert_eq!(
        teevm.credits(alice),
        Some(start - 2 * junk_price),
        "each deploy is charged once"
    );

    let mut balance = teevm.credits(alice).unwrap();
    let mut charged = || {
        let now = teevm.credits(alice).unwrap();
        std::mem::replace(&mut balance, now) - now
    };
    let wrong_nonce = RunRequest {
        nonce: bytes(&[36; 32]),
        ..request(&cat)
    };
    assert_eq!(teevm.run_as(alice, wrong_nonce), Err(Error::DecryptionFailed));
    let decrypt_fail_count = recorded_run_instructions(&teevm);
    let decrypt_fail_paid = charged();
    assert_eq!(
        decrypt_fail_paid,
        i128::from(PRICES.run(decrypt_fail_count)),
        "count {decrypt_fail_count}"
    );
    assert!(
        decrypt_fail_paid > cents(10) && decrypt_fail_paid < run_cap(),
        "{decrypt_fail_paid}"
    );
    let bad_ecdsa_len = RunRequest {
        schemes: BTreeSet::from([SignatureScheme::Ecdsa_Secp256k1]),
        committed: Some(bytes(&[0x11; 32])),
        ..request(&cat)
    };
    assert!(matches!(
        teevm.run_as(alice, bad_ecdsa_len),
        Err(Error::InvalidOutput(_))
    ));
    let cat_variable = charged() - cents(10);
    assert!(
        cat_variable > 0 && cents(10) + cat_variable < run_cap(),
        "{cat_variable}"
    );
    assert_eq!(
        teevm.run_as(alice, request(&countdown)).unwrap().committed.as_slice(),
        b""
    );
    let countdown_variable = charged() - cents(10);
    assert!(
        countdown_variable > cat_variable && cents(10) + countdown_variable < run_cap(),
        "{countdown_variable}"
    );
    assert_guest_hit_instruction_limit(teevm.run_raw(alice, request(&spin)).unwrap());
    assert_eq!(charged(), run_cap());
    teevm.assert_nothing_reserved(alice);
}

#[test]
fn prices_are_constants_that_no_caller_can_change() {
    let teevm = TeeVm::install();
    assert_eq!(teevm.prices(), PRICES);
    for (method, call) in [
        (
            "set_prices",
            teevm
                .pic
                .update_call(teevm.id, teevm.controller, "set_prices", encode_one(PRICES).unwrap()),
        ),
        (
            "get_prices",
            teevm
                .pic
                .query_call(teevm.id, teevm.controller, "get_prices", encode_args(()).unwrap()),
        ),
    ] {
        assert!(call.is_err(), "teeVM has no {method} method");
    }

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();
    assert_eq!(teevm.prices(), PRICES);

    let cat = wat::parse_str(CAT).unwrap();
    let before = teevm.credits(teevm.user).unwrap();
    let vk = deployed_vk(&teevm, &cat);
    let deploy_price = cents(70) + cat.len() as i128 * 100;
    assert_eq!(teevm.credits(teevm.user), Some(before - deploy_price));
    teevm.prepare(&vk, &[37; 32]).unwrap();
    assert_eq!(teevm.credits(teevm.user), Some(before - deploy_price - cents(1)));
}

#[test]
fn nothing_is_done_when_the_ledger_cannot_charge() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let before = teevm.credits(teevm.user);

    teevm.set_env_var(teevm.ledger, TEEVM_ID_VAR, None);
    assert!(
        matches!(teevm.deploy(&guest), Err(Error::BillingFailed(_))),
        "the ledger does not know teeVM"
    );
    teevm.set_env_var(teevm.ledger, TEEVM_ID_VAR, Some(teevm.id));

    teevm.set_env_var(teevm.id, LEDGER_ID_VAR, None);
    assert!(
        matches!(teevm.deploy(&guest), Err(Error::BillingFailed(_))),
        "teeVM does not know the ledger"
    );
    teevm.set_env_var(teevm.id, LEDGER_ID_VAR, Some(teevm.ledger));

    teevm.pic.stop_canister(teevm.ledger, Some(teevm.controller)).unwrap();
    assert!(
        matches!(teevm.deploy(&guest), Err(Error::BillingFailed(_))),
        "the ledger rejects the call"
    );
    teevm.pic.start_canister(teevm.ledger, Some(teevm.controller)).unwrap();

    assert_eq!(teevm.credits(teevm.user), before);
    assert_eq!(
        teevm.public_key(&module_hash(&guest), SignatureScheme::Ed25519),
        Err(Error::ModuleNotFound),
        "no refused deploy stored the module"
    );
}

#[test]
fn a_run_the_ledger_cannot_debit_returns_no_result() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let request = teevm.sealed_request(&vk, &[39; 32], SECRET, SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user);

    teevm.pic.stop_canister(teevm.ledger, Some(teevm.controller)).unwrap();
    assert!(
        matches!(teevm.run(request.clone()), Err(Error::BillingFailed(_))),
        "the ledger does not answer, so the guest does not start"
    );
    teevm.pic.start_canister(teevm.ledger, Some(teevm.controller)).unwrap();

    teevm.set_env_var(teevm.ledger, TEEVM_ID_VAR, None);
    assert!(
        matches!(teevm.run(request.clone()), Err(Error::BillingFailed(_))),
        "the upfront charge is refused, so the guest does not start"
    );
    teevm.set_env_var(teevm.ledger, TEEVM_ID_VAR, Some(teevm.id));
    assert_eq!(teevm.credits(teevm.user), before);

    assert_eq!(teevm.run(request).unwrap().committed.as_slice(), SECRET);
}

fn assert_logged(teevm: &TeeVm, line: &str, present: bool) {
    let logs = teevm
        .pic
        .fetch_canister_logs(teevm.id, teevm.controller)
        .expect("canister logs");
    let found = logs
        .iter()
        .any(|record| String::from_utf8_lossy(&record.content).trim() == line);
    assert_eq!(found, present, "{line:?} in {logs:?}");
}

#[test]
fn a_balance_under_the_reservation_does_not_load_the_module() {
    let teevm = TeeVm::install();
    let alice = principal(0x6a);
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let request = teevm.sealed_request_as(alice, &vk, &[47; 32], SECRET, SignatureScheme::Ed25519);
    let short = reservation() - 1;
    teevm.grant(alice, short).unwrap();

    assert_eq!(teevm.run_as(alice, request.clone()), Err(uncovered()));
    assert_eq!(teevm.credits(alice), Some(i128::from(short)));
    assert_logged(&teevm, "run loading", false);

    teevm.grant(alice, 1).unwrap();
    assert_eq!(teevm.credits(alice), Some(run_cap()));
    assert_eq!(teevm.run_as(alice, request).unwrap().committed.as_slice(), SECRET);
    assert_logged(&teevm, "run loading", true);
    assert!(teevm.credits(alice).unwrap() > 0);
}

fn public_keys_reservation() -> u64 {
    PRICES.public_keys_reservation(MAX_RUN_INSTRUCTIONS).unwrap()
}

fn public_keys_cap() -> i128 {
    i128::from(public_keys_reservation())
}

/// The instruction count a paid method priced, from its log line.
fn recorded_instructions(teevm: &TeeVm, label: &str) -> u64 {
    let prefix = format!("{label} instructions ");
    let logs = teevm
        .pic
        .fetch_canister_logs(teevm.id, teevm.controller)
        .expect("canister logs");
    for record in logs.iter().rev() {
        let text = String::from_utf8_lossy(&record.content);
        if let Some(count) = text.strip_prefix(&prefix) {
            return count.trim().parse().expect(count);
        }
    }
    panic!("{label} did not record an instruction count: {logs:?}");
}

/// The instruction count `run` priced, from its log line.
fn recorded_run_instructions(teevm: &TeeVm) -> u64 {
    recorded_instructions(teevm, "run")
}

#[test]
fn a_finished_run_charges_exactly_the_recorded_instruction_count() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let request = teevm.sealed_request(&vk, &[44; 32], SECRET, SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user).unwrap();
    assert_eq!(teevm.run(request).unwrap().committed.as_slice(), SECRET);

    let count = recorded_run_instructions(&teevm);
    let paid = before - teevm.credits(teevm.user).unwrap();
    let price = i128::from(PRICES.run(count));
    assert_eq!(paid, price, "count {count}");
    assert!(count > 0, "{count}");
    assert_ne!(
        paid,
        cents(10) + i128::try_from(count).unwrap(),
        "instructions are priced at 25,000 microcents per million, not one each"
    );
    assert!(price < run_cap());
}

#[test]
fn run_bills_key_derivation_and_signing_instructions() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let nonce = [47; 32];
    let encryption_key = teevm.prepare(&vk, &nonce).unwrap().encryption_key;
    let encrypted_input = seal(&encryption_key, &vk, &nonce, &teevm.user, SECRET);
    let make_request = |scheme: SignatureScheme, committed: Option<&[u8]>| RunRequest {
        vk: bytes(&vk),
        nonce: bytes(&nonce),
        encrypted_input: bytes(&encrypted_input),
        schemes: BTreeSet::from([scheme]),
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: committed.map(bytes),
    };

    let before_no_sign = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.run(make_request(SignatureScheme::Ed25519, Some(b"wrong"))),
        Err(Error::InvalidOutput("output does not match committed".to_string()))
    );
    let no_sign_count = recorded_run_instructions(&teevm);
    let no_sign_paid = before_no_sign - teevm.credits(teevm.user).unwrap();
    assert_eq!(no_sign_paid, i128::from(PRICES.run(no_sign_count)));

    let before_ed25519 = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm
            .run(make_request(SignatureScheme::Ed25519, None))
            .unwrap()
            .committed
            .as_slice(),
        SECRET
    );
    let ed25519_count = recorded_run_instructions(&teevm);
    let ed25519_paid = before_ed25519 - teevm.credits(teevm.user).unwrap();
    assert_eq!(ed25519_paid, i128::from(PRICES.run(ed25519_count)));
    assert!(
        ed25519_count > no_sign_count,
        "signing run must count derivation and signing instructions ({ed25519_count} vs {no_sign_count})"
    );
    assert!(ed25519_paid > no_sign_paid);

    let before_falcon = teevm.credits(teevm.user).unwrap();
    let falcon_response = teevm
        .run(make_request(SignatureScheme::Fn_Dsa_1024_V0_4_0, None))
        .unwrap();
    assert_eq!(falcon_response.committed.as_slice(), SECRET);
    let falcon_count = recorded_run_instructions(&teevm);
    let falcon_paid = before_falcon - teevm.credits(teevm.user).unwrap();
    assert_eq!(falcon_paid, i128::from(PRICES.run(falcon_count)));
    assert!(
        falcon_count > ed25519_count + 400_000_000,
        "Falcon-1024 derive+sign must be counted inside the run instruction bill ({falcon_count} vs {ed25519_count})"
    );
    assert!(
        falcon_paid > ed25519_paid + cents(10) && falcon_paid < run_cap(),
        "Falcon-1024 signing adds >$0.10 to the run bill ({falcon_paid} vs {ed25519_paid})"
    );
}

#[test]
fn public_keys_reserves_and_refunds_to_floor_or_instructions() {
    let teevm = TeeVm::install();
    let alice = principal(0x6d);
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());

    let short = public_keys_reservation() - 1;
    teevm.grant(alice, short).unwrap();
    assert_eq!(
        teevm.public_key_as(alice, &vk, SignatureScheme::Ed25519),
        Err(uncovered())
    );
    assert_eq!(teevm.credits(alice), Some(i128::from(short)));

    teevm.grant(alice, 1).unwrap();
    let before_ed25519 = teevm.credits(alice).unwrap();
    assert_eq!(before_ed25519, public_keys_cap());
    assert!(teevm.public_key_as(alice, &vk, SignatureScheme::Ed25519).is_ok());
    let ed25519_count = recorded_instructions(&teevm, "public_keys");
    let ed25519_paid = before_ed25519 - teevm.credits(alice).unwrap();
    assert!(ed25519_count > 100_000_000, "{ed25519_count}");
    assert_eq!(
        ed25519_paid,
        i128::from(PRICES.public_keys(ed25519_count)),
        "count {ed25519_count}"
    );
    assert!(
        ed25519_paid > cents(1) && ed25519_paid < public_keys_cap(),
        "Ed25519 plus Falcon-1024 attestation bills its instruction term above the $0.01 floor ({ed25519_paid})"
    );

    teevm.grant(alice, 100 * DOLLAR).unwrap();
    let before_falcon = teevm.credits(alice).unwrap();
    assert!(
        teevm
            .public_key_as(alice, &vk, SignatureScheme::Fn_Dsa_1024_V0_4_0)
            .is_ok()
    );
    let falcon_count = recorded_instructions(&teevm, "public_keys");
    let falcon_paid = before_falcon - teevm.credits(alice).unwrap();
    assert!(
        falcon_count > ed25519_count + 400_000_000,
        "{falcon_count} vs {ed25519_count}"
    );
    assert_eq!(
        falcon_paid,
        i128::from(PRICES.public_keys(falcon_count)),
        "count {falcon_count}"
    );
    assert!(
        falcon_paid > ed25519_paid + cents(10) && falcon_paid < public_keys_cap(),
        "Falcon-1024 public_keys adds >$0.10 over Ed25519 ({falcon_paid} vs {ed25519_paid})"
    );
}

#[test]
fn an_older_ledger_keeps_the_reservation() {
    let teevm = TeeVm::install_with(canister_wasm(), ledger_base_wasm());
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let request = teevm.sealed_request(&vk, &[45; 32], SECRET, SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user).unwrap();

    assert_eq!(teevm.run(request).unwrap().committed.as_slice(), SECRET);
    assert_eq!(
        teevm.credits(teevm.user),
        Some(before - run_cap()),
        "this ledger charges and cannot credit the unused part back"
    );
    assert_logged(&teevm, "run loading", true);
}

#[test]
fn proc_exit_zero_from_start_succeeds_and_is_refunded() {
    let wasm = wat::parse_str(
        r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (func $_start
                (i32.store8 (i32.const 64) (i32.const 65))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 1))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                (call $exit (i32.const 0)))
            (export "_start" (func $_start))
            (start $_start))"#,
    )
    .unwrap();
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wasm);
    let request = teevm.sealed_request(&vk, &[46; 32], b"", SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user).unwrap();

    assert_eq!(teevm.run(request).unwrap().committed.as_slice(), b"A");
    let count = recorded_run_instructions(&teevm);
    let paid = before - teevm.credits(teevm.user).unwrap();
    assert_eq!(paid, i128::from(PRICES.run(count)), "count {count}");
    assert!(paid < run_cap(), "proc_exit(0) is refunded down from the reservation");
}

#[test]
fn a_finished_paid_call_leaves_no_reservation() {
    let teevm = TeeVm::install();
    let user = teevm.user;
    let wasm = wat::parse_str(CAT).unwrap();

    teevm.deploy(&wasm).unwrap();
    teevm.assert_nothing_reserved(user);
    assert!(matches!(teevm.deploy(b"not wasm"), Err(Error::InvalidModule(_))));
    teevm.assert_nothing_reserved(user);

    let vk = module_hash(&wasm);
    teevm.prepare(&vk, &[1; 32]).unwrap();
    teevm.assert_nothing_reserved(user);
    assert!(matches!(
        teevm.prepare(&[9; 32], &[2; 32]),
        Err(PrepareError {
            error: Error::ModuleNotFound,
            ..
        })
    ));
    teevm.assert_nothing_reserved(user);

    teevm.public_key(&vk, SignatureScheme::Ed25519).unwrap();
    teevm.assert_nothing_reserved(user);

    teevm
        .run(teevm.sealed_request(&vk, &[3; 32], SECRET, SignatureScheme::Ed25519))
        .unwrap();
    teevm.assert_nothing_reserved(user);

    let bad = RunRequest {
        vk: bytes(&vk),
        nonce: bytes(&[4; 32]),
        encrypted_input: bytes(b"not a valid ciphertext"),
        schemes: BTreeSet::from([SignatureScheme::Ed25519]),
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: None,
    };
    assert_eq!(teevm.run(bad), Err(Error::DecryptionFailed));
    teevm.assert_nothing_reserved(user);
}

#[test]
fn decryption_failure_charges_and_refunds_unused_reservation() {
    let teevm = TeeVm::install();
    let alice = principal(0x6b);
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let nonce = [48; 32];
    let bad_request = RunRequest {
        vk: bytes(&vk),
        nonce: bytes(&nonce),
        encrypted_input: bytes(b"not a valid ciphertext"),
        schemes: BTreeSet::from([SignatureScheme::Ed25519]),
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: None,
    };

    let short = reservation() - 1;
    teevm.grant(alice, short).unwrap();
    assert_eq!(teevm.run_as(alice, bad_request.clone()), Err(uncovered()));
    assert_eq!(teevm.credits(alice), Some(i128::from(short)));

    teevm.grant(alice, 1).unwrap();
    let before = teevm.credits(alice).unwrap();
    assert_eq!(before, run_cap());
    assert_eq!(teevm.run_as(alice, bad_request), Err(Error::DecryptionFailed));
    assert_logged(&teevm, "run loading", false);

    let count = recorded_run_instructions(&teevm);
    let paid = before - teevm.credits(alice).unwrap();
    assert_eq!(paid, i128::from(PRICES.run(count)), "count {count}");
    assert!(count > 0, "{count}");
    assert!(
        paid > cents(10) && paid < run_cap(),
        "decrypt failure pays base fee plus instructions used, not the reservation ({paid})"
    );
    assert!(
        teevm.credits(alice).unwrap() > 0,
        "unused part of the reservation is refunded after decrypt failure"
    );
}

#[test]
fn run_skips_raw_rand_unless_an_aux_scheme_is_about_to_sign() {
    let teevm = TeeVm::install();
    let payload = [0x5a; 32];
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let trap = deployed_vk(
        &teevm,
        &wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start") unreachable))"#).unwrap(),
    );
    let order: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
        0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ];

    for digest in [[0u8; 32], order] {
        let request = teevm.sealed_signing(
            teevm.user,
            &vk,
            &digest,
            &digest,
            &[SignatureScheme::Ecdsa_Secp256k1],
            &SIGNING_NONCE,
            Some(&digest),
        );
        let before = teevm.credits(teevm.user).unwrap();
        assert_eq!(
            teevm.run(request),
            Err(Error::InvalidArgument(
                "committed must not be zero modulo the secp256k1 order for ecdsa-secp256k1".to_string()
            ))
        );
        assert_eq!(teevm.credits(teevm.user), Some(before));
        assert_logged(&teevm, "run raw_rand", false);
    }

    let bad = RunRequest {
        vk: bytes(&vk),
        nonce: bytes(&[0x72; 32]),
        encrypted_input: bytes(b"not a ciphertext"),
        schemes: BTreeSet::from([SignatureScheme::Schnorr_Secp256k1]),
        signing_nonce: bytes(&SIGNING_NONCE),
        committed: None,
    };
    assert_eq!(teevm.run(bad), Err(Error::DecryptionFailed));
    assert_logged(&teevm, "run loading", false);
    assert_logged(&teevm, "run raw_rand", false);

    let trapped = teevm.sealed_request(&trap, &[0x73; 32], b"x", SignatureScheme::Schnorr_Secp256k1);
    assert!(matches!(teevm.run(trapped), Err(Error::GuestFailed(_))));
    assert_logged(&teevm, "run raw_rand", false);

    let ecdsa = teevm.sealed_signing(
        teevm.user,
        &vk,
        &[0x74; 32],
        &payload,
        &[SignatureScheme::Ecdsa_Secp256k1],
        &SIGNING_NONCE,
        Some(&payload),
    );
    let ecdsa = teevm.run(ecdsa).unwrap();
    assert_eq!(ecdsa.committed.as_slice(), payload.as_slice());
    assert_signed(
        SignatureScheme::Ecdsa_Secp256k1,
        scheme_key(&teevm, &vk, SignatureScheme::Ecdsa_Secp256k1),
        &ecdsa,
    );
    assert_logged(&teevm, "run raw_rand", false);

    let ed25519 = teevm.sealed_request(&vk, &[0x75; 32], &payload, SignatureScheme::Ed25519);
    let ed25519 = teevm.run(ed25519).unwrap();
    assert_eq!(ed25519.committed.as_slice(), payload.as_slice());
    assert_signed(
        SignatureScheme::Ed25519,
        scheme_key(&teevm, &vk, SignatureScheme::Ed25519),
        &ed25519,
    );
    assert_logged(&teevm, "run raw_rand", false);

    let both = teevm.sealed_signing(
        teevm.user,
        &vk,
        &[0x76; 32],
        &payload,
        &[SignatureScheme::Ecdsa_Secp256k1, SignatureScheme::Ed25519],
        &SIGNING_NONCE,
        Some(&payload),
    );
    let both = teevm.run(both).unwrap();
    assert_eq!(both.signatures.len(), 2);
    assert_logged(&teevm, "run raw_rand", false);

    let mismatch = teevm.sealed_signing(
        teevm.user,
        &vk,
        &[0x77; 32],
        &payload,
        &[SignatureScheme::Schnorr_Secp256k1],
        &SIGNING_NONCE,
        Some(b"not the stdout"),
    );
    assert_eq!(
        teevm.run(mismatch),
        Err(Error::InvalidOutput("output does not match committed".to_string()))
    );
    assert_logged(&teevm, "run raw_rand", false);
    let guest_count = recorded_run_instructions(&teevm);

    let schnorr = teevm.sealed_request(&vk, &[0x78; 32], &payload, SignatureScheme::Schnorr_Secp256k1);
    let schnorr = teevm.run(schnorr).unwrap();
    assert_eq!(schnorr.committed.as_slice(), payload.as_slice());
    assert_signed(
        SignatureScheme::Schnorr_Secp256k1,
        scheme_key(&teevm, &vk, SignatureScheme::Schnorr_Secp256k1),
        &schnorr,
    );
    assert_logged(&teevm, "run raw_rand", true);
    let signed_count = recorded_run_instructions(&teevm);
    assert!(
        signed_count > guest_count,
        "a hedged run bills the guest execution and signing ({signed_count} vs {guest_count})"
    );
}

#[test]
fn short_old_format_and_off_curve_ciphertexts_charge_and_refund() {
    let teevm = TeeVm::install();
    let alice = principal(0x6c);
    teevm.grant(alice, 100 * DOLLAR).unwrap();
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let nonce = [49; 32];
    let encryption_key = teevm.prepare_as(alice, &vk, &nonce).unwrap().encryption_key;
    assert_eq!(encryption_key.len(), 1665);

    let (_, x25519_pk) = X25519HkdfSha256::derive_keypair(&[0x55; 32]);
    let old_format = seal_without_caller::<X25519HkdfSha256>(&x25519_pk.to_bytes(), &vk, &nonce, SECRET);
    assert_eq!(old_format.len(), 32 + SECRET.len() + 16);

    let sealed = seal(&encryption_key, &vk, &nonce, &alice, SECRET);
    let mut off_curve_y = sealed.clone();
    off_curve_y[1664] ^= 1;

    let mut negated = sealed.clone();
    negate_p384_y(&mut negated[1568..1665]);

    let mut off_curve = sealed.clone();
    let mut point = [0u8; 97];
    point[0] = 0x04;
    point[48] = 1;
    point[96] = 1;
    off_curve[1568..1665].copy_from_slice(&point);
    let sk = <MlKem1024P384 as hpke::Kem>::PrivateKey::from_bytes(&[9u8; 32]).unwrap();
    let enc = <MlKem1024P384 as hpke::Kem>::EncappedKey::from_bytes(&off_curve[..1665])
        .expect("0x04 || x=1 || y=1 is valid SEC1 syntax");
    assert!(matches!(
        MlKem1024P384::decap(&sk, None, &enc),
        Err(HpkeError::DecapError)
    ));
    let flipped = <MlKem1024P384 as hpke::Kem>::EncappedKey::from_bytes(&off_curve_y[..1665])
        .expect("flipping the low byte of Y keeps SEC1 syntax");
    assert!(
        matches!(MlKem1024P384::decap(&sk, None, &flipped), Err(HpkeError::DecapError)),
        "flipping the low byte of Y leaves the point off P-384, rejected at point decode"
    );
    let on_curve = <MlKem1024P384 as hpke::Kem>::EncappedKey::from_bytes(&negated[..1665])
        .expect("0x04 || x || (p - y) is valid SEC1");
    assert!(
        MlKem1024P384::decap(&sk, None, &on_curve).is_ok(),
        "p - y stays on the curve, so decap succeeds"
    );

    let cases: [(&str, Vec<u8>); 6] = [
        ("empty", Vec::new()),
        ("short 1664 bytes", sealed[..1664].to_vec()),
        ("old-format X25519 ciphertext", old_format),
        ("off-curve P-384 Y byte, rejected at point decode", off_curve_y),
        ("on-curve negated P-384 point", negated),
        ("off-curve P-384 enc", off_curve),
    ];

    for (label, encrypted_input) in cases {
        let before = teevm.credits(alice).unwrap();
        let request = RunRequest {
            vk: bytes(&vk),
            nonce: bytes(&nonce),
            encrypted_input: bytes(&encrypted_input),
            schemes: BTreeSet::from([SignatureScheme::Ed25519]),
            signing_nonce: bytes(&SIGNING_NONCE),
            committed: None,
        };
        assert_eq!(teevm.run_as(alice, request), Err(Error::DecryptionFailed), "{label}");
        assert_logged(&teevm, "run loading", false);

        let count = recorded_run_instructions(&teevm);
        let paid = before - teevm.credits(alice).unwrap();
        assert_eq!(paid, i128::from(PRICES.run(count)), "{label}: count {count}");
        assert!(
            paid > cents(10) && paid < run_cap(),
            "{label}: expected base plus instructions refunded ({paid})"
        );
    }
}

#[test]
fn ecdsa_length_rule_rejects_bad_lengths_charged_and_refunded_while_other_schemes_sign() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&wat::parse_str(CAT).unwrap()).unwrap();
    let vk = vk_of(&deployed);

    let bad_payloads: [&[u8]; 3] = [&[], &[0xaa; 31], &[0xaa; 33]];
    for (i, payload) in bad_payloads.iter().enumerate() {
        let base_nonce = 0x80u8 + (i as u8) * 10;

        let req = teevm.sealed_signing(
            teevm.user,
            &vk,
            &[base_nonce; 32],
            payload,
            &[SignatureScheme::Ecdsa_Secp256k1],
            &SIGNING_NONCE,
            Some(&[0x11; 32]),
        );
        let before = teevm.credits(teevm.user).unwrap();
        assert!(
            matches!(teevm.run(req), Err(Error::InvalidOutput(_))),
            "ECDSA must reject {}-byte stdout",
            payload.len()
        );
        let count = recorded_run_instructions(&teevm);
        let paid = before - teevm.credits(teevm.user).unwrap();
        assert_eq!(paid, i128::from(PRICES.run(count)), "count {count}");
        assert!(paid > cents(10) && paid < run_cap(), "paid {paid}");

        let mixed = teevm.sealed_signing(
            teevm.user,
            &vk,
            &[base_nonce + 1; 32],
            payload,
            &[
                SignatureScheme::Ed25519,
                SignatureScheme::Schnorr_Secp256k1,
                SignatureScheme::Ecdsa_Secp256k1,
                SignatureScheme::Fn_Dsa_1024_V0_4_0,
            ],
            &SIGNING_NONCE,
            Some(&[0x11; 32]),
        );
        let before = teevm.credits(teevm.user).unwrap();
        assert!(
            matches!(teevm.run(mixed), Err(Error::InvalidOutput(_))),
            "mixed list with ECDSA must reject {}-byte stdout",
            payload.len()
        );
        let count = recorded_run_instructions(&teevm);
        let paid = before - teevm.credits(teevm.user).unwrap();
        assert_eq!(paid, i128::from(PRICES.run(count)), "count {count}");
        assert!(paid > cents(10) && paid < run_cap(), "paid {paid}");

        for (j, scheme) in [
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ed25519,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
        ]
        .into_iter()
        .enumerate()
        {
            let response = teevm
                .prove(&vk, &[base_nonce + 2 + j as u8; 32], payload, scheme)
                .unwrap();
            assert_eq!(response.committed.as_slice(), *payload);
            assert_signed(scheme, scheme_key(&teevm, &vk, scheme), &response);
        }
    }

    let valid32 = [0x5au8; 32];
    let single = teevm
        .prove_precommit(&vk, &[0xb0; 32], &valid32, SignatureScheme::Ecdsa_Secp256k1, &valid32)
        .unwrap();
    assert_eq!(single.committed.as_slice(), valid32.as_slice());
    assert_signed(
        SignatureScheme::Ecdsa_Secp256k1,
        scheme_key(&teevm, &vk, SignatureScheme::Ecdsa_Secp256k1),
        &single,
    );

    let all = teevm
        .prove_with_precommit(&vk, &[0xb1; 32], &valid32, &SignatureScheme::ALL, Some(&valid32))
        .unwrap();
    assert_eq!(all.committed.as_slice(), valid32.as_slice());
    assert_eq!(all.signatures.len(), SignatureScheme::ALL.len());
    for (&scheme, sig) in &all.signatures {
        assert!(
            signing::verify(scheme, scheme_key(&teevm, &vk, scheme).as_slice(), &valid32, sig),
            "{scheme:?}"
        );
    }
}

fn push_bytes_u32(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_bip143_input(
    tx_bytes: &[u8],
    input_index: u32,
    amount: u64,
    script_code: &[u8],
    sighash_type: u32,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0);
    push_bytes_u32(&mut buf, tx_bytes);
    buf.extend_from_slice(&input_index.to_le_bytes());
    buf.extend_from_slice(&amount.to_le_bytes());
    push_bytes_u32(&mut buf, script_code);
    buf.extend_from_slice(&sighash_type.to_le_bytes());
    buf
}

fn encode_bip341_keypath_input(tx_bytes: &[u8], input_index: u32, hash_type: u8, prevouts: &[(u64, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(1);
    push_bytes_u32(&mut buf, tx_bytes);
    buf.extend_from_slice(&input_index.to_le_bytes());
    buf.push(hash_type);
    buf.extend_from_slice(&u32::try_from(prevouts.len()).unwrap().to_le_bytes());
    for (amount, spk) in prevouts {
        buf.extend_from_slice(&amount.to_le_bytes());
        push_bytes_u32(&mut buf, spk);
    }
    buf
}

struct TapscriptSighashInput<'a> {
    mode: u8,
    tx_bytes: &'a [u8],
    input_index: u32,
    hash_type: u8,
    prevouts: &'a [(u64, &'a [u8])],
    leaf_version: u8,
    tapscript: &'a [u8],
    codesep_pos: u32,
}

fn encode_bip342_tapscript_input(input: &TapscriptSighashInput<'_>) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(input.mode);
    push_bytes_u32(&mut buf, input.tx_bytes);
    buf.extend_from_slice(&input.input_index.to_le_bytes());
    buf.push(input.hash_type);
    buf.extend_from_slice(&u32::try_from(input.prevouts.len()).unwrap().to_le_bytes());
    for (amount, spk) in input.prevouts {
        buf.extend_from_slice(&amount.to_le_bytes());
        push_bytes_u32(&mut buf, spk);
    }
    buf.push(input.leaf_version);
    push_bytes_u32(&mut buf, input.tapscript);
    buf.extend_from_slice(&input.codesep_pos.to_le_bytes());
    buf
}

#[test]
fn btc_sighash_vectors_through_guest() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&btc_sighash_guest()).unwrap();
    let vk = vk_of(&deployed);
    let secp = secp256k1::Secp256k1::verification_only();

    {
        let tx_bytes = hex::decode(
            "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffff\
             ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206\
             000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42db\
             ee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
        )
        .unwrap();
        let amount = 600_000_000u64;
        let script_pubkey = ScriptBuf::from_bytes(hex::decode("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1").unwrap());
        let script_code = hex::decode("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac").unwrap();
        let expected = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670";

        let stdin = encode_bip143_input(&tx_bytes, 1, amount, &script_code, 1);
        let expected_bytes = hex::decode(expected).unwrap();
        let resp = teevm
            .prove_precommit(
                &vk,
                &[0xc0; 32],
                &stdin,
                SignatureScheme::Ecdsa_Secp256k1,
                &expected_bytes,
            )
            .unwrap();
        assert_eq!(hex::encode(&resp.committed), expected);
        assert_signed(
            SignatureScheme::Ecdsa_Secp256k1,
            scheme_key(&teevm, &vk, SignatureScheme::Ecdsa_Secp256k1),
            &resp,
        );

        let tx: Transaction = deserialize(&tx_bytes).unwrap();
        let mut cache = SighashCache::new(&tx);
        let rust_btc = cache
            .p2wpkh_signature_hash(1, &script_pubkey, Amount::from_sat(amount), EcdsaSighashType::All)
            .unwrap();
        assert_eq!(resp.committed.as_slice(), rust_btc.to_byte_array().as_slice());
    }

    {
        let tx_bytes = hex::decode(
            "0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff\
             0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a\
             010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000",
        )
        .unwrap();
        let amount = 4_900_000_000u64;
        let tx: Transaction = deserialize(&tx_bytes).unwrap();

        let cases = [
            (
                "21026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac",
                "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391",
                0xc1u8,
            ),
            (
                "210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac",
                "fef7bd749cce710c5c052bd796df1af0d935e59cea63736268bcbe2d2134fc47",
                0xc2u8,
            ),
        ];

        for (script_hex, expected, nonce_tag) in cases {
            let script_code = hex::decode(script_hex).unwrap();
            let stdin = encode_bip143_input(&tx_bytes, 1, amount, &script_code, 3);
            let expected_bytes = hex::decode(expected).unwrap();
            let resp = teevm
                .prove_precommit(
                    &vk,
                    &[nonce_tag; 32],
                    &stdin,
                    SignatureScheme::Ecdsa_Secp256k1,
                    &expected_bytes,
                )
                .unwrap();
            assert_eq!(hex::encode(&resp.committed), expected);
            assert_signed(
                SignatureScheme::Ecdsa_Secp256k1,
                scheme_key(&teevm, &vk, SignatureScheme::Ecdsa_Secp256k1),
                &resp,
            );

            let mut cache = SighashCache::new(&tx);
            let rust_btc = cache
                .p2wsh_signature_hash(
                    1,
                    &ScriptBuf::from_bytes(script_code),
                    Amount::from_sat(amount),
                    EcdsaSighashType::Single,
                )
                .unwrap();
            assert_eq!(resp.committed.as_slice(), rust_btc.to_byte_array().as_slice());
        }
    }

    {
        let tx_bytes = hex::decode(
            "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000\
             d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f58338\
             4333689228c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff0689180aa63b30cb162\
             a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7\
             461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe39\
             41215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f8485\
             31bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd\
             4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af1010000\
             0000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb00\
             00000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0065cd1d",
        )
        .unwrap();
        let utxos: Vec<(u64, Vec<u8>)> = vec![
            (
                420_000_000,
                hex::decode("512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343").unwrap(),
            ),
            (
                462_000_000,
                hex::decode("5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3").unwrap(),
            ),
            (
                294_000_000,
                hex::decode("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac").unwrap(),
            ),
            (
                504_000_000,
                hex::decode("5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e").unwrap(),
            ),
            (
                630_000_000,
                hex::decode("512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605").unwrap(),
            ),
            (
                378_000_000,
                hex::decode("00147dd65592d0ab2fe0d0257d571abf032cd9db93dc").unwrap(),
            ),
            (
                672_000_000,
                hex::decode("512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831").unwrap(),
            ),
            (
                546_000_000,
                hex::decode("5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5").unwrap(),
            ),
            (
                588_000_000,
                hex::decode("512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220").unwrap(),
            ),
        ];
        let prevout_refs: Vec<(u64, &[u8])> = utxos.iter().map(|(a, s)| (*a, s.as_slice())).collect();
        let tx_outs: Vec<TxOut> = utxos
            .iter()
            .map(|(a, s)| TxOut {
                value: Amount::from_sat(*a),
                script_pubkey: ScriptBuf::from_bytes(s.clone()),
            })
            .collect();
        let tx: Transaction = deserialize(&tx_bytes).unwrap();

        let vectors = [
            (
                0u32,
                0x03u8,
                TapSighashType::Single,
                "2514a6272f85cfa0f45eb907fcb0d121b808ed37c6ea160a5a9046ed5526d555",
            ),
            (
                1,
                0x83,
                TapSighashType::SinglePlusAnyoneCanPay,
                "325a644af47e8a5a2591cda0ab0723978537318f10e6a63d4eed783b96a71a4d",
            ),
            (
                3,
                0x01,
                TapSighashType::All,
                "bf013ea93474aa67815b1b6cc441d23b64fa310911d991e713cd34c7f5d46669",
            ),
            (
                4,
                0x00,
                TapSighashType::Default,
                "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef",
            ),
            (
                6,
                0x02,
                TapSighashType::None,
                "15f25c298eb5cdc7eb1d638dd2d45c97c4c59dcaec6679cfc16ad84f30876b85",
            ),
            (
                7,
                0x82,
                TapSighashType::NonePlusAnyoneCanPay,
                "cd292de50313804dabe4685e83f923d2969577191a3e1d2882220dca88cbeb10",
            ),
            (
                8,
                0x81,
                TapSighashType::AllPlusAnyoneCanPay,
                "cccb739eca6c13a8a89e6e5cd317ffe55669bbda23f2fd37b0f18755e008edd2",
            ),
        ];

        for (i, (input_index, hash_type_byte, tap_ht, expected)) in vectors.into_iter().enumerate() {
            let stdin = encode_bip341_keypath_input(&tx_bytes, input_index, hash_type_byte, &prevout_refs);
            let resp = teevm
                .prove(&vk, &[0xc3 + i as u8; 32], &stdin, SignatureScheme::Schnorr_Secp256k1)
                .unwrap();
            assert_eq!(hex::encode(&resp.committed), expected, "BIP-341 vector {i}");
            assert_signed(
                SignatureScheme::Schnorr_Secp256k1,
                scheme_key(&teevm, &vk, SignatureScheme::Schnorr_Secp256k1),
                &resp,
            );

            let mut cache = SighashCache::new(&tx);
            let rust_btc = cache
                .taproot_key_spend_signature_hash(input_index as usize, &Prevouts::All(&tx_outs), tap_ht)
                .unwrap();
            assert_eq!(resp.committed.as_slice(), rust_btc.to_byte_array().as_slice());
        }
    }

    {
        struct TapscriptVector {
            tx_hex: &'static str,
            input_index: u32,
            prevouts_hex: &'static [&'static str],
            witness_sig_hex: &'static str,
            tapscript_hex: &'static str,
            ht_byte: u8,
            tap_ht: TapSighashType,
        }

        let tapscript_vectors = [
            TapscriptVector {
                tx_hex: "0100000001ddb2d1de17f84bb3312c77e5e74a859e98747a5c2b4f50e6647c7a8807bcae70850000000057f30da7019a51c600000000001600140e8e3fbf119e09a5fc3f68e7b55bdfc60c826e0706020000",
                input_index: 0,
                prevouts_hex: &[
                    "7a0f67010000000022512016fc48af8fffaf17dd21d4db6786ace85d6ce29e1782411bf675e522aab4dcce",
                ],
                witness_sig_hex: "b8e59e357c2346aef8739cd1e484db442ba1fd6fdde5f90bfea507673d0595e45c79871c307dc2de988ab4830dd87fe2f1731a07bfb84a913b3209c8995d740a",
                tapscript_hex: "20e6454fcf98cd3d7a537d3703a89786aa0b8f93cb25cd246a035259bd81963ca1ac",
                ht_byte: 0x00,
                tap_ht: TapSighashType::Default,
            },
            TapscriptVector {
                tx_hex: "d998923e01bbf0669b77628b7b1b09916390e2652a19d81974fd743ea91e828b3a0dfd767e3a000000008cacf8c50176fd6200000000001976a914372319cd886a7ebbba82b245433db332d4d8da7a88ac3bef0848",
                input_index: 0,
                prevouts_hex: &[
                    "e2ff5101000000002251208eafa4b30086c92a46d11e6f07fc1ccaf97c6a08c24a10a6f94168d624b9eda7",
                ],
                witness_sig_hex: "ea891536a99136d8b7e49123badc80574e14466a13bf5ffda04af1f051e4b1a9f2e9b59936bfa60bf74c25072c0e61d7056102bfed6097beef81cd0ddfd8c53201",
                tapscript_hex: "20b9e0b1e94451375dc6d27fa12c5a5e5c96bae7bb8cba7a81b02413942c837492ac",
                ht_byte: 0x01,
                tap_ht: TapSighashType::All,
            },
            TapscriptVector {
                tx_hex: "a9325e89012f2f3956ee8f92af56fe14143724a2e11497a2a1e799e21067dbaed072b6718c0301000000eff73dbb0197c67100000000001600145b36ef2f9073484572ad8151963058bedccde43cc5040000",
                input_index: 0,
                prevouts_hex: &[
                    "3c8b4f01000000002251201db5ca092bb4c6b7d6fb5c0e510b55c108227510d87b03096f8faeb2b4b37e49",
                ],
                witness_sig_hex: "5924020feceb93b6383c4d0e2848a1ab55bac33799fa778cf545fca043a68e208c85f881c262cd0d401cfb6dfcd9129ae46fcaab64a6f42f44cf430a92ae266602",
                tapscript_hex: "20a5881c7d8e1e63d35964b5de86ac16f5174592f78c24ea1cdeadfa26c3d03c70ac",
                ht_byte: 0x02,
                tap_ht: TapSighashType::None,
            },
            TapscriptVector {
                tx_hex: "0100000001ef3d424333772f3a6faf02ee3a3e1549528c323f2d14561fa8a7428994f8c330f000000000eba6094b023f95b10100000000160014e6b66ae0a3ef58ff8fddb11ccd4b38476fb54b8158020000000000001600142518e01f07e65cb73c1c0295f6dcae64b0e3e7d24b000000",
                input_index: 0,
                prevouts_hex: &[
                    "8b67b3010000000022512061756be82e4de96ebc062776069f8156e9e70fa8b1f9c580457a74071381b70f",
                ],
                witness_sig_hex: "cc52327650e36a2eca83ea59b9009405c56c095310618c9e02abad412d7c2960c13caa9d5bb121222984ccb981b5d925e68088d168599e84e37b5f9ab546462b03",
                tapscript_hex: "2058846598e47111c091fd8bde79c5078b074ce2ec0aa2d1c25e19d22dcc203a1dac",
                ht_byte: 0x03,
                tap_ht: TapSighashType::Single,
            },
            TapscriptVector {
                tx_hex: "7adf833502a92dfe4b65a7bee4183a9853bcd600e582fb0ef4d568fcd55776497a9acbc28ceb01000000bf9e609287447e56572b7bf9514ce0399f9569ae114ce38e74e3ffc3fe384adf020b57aeef00000000d62ff98802cce2a2000000000017a9141dfd93168508ec47fa61c3ef08339f580beefe7e875802000000000000160014443290f2a242ecc85ccc736cdd189d591c79e3beffd6f43c",
                input_index: 0,
                prevouts_hex: &[
                    "8d6c3e00000000002251201d76fccd4e33c686530ec7c775a22b12955fa496bfb92a22e12fc9cba8460409",
                    "cfb9660000000000225120f40c5394393ae3524546d8a858e2856de82209b3ea6313f73bbd398966d76773",
                ],
                witness_sig_hex: "2d21b1b7b61b529e4513f603f56fb327112b203e9b68ecef4ecd2fc11aa12571daa6b2ffe022650fa145c2462a1f587869cdf4006aa0b49e603cc439e1e1013e81",
                tapscript_hex: "20391dcc7e2924162e93a41859b03033bbe72280c7853adbd9255f530af886baedad51",
                ht_byte: 0x81,
                tap_ht: TapSighashType::AllPlusAnyoneCanPay,
            },
            TapscriptVector {
                tx_hex: "0200000001745c5bf9b9cc590b021c19df533c4851efd1906f6dfa4a0f057510f1c36e1340000100000054cdc68c0360013c000000000016001449447fb3f07af22184ecb441024edcb652f2eb805802000000000000160014868dc3a7110e3d3ab3e731089bbaea7800549b93580200000000000017a9149e5d9e5fe330d1c8cad60ea80b1f64d1bc410f27878e000000",
                input_index: 0,
                prevouts_hex: &[
                    "280c3f0000000000225120fe066d422ab6708f10263a69dc6d6b2b96b7450d649e850af3b9e6a910678c38",
                ],
                witness_sig_hex: "31316b61fa632d96b2e65ff059f5b5c2e1f74766c96e1ee4f2de222114fd85fbe770eaaa8b9bdfe12e5b09cf74aaab099c3e8bcabe32e5c49e2dbce71d592f3382",
                tapscript_hex: "20bade137beb79d7f0065baeecca9951a7cf97398ba6681aa235fc6f2c42f1cc80ac",
                ht_byte: 0x82,
                tap_ht: TapSighashType::NonePlusAnyoneCanPay,
            },
        ];

        for (i, vec) in tapscript_vectors.iter().enumerate() {
            let tx_bytes = hex::decode(vec.tx_hex).unwrap();
            let tx: Transaction = deserialize(&tx_bytes).unwrap();
            let tx_outs: Vec<TxOut> = vec
                .prevouts_hex
                .iter()
                .map(|p| deserialize(&hex::decode(p).unwrap()).unwrap())
                .collect();
            let prevout_refs: Vec<(u64, &[u8])> = tx_outs
                .iter()
                .map(|o| (o.value.to_sat(), o.script_pubkey.as_bytes()))
                .collect();
            let tapscript = hex::decode(vec.tapscript_hex).unwrap();
            let stdin = encode_bip342_tapscript_input(&TapscriptSighashInput {
                mode: 2,
                tx_bytes: &tx_bytes,
                input_index: vec.input_index,
                hash_type: vec.ht_byte,
                prevouts: &prevout_refs,
                leaf_version: 0xc0,
                tapscript: &tapscript,
                codesep_pos: u32::MAX,
            });

            let resp = teevm
                .prove(&vk, &[0xd0 + i as u8; 32], &stdin, SignatureScheme::Schnorr_Secp256k1)
                .unwrap();
            assert_eq!(resp.committed.len(), 32);
            assert_signed(
                SignatureScheme::Schnorr_Secp256k1,
                scheme_key(&teevm, &vk, SignatureScheme::Schnorr_Secp256k1),
                &resp,
            );

            let leaf_hash = TapLeafHash::from_script(&ScriptBuf::from_bytes(tapscript.clone()), LeafVersion::TapScript);
            let mut cache = SighashCache::new(&tx);
            let rust_btc = cache
                .taproot_script_spend_signature_hash(
                    vec.input_index as usize,
                    &Prevouts::All(&tx_outs),
                    leaf_hash,
                    vec.tap_ht,
                )
                .unwrap();
            assert_eq!(
                resp.committed.as_slice(),
                rust_btc.to_byte_array().as_slice(),
                "tapscript vector {i} mismatched rust-bitcoin"
            );

            let wit_sig = hex::decode(vec.witness_sig_hex).unwrap();
            let xonly_pk = XOnlyPublicKey::from_slice(&tapscript[1..33]).unwrap();
            let sig = schnorr::Signature::from_slice(&wit_sig[..64]).unwrap();
            let msg = Message::from_digest(resp.committed.as_slice().try_into().unwrap());
            assert!(
                secp.verify_schnorr(&sig, &msg, &xonly_pk).is_ok(),
                "Core witness signature did not verify over guest sighash for vector {i}"
            );
        }
    }
}

fn dummy_outpoint(tag: u8) -> OutPoint {
    OutPoint {
        txid: bitcoin::Txid::from_byte_array([tag; 32]),
        vout: 0,
    }
}

fn receiver_script(tag: u8) -> ScriptBuf {
    let mut bytes = vec![0x00, 0x14];
    bytes.extend_from_slice(&[tag; 20]);
    ScriptBuf::from_bytes(bytes)
}

#[test]
fn bitcoin_end_to_end_spends_verify_under_libbitcoinconsensus() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&btc_sighash_guest()).unwrap();
    let vk = vk_of(&deployed);
    let secp = secp256k1::Secp256k1::verification_only();

    let ecdsa_pk_bytes = scheme_key(&teevm, &vk, SignatureScheme::Ecdsa_Secp256k1);
    let bip340_pk_bytes = scheme_key(&teevm, &vk, SignatureScheme::Schnorr_Secp256k1);
    assert_eq!(ecdsa_pk_bytes.len(), 33);
    assert_eq!(bip340_pk_bytes.len(), 32);

    {
        let pubkey_hash = hash160::Hash::hash(&ecdsa_pk_bytes);
        let mut spk_bytes = vec![0x00, 0x14];
        spk_bytes.extend_from_slice(pubkey_hash.as_byte_array());
        let spk = ScriptBuf::from_bytes(spk_bytes);

        let script_code = ScriptBuilder::new()
            .push_opcode(OP_DUP)
            .push_opcode(OP_HASH160)
            .push_slice(pubkey_hash.as_byte_array())
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let spent_amount = 100_000u64;
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: dummy_outpoint(0x11),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: receiver_script(0xaa),
            }],
        };
        let unsigned_bytes = serialize(&tx);

        let stdin = encode_bip143_input(&unsigned_bytes, 0, spent_amount, script_code.as_bytes(), 1);
        let sighash = SighashCache::new(&tx)
            .p2wpkh_signature_hash(0, &spk, Amount::from_sat(spent_amount), EcdsaSighashType::All)
            .unwrap();
        let resp = teevm
            .prove_precommit(
                &vk,
                &[0xe0; 32],
                &stdin,
                SignatureScheme::Ecdsa_Secp256k1,
                sighash.as_byte_array(),
            )
            .unwrap();
        assert_eq!(resp.committed.len(), 32);

        let compact_sig = SecpSignature::from_compact(&resp.signatures[&SignatureScheme::Ecdsa_Secp256k1]).unwrap();
        let mut der_sig = compact_sig.serialize_der().to_vec();
        der_sig.push(EcdsaSighashType::All as u8);
        tx.input[0].witness.push(der_sig);
        tx.input[0].witness.push(&ecdsa_pk_bytes);

        let signed_bytes = serialize(&tx);
        bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &signed_bytes, None, 0)
            .expect("P2WPKH spend must verify under libbitcoinconsensus");

        let mut tampered = tx.clone();
        tampered.output[0].value = Amount::from_sat(89_999);
        assert!(
            bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tampered), None, 0).is_err(),
            "tampered P2WPKH output must be rejected by libbitcoinconsensus"
        );
    }

    {
        let secp_pk = SecpPublicKey::from_slice(&ecdsa_pk_bytes).unwrap();
        let witness_script = ScriptBuilder::new()
            .push_slice(secp_pk.serialize())
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let script_hash = sha256::Hash::hash(witness_script.as_bytes());
        let mut spk_bytes = vec![0x00, 0x20];
        spk_bytes.extend_from_slice(script_hash.as_byte_array());
        let spk = ScriptBuf::from_bytes(spk_bytes);

        let spent_amount = 200_000u64;
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: dummy_outpoint(0x22),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(190_000),
                script_pubkey: receiver_script(0xbb),
            }],
        };
        let unsigned_bytes = serialize(&tx);

        let stdin = encode_bip143_input(&unsigned_bytes, 0, spent_amount, witness_script.as_bytes(), 1);
        let sighash = SighashCache::new(&tx)
            .p2wsh_signature_hash(
                0,
                &witness_script,
                Amount::from_sat(spent_amount),
                EcdsaSighashType::All,
            )
            .unwrap();
        let resp = teevm
            .prove_precommit(
                &vk,
                &[0xe1; 32],
                &stdin,
                SignatureScheme::Ecdsa_Secp256k1,
                sighash.as_byte_array(),
            )
            .unwrap();
        assert_eq!(resp.committed.len(), 32);

        let compact_sig = SecpSignature::from_compact(&resp.signatures[&SignatureScheme::Ecdsa_Secp256k1]).unwrap();
        let mut der_sig = compact_sig.serialize_der().to_vec();
        der_sig.push(EcdsaSighashType::All as u8);
        tx.input[0].witness.push(der_sig);
        tx.input[0].witness.push(witness_script.as_bytes());

        let signed_bytes = serialize(&tx);
        bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &signed_bytes, None, 0)
            .expect("P2WSH spend must verify under libbitcoinconsensus");

        let mut tampered = tx.clone();
        tampered.output[0].script_pubkey = receiver_script(0xcc);
        assert!(
            bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tampered), None, 0).is_err(),
            "tampered P2WSH output must be rejected by libbitcoinconsensus"
        );
    }

    {
        let nums_internal_key = XOnlyPublicKey::from_slice(
            &hex::decode("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0").unwrap(),
        )
        .unwrap();
        let leaf_xonly = XOnlyPublicKey::from_slice(&bip340_pk_bytes).unwrap();
        let leaf_script = ScriptBuilder::new()
            .push_slice(leaf_xonly.serialize())
            .push_opcode(OP_CHECKSIG)
            .into_script();
        assert_eq!(leaf_script.as_bytes().len(), 34);
        assert_eq!(leaf_script.as_bytes()[0], 0x20);
        assert_eq!(leaf_script.as_bytes()[33], 0xac);

        let spend_info = TaprootBuilder::new()
            .add_leaf(0, leaf_script.clone())
            .unwrap()
            .finalize(&secp, nums_internal_key)
            .unwrap();
        let control_block = spend_info
            .control_block(&(leaf_script.clone(), LeafVersion::TapScript))
            .unwrap();
        let spk = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());

        let spent_amount = 300_000u64;
        let base_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: dummy_outpoint(0x33),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(290_000),
                script_pubkey: receiver_script(0xdd),
            }],
        };
        let unsigned_bytes = serialize(&base_tx);
        let prevouts = [(spent_amount, spk.as_bytes())];
        let utxos = [Utxo {
            script_pubkey: spk.as_bytes().as_ptr(),
            script_pubkey_len: spk.as_bytes().len() as u32,
            value: spent_amount as i64,
        }];

        let stdin_default = encode_bip342_tapscript_input(&TapscriptSighashInput {
            mode: 2,
            tx_bytes: &unsigned_bytes,
            input_index: 0,
            hash_type: 0x00,
            prevouts: &prevouts,
            leaf_version: 0xc0,
            tapscript: leaf_script.as_bytes(),
            codesep_pos: u32::MAX,
        });
        let resp_default = teevm
            .prove(&vk, &[0xe2; 32], &stdin_default, SignatureScheme::Schnorr_Secp256k1)
            .unwrap();
        assert_eq!(resp_default.committed.len(), 32);
        let sig_default = &resp_default.signatures[&SignatureScheme::Schnorr_Secp256k1];
        assert_eq!(sig_default.len(), 64);

        let mut tx_default = base_tx.clone();
        tx_default.input[0].witness.push(sig_default.as_slice());
        tx_default.input[0].witness.push(leaf_script.as_bytes());
        tx_default.input[0].witness.push(control_block.serialize());
        bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tx_default), Some(&utxos), 0)
            .expect("Taproot script-path SIGHASH_DEFAULT spend must verify under libbitcoinconsensus");

        let stdin_all = encode_bip342_tapscript_input(&TapscriptSighashInput {
            mode: 2,
            tx_bytes: &unsigned_bytes,
            input_index: 0,
            hash_type: 0x01,
            prevouts: &prevouts,
            leaf_version: 0xc0,
            tapscript: leaf_script.as_bytes(),
            codesep_pos: u32::MAX,
        });
        let resp_all = teevm
            .prove(&vk, &[0xe3; 32], &stdin_all, SignatureScheme::Schnorr_Secp256k1)
            .unwrap();
        let mut sig65 = resp_all.signatures[&SignatureScheme::Schnorr_Secp256k1].to_vec();
        sig65.push(TapSighashType::All as u8);
        let mut tx_all = base_tx.clone();
        tx_all.input[0].witness.push(sig65);
        tx_all.input[0].witness.push(leaf_script.as_bytes());
        tx_all.input[0].witness.push(control_block.serialize());
        bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tx_all), Some(&utxos), 0)
            .expect("Taproot script-path SIGHASH_ALL spend must verify under libbitcoinconsensus");

        let mut tampered = tx_default.clone();
        tampered.output[0].value = Amount::from_sat(289_999);
        assert!(
            bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tampered), Some(&utxos), 0).is_err(),
            "tampered Taproot output must be rejected by libbitcoinconsensus"
        );

        let stdin_newline = encode_bip342_tapscript_input(&TapscriptSighashInput {
            mode: 3,
            tx_bytes: &unsigned_bytes,
            input_index: 0,
            hash_type: 0x00,
            prevouts: &prevouts,
            leaf_version: 0xc0,
            tapscript: leaf_script.as_bytes(),
            codesep_pos: u32::MAX,
        });
        let resp_newline = teevm
            .prove(&vk, &[0xe4; 32], &stdin_newline, SignatureScheme::Schnorr_Secp256k1)
            .unwrap();
        assert_eq!(resp_newline.committed.len(), 33);
        assert_eq!(resp_newline.committed[..32], resp_default.committed[..]);
        assert_eq!(resp_newline.committed[32], b'\n');
        assert_signed(SignatureScheme::Schnorr_Secp256k1, bip340_pk_bytes, &resp_newline);

        let mut tx_newline = base_tx.clone();
        tx_newline.input[0]
            .witness
            .push(resp_newline.signatures[&SignatureScheme::Schnorr_Secp256k1].as_slice());
        tx_newline.input[0].witness.push(leaf_script.as_bytes());
        tx_newline.input[0].witness.push(control_block.serialize());
        assert!(
            bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tx_newline), Some(&utxos), 0).is_err(),
            "BIP-340 signature over `sighash || \\n` must be rejected by libbitcoinconsensus"
        );
    }
}

fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn deploy_gzipped_wasm_matches_raw_vk_price_and_execution() {
    let teevm = TeeVm::install();
    let alice = principal(0x71);
    let raw = sha256_guest();
    let gzipped = gzip_bytes(&raw);
    assert!(
        gzipped.len() < raw.len(),
        "compressed {} should be smaller than raw {}",
        gzipped.len(),
        raw.len()
    );
    let raw_price = i128::from(PRICES.deploy(raw.len()));
    let cat_raw = wat::parse_str(CAT).unwrap();
    let cat_gzipped = gzip_bytes(&cat_raw);
    let cat_price = i128::from(PRICES.deploy(cat_raw.len()));
    teevm
        .grant(alice, u64::try_from(4 * raw_price + 2 * cat_price).unwrap())
        .unwrap();

    let mut balance = teevm.credits(alice).unwrap();
    let mut charged = || {
        let now = teevm.credits(alice).unwrap();
        std::mem::replace(&mut balance, now) - now
    };

    let from_gzip = teevm.deploy_with_vk(alice, &gzipped, &module_hash(&raw)).unwrap();
    assert_eq!(charged(), raw_price, "gzipped deploy charges per raw byte");
    let vk = vk_of(&from_gzip);
    assert_eq!(vk, module_hash(&raw));
    assert_ne!(vk, module_hash(&gzipped));

    let from_raw = teevm.deploy_as(alice, &raw).unwrap();
    assert_eq!(from_raw, from_gzip);
    assert_eq!(charged(), raw_price);

    let mid = raw.len() / 2;
    let mut multi = gzip_bytes(&raw[..mid]);
    multi.extend_from_slice(&gzip_bytes(&raw[mid..]));
    assert_eq!(
        teevm.deploy_with_vk(alice, &multi, &module_hash(&raw)).unwrap(),
        from_gzip
    );
    assert_eq!(charged(), raw_price);

    let expected_digest = Sha256::digest(SECRET);
    let run_response = teevm
        .prove_with_precommit(
            &vk,
            &[0x71; 32],
            SECRET,
            &SignatureScheme::ALL,
            Some(expected_digest.as_slice()),
        )
        .unwrap();
    assert_eq!(run_response.committed.as_slice(), expected_digest.as_slice());
    assert_eq!(run_response.signatures.len(), SignatureScheme::ALL.len());
    for (&scheme, sig) in &run_response.signatures {
        assert!(signing::verify(
            scheme,
            &scheme_key(&teevm, &vk, scheme),
            &run_response.committed,
            sig
        ));
    }

    let cat_from_raw = teevm.deploy_as(alice, &cat_raw).unwrap();
    assert_eq!(charged(), cat_price);
    let cat_vk = vk_of(&cat_from_raw);
    assert_eq!(cat_vk, module_hash(&cat_raw));
    let before = teevm
        .prove(&cat_vk, &[0x72; 32], SECRET, SignatureScheme::Ed25519)
        .unwrap();

    let cat_from_gzip = teevm
        .deploy_with_vk(alice, &cat_gzipped, &module_hash(&cat_raw))
        .unwrap();
    assert_eq!(cat_from_gzip, cat_from_raw);
    assert_eq!(charged(), cat_price);
    let after = teevm
        .prove(&cat_vk, &[0x72; 32], SECRET, SignatureScheme::Ed25519)
        .unwrap();
    assert_eq!(after, before);
}

#[test]
fn deploy_rejects_corrupt_truncated_trailing_and_oversized_gzip_cleanly() {
    let teevm = TeeVm::install();
    let alice = principal(0x72);
    let stranger = principal(0x74);
    let broke = principal(0x75);
    let partial = principal(0x76);
    let raw = sha256_guest();
    let valid = gzip_bytes(&raw);
    let bad_wasm = b"not wasm";
    let base_fee = i128::from(PRICES.deploy_base);
    let bad_wasm_fee = i128::from(PRICES.deploy(bad_wasm.len()));

    let mut corrupt_body = valid.clone();
    corrupt_body[12] ^= 0xff;

    let mut corrupt_crc = valid.clone();
    let len = corrupt_crc.len();
    corrupt_crc[len - 8] ^= 0xff;

    let mut trailing_byte = valid.clone();
    trailing_byte.push(0x00);

    let over_cap = gzip_bytes(&vec![0u8; MAX_DECOMPRESSED_WASM_BYTES + 1]);
    let one_mib_zeros = gzip_bytes(&vec![0u8; 1024 * 1024]);
    let mut big_bomb = Vec::new();
    for _ in 0..32 {
        big_bomb.extend_from_slice(&one_mib_zeros);
    }
    assert!(over_cap.len() < 64 * 1024);
    assert!(big_bomb.len() < 64 * 1024);

    assert_eq!(teevm.deploy_as(stranger, &big_bomb), Err(Error::NoCreditAccount));

    teevm.grant(broke, PRICES.prepare).unwrap();
    let _ = teevm.prepare_as(broke, &[0x75; 32], &[0x75; 32]);
    assert_eq!(teevm.credits(broke), Some(0));
    assert_eq!(teevm.deploy_as(broke, &big_bomb), Err(uncovered()));
    assert_eq!(teevm.credits(broke), Some(0));

    let short_balance = PRICES.deploy(raw.len()) - 1;
    teevm.grant(partial, short_balance).unwrap();
    assert_eq!(teevm.deploy_as(partial, &valid), Err(uncovered()));
    assert_eq!(
        teevm.credits(partial),
        Some(i128::from(short_balance - PRICES.deploy_base))
    );
    assert_eq!(
        teevm.public_key(&module_hash(&raw), SignatureScheme::Ed25519),
        Err(Error::ModuleNotFound)
    );

    let cases = [
        ("magic only", vec![0x1f, 0x8b]),
        ("truncated", valid[..valid.len() - 4].to_vec()),
        ("corrupt body", corrupt_body),
        ("corrupt crc", corrupt_crc),
        ("trailing byte", trailing_byte),
        ("over cap", over_cap),
        ("32 MiB bomb", big_bomb),
        ("empty gzip", gzip_bytes(b"")),
    ];
    let total_grant =
        base_fee * i128::try_from(cases.len()).unwrap() + bad_wasm_fee + i128::from(PRICES.deploy(raw.len()));
    teevm.grant(alice, u64::try_from(total_grant).unwrap()).unwrap();
    let mut balance = teevm.credits(alice).unwrap();
    let mut charged = || {
        let now = teevm.credits(alice).unwrap();
        std::mem::replace(&mut balance, now) - now
    };

    for (label, payload) in cases {
        let result = teevm.deploy_as(alice, &payload);
        assert!(matches!(result, Err(Error::InvalidModule(_))), "{label}: {result:?}");
        assert_eq!(charged(), base_fee, "{label} keeps deploy_base charged");
    }

    let gzipped_junk = gzip_bytes(bad_wasm);
    assert!(matches!(
        teevm.deploy_as(alice, &gzipped_junk),
        Err(Error::InvalidModule(_))
    ));
    assert_eq!(charged(), bad_wasm_fee);
    assert_eq!(
        teevm.public_key(&module_hash(bad_wasm), SignatureScheme::Ed25519),
        Err(Error::ModuleNotFound)
    );

    let deployed = teevm.deploy_with_vk(alice, &valid, &module_hash(&raw)).unwrap();
    assert_eq!(vk_of(&deployed), module_hash(&raw));
    assert_eq!(charged(), i128::from(PRICES.deploy(raw.len())));
    assert_eq!(teevm.credits(alice), Some(0));
}

fn push_uleb128(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn append_custom_section(wasm: &mut Vec<u8>, name: &str, payload: &[u8]) {
    let mut name_len = Vec::new();
    push_uleb128(&mut name_len, name.len());
    let section_len = name_len.len() + name.len() + payload.len();
    wasm.push(0x00);
    push_uleb128(wasm, section_len);
    wasm.extend_from_slice(&name_len);
    wasm.extend_from_slice(name.as_bytes());
    wasm.extend_from_slice(payload);
}

#[test]
fn deploy_and_run_gzipped_wasm_larger_than_2_mib() {
    let teevm = TeeVm::install();
    let alice = principal(0x73);
    let ingress_limit = 2 * 1024 * 1024;
    let mut raw = sha256_guest();
    append_custom_section(&mut raw, "pad", &vec![0u8; ingress_limit + 256 * 1024]);
    let gzipped = gzip_bytes(&raw);
    assert!(raw.len() > ingress_limit, "raw {} must exceed 2 MiB", raw.len());
    assert!(raw.len() <= MAX_DECOMPRESSED_WASM_BYTES);
    assert!(
        gzipped.len() < ingress_limit,
        "gzipped {} must fit under 2 MiB ingress",
        gzipped.len()
    );

    let raw_price = PRICES.deploy(raw.len());
    teevm.grant(alice, raw_price).unwrap();

    let deployed = teevm.deploy_with_vk(alice, &gzipped, &module_hash(&raw)).unwrap();
    assert_eq!(teevm.credits(alice), Some(0));
    let vk = vk_of(&deployed);
    assert_eq!(vk, module_hash(&raw));
    assert_ne!(vk, module_hash(&gzipped));

    let expected_digest = Sha256::digest(SECRET);
    let run_response = teevm
        .prove_with_precommit(
            &vk,
            &[0x73; 32],
            SECRET,
            &SignatureScheme::ALL,
            Some(expected_digest.as_slice()),
        )
        .unwrap();
    assert_eq!(run_response.committed.as_slice(), expected_digest.as_slice());
    assert_eq!(run_response.signatures.len(), SignatureScheme::ALL.len());
    for (&scheme, sig) in &run_response.signatures {
        assert!(signing::verify(
            scheme,
            &scheme_key(&teevm, &vk, scheme),
            &run_response.committed,
            sig
        ));
    }
}

/// Independent offline encoder for the `public_keys` attestation message, matching the wire spec:
/// `vk (32) || signing_nonce (32) || u8(canister_id.len()) || canister_id || u8(key_count) || (u8(scheme_id.len()) || scheme_id || u16be(key_len) || key_bytes)...`
/// with entries sorted by ascending UTF-8 byte order of `scheme_id`.
fn encode_attestation_message_offline(
    vk: &[u8; 32],
    signing_nonce: &[u8; 32],
    canister_id: &[u8],
    keys: &BTreeMap<SignatureScheme, ByteBuf>,
) -> Vec<u8> {
    let mut entries: Vec<(&[u8], &[u8])> = keys
        .iter()
        .map(|(scheme, key)| {
            let scheme_id: &[u8] = match scheme {
                SignatureScheme::Ecdsa_Secp256k1 => b"ecdsa-secp256k1",
                SignatureScheme::Schnorr_Secp256k1 => b"schnorr-secp256k1",
                SignatureScheme::Ed25519 => b"ed25519",
                SignatureScheme::Fn_Dsa_1024_V0_4_0 => b"fn-dsa-1024-v0-4-0",
            };
            (scheme_id, key.as_slice())
        })
        .collect();
    entries.sort_by_key(|(scheme_id, _)| *scheme_id);

    let mut msg = Vec::new();
    msg.extend_from_slice(vk);
    msg.extend_from_slice(signing_nonce);
    msg.push(u8::try_from(canister_id.len()).unwrap());
    msg.extend_from_slice(canister_id);
    msg.push(u8::try_from(entries.len()).unwrap());
    for (scheme_id, key) in entries {
        msg.push(u8::try_from(scheme_id.len()).unwrap());
        msg.extend_from_slice(scheme_id);
        msg.extend_from_slice(&u16::try_from(key.len()).unwrap().to_be_bytes());
        msg.extend_from_slice(key);
    }
    msg
}

/// Looks up a path in an IC CBOR `HashTree` (`[0]` empty, `[1, l, r]` fork, `[2, label, sub]`
/// labeled, `[3, val]` leaf, `[4, hash]` pruned).
fn hash_tree_lookup<'a>(tree: &'a ciborium::Value, path: &[&[u8]]) -> Option<&'a [u8]> {
    let items = tree.as_array()?;
    let tag = items.first()?.as_integer().and_then(|n| u8::try_from(n).ok())?;
    match (tag, path) {
        (0, _) | (4, _) => None,
        (1, _) => hash_tree_lookup(items.get(1)?, path).or_else(|| hash_tree_lookup(items.get(2)?, path)),
        (2, [head, rest @ ..]) => {
            let label = items.get(1)?.as_bytes()?;
            if label.as_slice() == *head {
                hash_tree_lookup(items.get(2)?, rest)
            } else {
                None
            }
        }
        (3, []) => items.get(1)?.as_bytes().map(Vec::as_slice),
        _ => None,
    }
}

/// Decodes a CBOR-encoded IC `Certificate` (unwrapping tag 55799), checks its 48-byte BLS
/// signature and `time` leaf, and returns `/canister/<canister_id>/certified_data`.
fn lookup_certificate_certified_data(certificate: &[u8], canister_id: &[u8]) -> Option<Vec<u8>> {
    let parsed: ciborium::Value = ciborium::from_reader(certificate).ok()?;
    let body = match &parsed {
        ciborium::Value::Tag(55799, inner) => inner.as_ref(),
        other => other,
    };
    let map = body.as_map()?;
    let field = |name: &str| map.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v);
    let sig = field("signature")?.as_bytes()?;
    assert_eq!(sig.len(), 48, "IC certificate carries a 48-byte BLS12-381 signature");
    let tree = field("tree")?;
    assert!(
        hash_tree_lookup(tree, &[b"time"]).is_some(),
        "IC certificate must contain a certified time leaf"
    );
    hash_tree_lookup(tree, &[b"canister", canister_id, b"certified_data"]).map(Vec::from)
}

fn assert_certified_attestation_key(response: &AttestationKeyResponse, canister_id: &[u8]) {
    let certified_data = lookup_certificate_certified_data(&response.certificate, canister_id)
        .expect("certificate must contain /canister/<id>/certified_data");
    assert_eq!(
        certified_data.as_slice(),
        signing::certified_attestation_key_hash(&response.public_key).as_slice(),
        "certified_data must commit to SHA-256(\"teevm/v0/certified-attestation-key\" || public_key)"
    );
}

#[test]
fn attestation_key_requires_s_is_derived_on_hedge_and_is_public() {
    let teevm = TeeVm::install_unprovisioned();
    let before_pre_s = teevm.pic.cycle_balance(teevm.id);
    for sender in [teevm.controller, teevm.user, Principal::anonymous()] {
        assert_eq!(teevm.attestation_key_as(sender), Err(Error::NotReady));
    }
    assert_eq!(
        teevm.pic.cycle_balance(teevm.id),
        before_pre_s,
        "pre-S attestation_key queries burn zero canister cycles"
    );

    let provisioning_key = teevm.wait_for_provisioning_key();
    for _ in 0..20 {
        teevm.pic.tick();
    }
    for sender in [teevm.controller, teevm.user, Principal::anonymous()] {
        assert_eq!(teevm.attestation_key_as(sender), Err(Error::NotReady));
    }

    assert_eq!(
        teevm.provision(&teevm.seal_secret(&provisioning_key, &TEST_HEDGE_SECRET)),
        Ok(test_secret_ready())
    );
    teevm.wait_until_ready();

    let user_balance = teevm.credits(teevm.user);
    let before_first = teevm.pic.cycle_balance(teevm.id);
    let response = teevm.attestation_key_response_as(Principal::anonymous()).unwrap();
    let first_cycles = before_first - teevm.pic.cycle_balance(teevm.id);
    assert_eq!(first_cycles, 0, "attestation_key query burns zero canister cycles");
    assert_certified_attestation_key(&response, teevm.id.as_slice());
    let att_key = response.public_key.clone();
    assert_eq!(att_key.len(), 1793);
    assert_eq!(att_key[0], 0x0A);

    let mut tampered_key = att_key.clone();
    tampered_key[10] ^= 0x01;
    assert_ne!(
        lookup_certificate_certified_data(&response.certificate, teevm.id.as_slice())
            .unwrap()
            .as_slice(),
        signing::certified_attestation_key_hash(&tampered_key).as_slice()
    );
    assert_eq!(
        lookup_certificate_certified_data(&response.certificate, teevm.ledger.as_slice()),
        None
    );

    let as_update = update_candid_as::<_, (AttestationKeyResult,)>(
        &teevm.pic,
        teevm.id,
        Principal::anonymous(),
        "attestation_key",
        (),
    )
    .unwrap()
    .0;
    assert_eq!(
        as_update,
        Err(Error::InvalidArgument(
            "attestation_key must be called as a query".to_string()
        ))
    );

    let before_second = teevm.pic.cycle_balance(teevm.id);
    assert_eq!(teevm.attestation_key_as(teevm.user), Ok(att_key.clone()));
    assert_eq!(teevm.attestation_key_as(teevm.controller), Ok(att_key.clone()));
    assert_eq!(teevm.attestation_key_as(Principal::anonymous()), Ok(att_key));
    assert_eq!(
        before_second - teevm.pic.cycle_balance(teevm.id),
        0,
        "repeated attestation_key queries burn zero canister cycles"
    );
    assert_eq!(teevm.credits(teevm.user), user_balance, "attestation_key is uncharged");

    let fresh = TeeVm::install();
    let vk = deployed_vk(&fresh, &wat::parse_str(CAT).unwrap());
    let before_first_pk = fresh.pic.cycle_balance(fresh.id);
    let resp = fresh.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap();
    let first_pk_cycles = before_first_pk - fresh.pic.cycle_balance(fresh.id);
    let first_pk_billed_instructions = recorded_instructions(&fresh, "public_keys");
    assert!(
        first_pk_cycles < 300_000_000,
        "first public_keys does not run attestation keygen or vetKD (spent {first_pk_cycles} cycles)"
    );
    assert!(
        first_pk_billed_instructions < 200_000_000,
        "first public_keys bills only Ed25519 derivation + attestation signing ({first_pk_billed_instructions})"
    );

    let before_getter = fresh.pic.cycle_balance(fresh.id);
    let pinned = fresh.attestation_key().unwrap();
    assert_eq!(
        before_getter - fresh.pic.cycle_balance(fresh.id),
        0,
        "attestation_key query burns zero cycles"
    );
    assert!(signing::verify_public_keys_attestation(
        &pinned,
        &vk,
        &SIGNING_NONCE,
        fresh.id.as_slice(),
        &resp.keys,
        &resp.attestation,
    ));
}

#[test]
fn public_keys_attestation_verifies_and_rejects_any_tampering() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let att_key = teevm.attestation_key().unwrap();
    let vrfy_key = VerifyingKey1024::decode(&att_key).expect("valid fn-dsa-1024 verifying key");
    let att_domain = DomainContext(b"teevm/v0/public-keys");
    let nonce = [0x42; 32];
    let canister_id = teevm.id.as_slice();

    let order_a = vec![
        SignatureScheme::Ed25519,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ecdsa_Secp256k1,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
    ];
    let order_b = vec![
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ed25519,
        SignatureScheme::Ecdsa_Secp256k1,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
    ];

    let wire_a = teevm
        .pic
        .update_call(
            teevm.id,
            teevm.user,
            "public_keys",
            encode_one(WirePublicKeyRequest {
                vk: bytes(&vk),
                signing_nonce: bytes(&nonce),
                schemes: order_a,
            })
            .unwrap(),
        )
        .unwrap();
    let wire_b = teevm
        .pic
        .update_call(
            teevm.id,
            teevm.user,
            "public_keys",
            encode_one(WirePublicKeyRequest {
                vk: bytes(&vk),
                signing_nonce: bytes(&nonce),
                schemes: order_b,
            })
            .unwrap(),
        )
        .unwrap();
    let resp_a = decode_one::<PublicKeyResult>(&wire_a).unwrap().unwrap();
    let resp_b = decode_one::<PublicKeyResult>(&wire_b).unwrap().unwrap();
    assert_eq!(resp_a.attestation.len(), 1280);
    assert_eq!(resp_a.attestation[0], 0x3A);
    assert_same_keys_fresh_attestation(&teevm, &vk, &nonce, &resp_a, &resp_b);

    let exact_msg = encode_attestation_message_offline(&vk, &nonce, canister_id, &resp_a.keys);
    assert_eq!(
        Some(exact_msg.clone()),
        signing::public_keys_attestation_message(&vk, &nonce, canister_id, &resp_a.keys)
    );
    assert!(vrfy_key.verify(&resp_a.attestation, &att_domain, &HASH_ID_RAW, &exact_msg));
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        canister_id,
        &resp_a.keys,
        &resp_a.attestation,
    ));

    for pos in [0, 15, 31] {
        let mut bad_vk = vk;
        bad_vk[pos] ^= 0x01;
        assert!(
            !signing::verify_public_keys_attestation(
                &att_key,
                &bad_vk,
                &nonce,
                canister_id,
                &resp_a.keys,
                &resp_a.attestation,
            ),
            "vk flip at {pos} must fail"
        );
    }

    for pos in [0, 15, 31] {
        let mut bad_nonce = nonce;
        bad_nonce[pos] ^= 0x01;
        assert!(
            !signing::verify_public_keys_attestation(
                &att_key,
                &vk,
                &bad_nonce,
                canister_id,
                &resp_a.keys,
                &resp_a.attestation,
            ),
            "nonce flip at {pos} must fail"
        );
    }

    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        teevm.ledger.as_slice(),
        &resp_a.keys,
        &resp_a.attestation,
    ));
    let mut flipped_canister = canister_id.to_vec();
    *flipped_canister.last_mut().unwrap() ^= 0x01;
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        &flipped_canister,
        &resp_a.keys,
        &resp_a.attestation,
    ));
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        &canister_id[..canister_id.len() - 1],
        &resp_a.keys,
        &resp_a.attestation,
    ));

    let mut swapped_keys = resp_a.keys.clone();
    let ed_key = swapped_keys[&SignatureScheme::Ed25519].clone();
    let schnorr_key = swapped_keys[&SignatureScheme::Schnorr_Secp256k1].clone();
    swapped_keys.insert(SignatureScheme::Ed25519, schnorr_key);
    swapped_keys.insert(SignatureScheme::Schnorr_Secp256k1, ed_key);
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        canister_id,
        &swapped_keys,
        &resp_a.attestation,
    ));
    let mut subset_keys = resp_a.keys.clone();
    subset_keys.remove(&SignatureScheme::Ed25519);
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        canister_id,
        &subset_keys,
        &resp_a.attestation,
    ));

    for (&scheme, key) in &resp_a.keys {
        for pos in [0, key.len() - 1] {
            let mut bad_keys = resp_a.keys.clone();
            bad_keys.get_mut(&scheme).unwrap()[pos] ^= 0x01;
            assert!(
                !signing::verify_public_keys_attestation(
                    &att_key,
                    &vk,
                    &nonce,
                    canister_id,
                    &bad_keys,
                    &resp_a.attestation,
                ),
                "{scheme:?} key flip at {pos} must fail"
            );
        }
    }

    let single_ed = teevm
        .public_keys_for(teevm.user, &vk, &nonce, &[SignatureScheme::Ed25519])
        .unwrap();
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        canister_id,
        &single_ed.keys,
        &single_ed.attestation,
    ));
    let ed_bytes = single_ed.keys[&SignatureScheme::Ed25519].clone();
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        canister_id,
        &BTreeMap::from([(SignatureScheme::Schnorr_Secp256k1, ed_bytes.clone())]),
        &single_ed.attestation,
    ));
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        canister_id,
        &BTreeMap::from([(SignatureScheme::Ecdsa_Secp256k1, ed_bytes)]),
        &single_ed.attestation,
    ));

    let mut bad_sig = resp_a.attestation.clone();
    bad_sig[42] ^= 0x01;
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &nonce,
        canister_id,
        &resp_a.keys,
        &bad_sig,
    ));
}

#[test]
fn stdout_signature_and_public_keys_attestation_never_cross_verify() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let att_key = teevm.attestation_key().unwrap();
    let schemes = [SignatureScheme::Fn_Dsa_1024_V0_4_0, SignatureScheme::Ed25519];
    let signing_nonce = [0x88; 32];

    let pub_resp = teevm
        .public_keys_for(teevm.user, &vk, &signing_nonce, &schemes)
        .unwrap();
    let module_falcon_pk = &pub_resp.keys[&SignatureScheme::Fn_Dsa_1024_V0_4_0];
    let att_msg =
        signing::public_keys_attestation_message(&vk, &signing_nonce, teevm.id.as_slice(), &pub_resp.keys).unwrap();

    let run_resp = teevm
        .run(teevm.sealed_signing(
            teevm.user,
            &vk,
            &[0x89; 32],
            &att_msg,
            &[SignatureScheme::Fn_Dsa_1024_V0_4_0],
            &signing_nonce,
            None,
        ))
        .unwrap();
    assert_eq!(run_resp.committed.as_slice(), att_msg.as_slice());
    let stdout_sig = &run_resp.signatures[&SignatureScheme::Fn_Dsa_1024_V0_4_0];

    assert!(signing::verify_public_keys_attestation_message(
        &att_key,
        &att_msg,
        &pub_resp.attestation,
    ));
    assert!(signing::verify(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        module_falcon_pk,
        &att_msg,
        stdout_sig,
    ));

    assert!(!signing::verify_public_keys_attestation_message(
        &att_key, &att_msg, stdout_sig,
    ));
    assert!(!signing::verify_public_keys_attestation_message(
        module_falcon_pk,
        &att_msg,
        stdout_sig,
    ));

    assert!(!signing::verify(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &att_key,
        &att_msg,
        &pub_resp.attestation,
    ));
    assert!(!signing::verify(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        module_falcon_pk,
        &att_msg,
        &pub_resp.attestation,
    ));

    assert!(VerifyingKey1024::decode(module_falcon_pk).unwrap().verify(
        stdout_sig,
        &DOMAIN_NONE,
        &HASH_ID_RAW,
        &att_msg,
    ));
    assert!(!VerifyingKey1024::decode(&att_key).unwrap().verify(
        &pub_resp.attestation,
        &DOMAIN_NONE,
        &HASH_ID_RAW,
        &att_msg,
    ));
    assert!(!VerifyingKey1024::decode(module_falcon_pk).unwrap().verify(
        stdout_sig,
        &DomainContext(b"teevm/v0/stdout"),
        &HASH_ID_RAW,
        &att_msg,
    ));
}

#[test]
fn attestation_key_survives_upgrade_and_changes_when_s_rotates() {
    const ONE_VETKD_CALL_CYCLES: u128 = 10_000_000_000;

    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let vk = deployed_vk(&teevm, &guest);
    let att_key_1 = teevm.attestation_key().unwrap();
    let resp_1 = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap();
    assert!(signing::verify_public_keys_attestation(
        &att_key_1,
        &vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &resp_1.keys,
        &resp_1.attestation,
    ));

    for args in [encode_one(init_args()).unwrap(), encode_one(None::<InitArgs>).unwrap()] {
        teevm.upgrade_to(canister_wasm(), args).unwrap();
        let before_pre_ready = teevm.pic.cycle_balance(teevm.id);
        assert_eq!(teevm.attestation_key(), Ok(att_key_1.clone()));
        assert_eq!(
            before_pre_ready - teevm.pic.cycle_balance(teevm.id),
            0,
            "upgraded canister serves certified attestation_key query at zero cycle cost"
        );
        teevm.wait_until_ready();
        let before_getter = teevm.pic.cycle_balance(teevm.id);
        assert_eq!(teevm.attestation_key(), Ok(att_key_1.clone()));
        assert_eq!(
            before_getter - teevm.pic.cycle_balance(teevm.id),
            0,
            "upgraded canister reads attestation_key query from certified data at zero cycle cost"
        );
        let before_pk = teevm.pic.cycle_balance(teevm.id);
        let after_upgrade = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap();
        assert_same_keys_fresh_attestation(&teevm, &vk, &SIGNING_NONCE, &resp_1, &after_upgrade);
        assert!(
            before_pk - teevm.pic.cycle_balance(teevm.id) < ONE_VETKD_CALL_CYCLES / 10,
            "upgraded canister signs attestations without calling vetKD"
        );
    }

    teevm.reinstall(canister_wasm(), encode_one(init_args()).unwrap());
    assert_eq!(teevm.attestation_key(), Err(Error::NotReady));
    assert_eq!(teevm.provision_and_wait(&TEST_HEDGE_SECRET), test_secret_ready());
    teevm
        .upgrade_to(canister_wasm(), encode_one(init_args()).unwrap())
        .unwrap();
    teevm.wait_until_ready();
    assert_eq!(teevm.attestation_key(), Ok(att_key_1.clone()));
    assert_eq!(deployed_vk(&teevm, &guest), vk);
    let after_reinstall = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap();
    assert_same_keys_fresh_attestation(&teevm, &vk, &SIGNING_NONCE, &resp_1, &after_reinstall);

    teevm.reinstall(canister_wasm(), encode_one(init_args()).unwrap());
    assert_eq!(teevm.attestation_key(), Err(Error::NotReady));
    teevm.provision_and_wait(&OTHER_HEDGE_SECRET);
    let att_key_2 = teevm.attestation_key().unwrap();
    assert_ne!(att_key_2, att_key_1);
    assert_eq!(deployed_vk(&teevm, &guest), vk);
    let resp_2 = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap();
    assert_ne!(resp_2.keys, resp_1.keys);
    assert_ne!(resp_2.attestation, resp_1.attestation);
    assert!(signing::verify_public_keys_attestation(
        &att_key_2,
        &vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &resp_2.keys,
        &resp_2.attestation,
    ));
    assert!(!signing::verify_public_keys_attestation(
        &att_key_1,
        &vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &resp_2.keys,
        &resp_2.attestation,
    ));
    assert!(!signing::verify_public_keys_attestation(
        &att_key_2,
        &vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &resp_1.keys,
        &resp_1.attestation,
    ));
}

#[test]
fn gzipped_deploy_vk_is_decompressed_blake3_and_attested() {
    let teevm = TeeVm::install();
    let raw = sha256_guest();
    let gzipped = gzip_bytes(&raw);
    let raw_vk = module_hash(&raw);
    let gzipped_vk = module_hash(&gzipped);
    assert_ne!(raw_vk, gzipped_vk);

    let deployed = teevm.deploy_with_vk(teevm.user, &gzipped, &raw_vk).unwrap();
    assert_eq!(vk_of(&deployed), raw_vk);

    let att_key = teevm.attestation_key().unwrap();
    let from_gzip = teevm.public_keys(&raw_vk, &SignatureScheme::ALL).unwrap();
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &raw_vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &from_gzip.keys,
        &from_gzip.attestation,
    ));
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &gzipped_vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &from_gzip.keys,
        &from_gzip.attestation,
    ));
    assert_eq!(
        teevm.public_keys(&gzipped_vk, &[SignatureScheme::Ed25519]),
        Err(Error::ModuleNotFound)
    );

    assert_eq!(teevm.deploy(&raw).unwrap(), deployed);
    let from_raw = teevm.public_keys(&raw_vk, &SignatureScheme::ALL).unwrap();
    assert_same_keys_fresh_attestation(&teevm, &raw_vk, &SIGNING_NONCE, &from_gzip, &from_raw);
}

#[test]
fn anonymous_attestation_key_query_burns_no_cycles_and_ready_keys_respects_backoff() {
    let teevm = TeeVm::install_unprovisioned_with_key_name("nonexistent_vetkd_key");
    let fetch_failure_count = || {
        teevm
            .pic
            .fetch_canister_logs(teevm.id, teevm.controller)
            .expect("canister logs")
            .iter()
            .filter(|record| String::from_utf8_lossy(&record.content).contains("fetching the decryption key failed"))
            .count()
    };

    teevm.provision_secret(&TEST_HEDGE_SECRET);
    for _ in 0..10 {
        if fetch_failure_count() >= 1 {
            break;
        }
        teevm.pic.tick();
    }
    let initial_failures = fetch_failure_count();
    assert_eq!(initial_failures, 1, "initial timer should fail once");

    let before_spam = teevm.pic.cycle_balance(teevm.id);
    for _ in 0..20 {
        assert_eq!(teevm.attestation_key_as(Principal::anonymous()), Err(Error::NotReady));
    }
    assert_eq!(
        teevm.pic.cycle_balance(teevm.id),
        before_spam,
        "anonymous attestation_key queries must burn zero canister cycles"
    );
    assert_eq!(
        fetch_failure_count(),
        initial_failures,
        "attestation_key queries must never trigger vetKD"
    );

    let prepare_not_ready = |teevm: &TeeVm| {
        assert_eq!(
            teevm.prepare(&[0; 32], &[0; 32]),
            Err(PrepareError {
                error: Error::NotReady,
                encryption_key: None,
            })
        );
    };
    teevm.pic.advance_time(Duration::from_millis(500));
    for _ in 0..5 {
        prepare_not_ready(&teevm);
    }
    assert_eq!(
        fetch_failure_count(),
        initial_failures,
        "no extra vetKD fetch during 1s backoff"
    );

    teevm.pic.advance_time(Duration::from_millis(600));
    let retry_1 = teevm.prepare(&[0; 32], &[0; 32]);
    assert!(
        matches!(
            retry_1,
            Err(PrepareError {
                error: Error::NotReady | Error::KeyDerivationFailed(_),
                encryption_key: None,
            })
        ),
        "{retry_1:?}"
    );
    let after_retry_1 = fetch_failure_count();
    assert!(
        after_retry_1 <= initial_failures + 1,
        "at most one retry after 1s ({after_retry_1} vs {initial_failures})"
    );

    teevm.pic.advance_time(Duration::from_secs(1));
    for _ in 0..5 {
        prepare_not_ready(&teevm);
        assert_eq!(teevm.attestation_key_as(Principal::anonymous()), Err(Error::NotReady));
    }
    assert_eq!(fetch_failure_count(), after_retry_1, "no vetKD fetch during 2s backoff");

    teevm.pic.advance_time(Duration::from_secs(2));
    let retry_2 = teevm.prepare(&[0; 32], &[0; 32]);
    assert!(
        matches!(
            retry_2,
            Err(PrepareError {
                error: Error::NotReady | Error::KeyDerivationFailed(_),
                encryption_key: None,
            })
        ),
        "{retry_2:?}"
    );
    let after_retry_2 = fetch_failure_count();
    assert!(
        after_retry_2 <= after_retry_1 + 1,
        "at most one retry after 2s ({after_retry_2} vs {after_retry_1})"
    );
    teevm.pic.advance_time(Duration::from_secs(3));
    for _ in 0..5 {
        prepare_not_ready(&teevm);
        assert_eq!(teevm.attestation_key_as(Principal::anonymous()), Err(Error::NotReady));
    }
    assert_eq!(fetch_failure_count(), after_retry_2, "no vetKD fetch during 4s backoff");
}

fn signing_seed_derivations(teevm: &TeeVm) -> usize {
    let logs = teevm
        .pic
        .fetch_canister_logs(teevm.id, teevm.controller)
        .expect("canister logs");
    logs.iter()
        .filter(|record| String::from_utf8_lossy(&record.content).contains("signing seed vetKD"))
        .count()
}

fn nat_u128(value: &Nat) -> u128 {
    u128::try_from(value.0.clone()).unwrap_or(u128::MAX)
}

fn program_canister_ids(teevm: &TeeVm) -> Vec<Principal> {
    let logs = teevm
        .pic
        .fetch_canister_logs(teevm.id, teevm.controller)
        .expect("canister logs");
    let mut ids = Vec::new();
    for record in logs {
        let text = String::from_utf8_lossy(&record.content);
        if let Some(id) = text.strip_prefix("program canister ") {
            ids.push(Principal::from_text(id.trim()).expect(id));
        }
    }
    ids
}

#[test]
fn deploy_deposits_a_92_day_idle_horizon_and_runs_add_a_margin() {
    let teevm = TeeVm::install();
    let wasm = print_guest("grow");
    let vk = deployed_vk(&teevm, &wasm);
    let id = *program_canister_ids(&teevm).last().expect("program canister");
    let status = teevm.pic.canister_status(id, Some(teevm.id)).unwrap();
    let daily = nat_u128(&status.idle_cycles_burned_per_day);
    let cycles = nat_u128(&status.cycles);
    assert!(daily > 0, "{daily}");
    let freeze = daily.saturating_mul(60).div_ceil(86_400);
    assert!(
        cycles >= daily.saturating_mul(92).saturating_add(freeze),
        "cycles {cycles} daily {daily} freeze {freeze}"
    );
    assert_eq!(nat_u128(&status.settings.freezing_threshold), 60);
    let before = teevm.pic.cycle_balance(id);
    assert_eq!(
        teevm
            .prove(&vk, &[1; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"grow"
    );
    assert_eq!(
        teevm
            .prove(&vk, &[2; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"grow"
    );
    let after = teevm.pic.cycle_balance(id);
    assert!(
        after > before,
        "successful runs replenish with a margin ({before} -> {after})"
    );
}

#[test]
fn a_rejected_create_releases_the_deploy_fee_for_raw_and_gzip() {
    // Enough to install teeVM and derive the signing seed, not to attach the opening deposit.
    let teevm = TeeVm::install_with_cycle_budget(500_000_000_000);
    let credits = teevm.credits(teevm.user).unwrap();

    let raw = print_guest("raw");
    let raw_result = teevm.deploy(&raw);
    assert!(
        matches!(raw_result, Err(Error::BillingFailed(ref reason)) if reason.contains("create_canister")),
        "{raw_result:?}"
    );
    let base = i128::from(PRICES.deploy_base);
    assert_eq!(teevm.credits(teevm.user), Some(credits - base));
    teevm.assert_nothing_reserved(teevm.user);

    let gzip_raw = print_guest("gzip");
    let gzip_result = teevm.deploy_with_vk(teevm.user, &gzip_bytes(&gzip_raw), &module_hash(&gzip_raw));
    assert!(
        matches!(gzip_result, Err(Error::BillingFailed(ref reason)) if reason.contains("create_canister")),
        "{gzip_result:?}"
    );
    assert_eq!(teevm.credits(teevm.user), Some(credits - 2 * base));
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn a_failed_reinstall_keeps_the_deploy_fee() {
    let teevm = TeeVm::install();
    let developer = signer(SignatureScheme::Ed25519, 0x51);
    let before = print_guest("before");
    let after = print_guest("after");
    let vk = vk_of(&deploy_signed(&teevm, &developer, &before, 1).unwrap());
    let id = *program_canister_ids(&teevm).last().expect("program canister");
    teevm
        .pic
        .update_canister_settings(
            id,
            Some(teevm.id),
            CanisterSettings {
                freezing_threshold: Some(Nat::from(100 * 365 * 24 * 60 * 60u64)),
                ..CanisterSettings::default()
            },
        )
        .expect("raise the program canister freezing threshold");
    let credits = teevm.credits(teevm.user).unwrap();
    let result = update_signed(&teevm, &vk, &developer, &after, 2, &module_hash(&before));
    assert!(matches!(result, Err(Error::BillingFailed(_))), "{result:?}");
    assert_eq!(
        teevm.credits(teevm.user),
        Some(credits - i128::from(PRICES.deploy(after.len())))
    );
    teevm.assert_nothing_reserved(teevm.user);
    match module_metadata(&teevm, &vk) {
        Ok(ModuleMetadata::Updatable { version, .. }) => assert_eq!(version, 1),
        other => panic!("the failed reinstall changed the stored module: {other:?}"),
    }
}

#[test]
fn a_trap_does_not_refill_the_program_canister() {
    let teevm = TeeVm::install();
    let trap = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start") unreachable))"#).unwrap();
    let vk = deployed_vk(&teevm, &trap);
    let id = *program_canister_ids(&teevm).last().expect("program canister");
    let before = teevm.pic.cycle_balance(id);
    let request = teevm.sealed_request(&vk, &[0x21; 32], b"x", SignatureScheme::Ed25519);
    let result = teevm.run(request);
    assert!(
        matches!(result, Err(Error::GuestFailed(ref reason)) if reason.contains("trap")),
        "{result:?}"
    );
    let after = teevm.pic.cycle_balance(id);
    assert!(
        after < before,
        "a trap burns cycles and is not topped up ({before} -> {after})"
    );
}

#[test]
fn a_frozen_program_canister_reject_settles_unused_and_releases_guard() {
    let teevm = TeeVm::install();
    let wasm = print_guest("alive");
    let vk = deployed_vk(&teevm, &wasm);
    let id = *program_canister_ids(&teevm).last().expect("program canister");
    teevm
        .pic
        .update_canister_settings(
            id,
            Some(teevm.id),
            CanisterSettings {
                freezing_threshold: Some(Nat::from(100 * 365 * 24 * 60 * 60u64)),
                ..CanisterSettings::default()
            },
        )
        .expect("raise the program canister freezing threshold");
    let request = teevm.sealed_request(&vk, &[0x22; 32], b"", SignatureScheme::Ed25519);
    let credits = teevm.credits(teevm.user).unwrap();
    let result = teevm.run(request);
    assert_eq!(
        result,
        Err(Error::GuestFailed("the guest call was not performed".to_string()))
    );
    assert_eq!(teevm.credits(teevm.user), Some(credits));
    teevm.assert_nothing_reserved(teevm.user);
    teevm
        .pic
        .update_canister_settings(
            id,
            Some(teevm.id),
            CanisterSettings {
                freezing_threshold: Some(Nat::from(60u64)),
                ..CanisterSettings::default()
            },
        )
        .expect("restore the program canister freezing threshold");
    assert_eq!(
        teevm
            .prove(&vk, &[0x23; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"alive"
    );
}

#[test]
fn a_deleted_program_canister_is_recreated_by_the_same_deploy() {
    let teevm = TeeVm::install();
    let wasm = print_guest("alive");
    let vk = deployed_vk(&teevm, &wasm);
    let keys = teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap();
    let id = *program_canister_ids(&teevm).last().expect("program canister");
    teevm.pic.stop_canister(id, Some(teevm.id)).unwrap();
    teevm.pic.delete_canister(id, Some(teevm.id)).unwrap();
    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(vk_of(&teevm.deploy(&wasm).unwrap()), vk);
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance - i128::from(PRICES.deploy(wasm.len())))
    );
    let id2 = *program_canister_ids(&teevm).last().expect("recreated program canister");
    assert_ne!(id, id2);
    assert_eq!(
        teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        keys.keys
    );
    assert_eq!(
        teevm
            .prove(&vk, &[9; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"alive"
    );
}

#[test]
fn a_deleted_program_canister_is_replaced_by_a_fresh_one() {
    let teevm = TeeVm::install();
    let developer = signer(SignatureScheme::Ed25519, 0x44);
    let before = print_guest("before");
    let after = print_guest("after");
    let vk = vk_of(&deploy_signed(&teevm, &developer, &before, 1).unwrap());
    let keys = teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap();
    let id = *program_canister_ids(&teevm).last().expect("program canister");
    teevm.pic.stop_canister(id, Some(teevm.id)).unwrap();
    teevm.pic.delete_canister(id, Some(teevm.id)).unwrap();
    update_signed(&teevm, &vk, &developer, &after, 1, &module_hash(&before)).unwrap();
    let id2 = *program_canister_ids(&teevm)
        .last()
        .expect("replacement program canister");
    assert_ne!(id, id2);
    assert_eq!(
        teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        keys.keys
    );
    assert_eq!(
        teevm
            .prove(&vk, &[3; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"after"
    );
}

fn print_guest(text: &str) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 64) "{text}")
            (func (export "_start")
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const {len}))
                (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#,
        len = text.len()
    ))
    .unwrap()
}

struct Signer {
    scheme: SignatureScheme,
    public_key: Vec<u8>,
    secret: Vec<u8>,
}

fn signer(scheme: SignatureScheme, seed: u8) -> Signer {
    let pair = signing::derive(scheme, &[seed; 32]);
    Signer {
        scheme,
        public_key: pair.public_key,
        secret: pair.secret_key.to_vec(),
    }
}

fn developer_signature(
    signer: &Signer,
    version: u32,
    new_hash: &[u8; 32],
    previous_hash: Option<&[u8; 32]>,
) -> ByteBuf {
    let message = program::signed_message(version, new_hash, previous_hash);
    let signature = signing::sign_deploy(signer.scheme, &signer.secret, &message, &[0; 32]).unwrap();
    bytes(&signature)
}

fn signed_request(
    signer: &Signer,
    vk: &[u8; 32],
    wasm: &[u8],
    version: u32,
    previous_hash: Option<&[u8; 32]>,
    signature: ByteBuf,
) -> DeployRequest {
    DeployRequest {
        wasm_module: bytes(wasm),
        vk: bytes(vk),
        signed: Some(Signed {
            version,
            signature_scheme: signer.scheme,
            public_key: bytes(&signer.public_key),
            previous_hash: previous_hash.map(|hash| bytes(hash)),
            signature,
        }),
    }
}

fn deploy_signed(teevm: &TeeVm, signer: &Signer, wasm: &[u8], version: u32) -> DeployResult {
    let vk = program::updatable_vk(signer.scheme, &signer.public_key);
    let signature = developer_signature(signer, version, &module_hash(wasm), None);
    let request = signed_request(signer, &vk, wasm, version, None, signature);
    update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (request,))
        .unwrap()
        .0
}

fn update_signed(
    teevm: &TeeVm,
    vk: &[u8; 32],
    signer: &Signer,
    wasm: &[u8],
    version: u32,
    previous_hash: &[u8; 32],
) -> DeployResult {
    let signature = developer_signature(signer, version, &module_hash(wasm), Some(previous_hash));
    let request = signed_request(signer, vk, wasm, version, Some(previous_hash), signature);
    update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (request,))
        .unwrap()
        .0
}

fn module_metadata(teevm: &TeeVm, vk: &[u8]) -> ModuleMetadataResult {
    query_candid::<_, (ModuleMetadataResult,)>(
        &teevm.pic,
        teevm.id,
        "module_metadata",
        (ModuleMetadataRequest { vk: bytes(vk) },),
    )
    .unwrap()
    .0
}

#[test]
fn updatable_module_keeps_vk_and_keys_across_upgrade_and_freeze() {
    let teevm = TeeVm::install();
    let alice = signer(SignatureScheme::Fn_Dsa_1024_V0_4_0, 0x41);
    let bob = signer(SignatureScheme::Fn_Dsa_1024_V0_4_0, 0x42);
    let carol = signer(SignatureScheme::Ed25519, 0x43);
    let one = print_guest("one");
    let two = print_guest("two");
    let code_one = module_hash(&one);
    let code_two = module_hash(&two);
    let vk = program::updatable_vk(alice.scheme, &alice.public_key);
    assert_ne!(vk, code_one);

    let balance = teevm.credits(teevm.user);
    assert_eq!(
        deploy_signed(&teevm, &alice, &one, 0),
        Err(Error::InvalidArgument("version must be at least 1, got 0".to_string()))
    );
    assert_eq!(teevm.credits(teevm.user), balance, "a rejected version is not charged");

    let wrong_vk = signed_request(
        &alice,
        &[0xff; 32],
        &one,
        1,
        None,
        developer_signature(&alice, 1, &code_one, None),
    );
    assert_eq!(
        update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (wrong_vk,))
            .unwrap()
            .0,
        Err(Error::InvalidArgument("vk does not match the signing key".to_string()))
    );
    assert_eq!(teevm.credits(teevm.user), balance, "a rejected vk is not charged");

    let deployed = deploy_signed(&teevm, &alice, &one, 1).unwrap();
    assert_eq!(vk_of(&deployed), vk);
    let balance = teevm.credits(teevm.user);
    assert_eq!(
        deploy_signed(&teevm, &alice, &two, 0),
        Err(Error::InvalidArgument(
            "version must not be lower than 1, got 0".to_string()
        ))
    );
    assert_eq!(teevm.credits(teevm.user), balance, "a rejected version is not charged");
    let signature = developer_signature(&alice, 1, &code_one, None);
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 1,
            signature_scheme: alice.scheme,
            public_key: bytes(&alice.public_key),
            previous_hash: None,
            signature: signature.clone(),
        })
    );

    let keys_v1 = teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap();
    let att_key = teevm.attestation_key().unwrap();
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &keys_v1.keys,
        &keys_v1.attestation,
    ));
    let prepared = teevm.prepare(&vk, &[9; 32]).unwrap();
    let early_run = teevm.sealed_request(&vk, &[3; 32], b"secret", SignatureScheme::Ed25519);
    let first_run = teevm.prove(&vk, &[1; 32], b"", SignatureScheme::Ed25519).unwrap();
    assert_eq!(first_run.committed.as_slice(), b"one");
    assert_signed(
        SignatureScheme::Ed25519,
        &keys_v1.keys[&SignatureScheme::Ed25519],
        &first_run,
    );

    let wrong = signed_request(
        &alice,
        &vk,
        &two,
        2,
        Some(&code_one),
        developer_signature(&alice, 2, &code_one, Some(&code_one)),
    );
    assert_eq!(
        update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (wrong,))
            .unwrap()
            .0,
        Err(Error::InvalidArgument("signature did not verify".to_string()))
    );
    assert_eq!(
        update_signed(&teevm, &vk, &bob, &two, 2, &code_one),
        Err(Error::InvalidArgument(
            "public key does not match the stored key".to_string()
        ))
    );
    assert_eq!(
        update_signed(&teevm, &vk, &carol, &two, 2, &code_one),
        Err(Error::InvalidArgument(
            "signature scheme does not match the stored scheme".to_string()
        ))
    );

    let upgraded = update_signed(&teevm, &vk, &alice, &two, 2, &code_one).unwrap();
    assert_eq!(vk_of(&upgraded), vk);
    let keys_v2 = teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap();
    assert_eq!(keys_v2.keys, keys_v1.keys);
    assert_eq!(teevm.prepare(&vk, &[9; 32]).unwrap(), prepared);
    let continued = teevm.run(early_run).unwrap();
    assert_eq!(continued.committed.as_slice(), b"two");
    assert_signed(
        SignatureScheme::Ed25519,
        &keys_v1.keys[&SignatureScheme::Ed25519],
        &continued,
    );
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 2,
            signature_scheme: alice.scheme,
            public_key: bytes(&alice.public_key),
            previous_hash: Some(bytes(&code_one)),
            signature: developer_signature(&alice, 2, &code_two, Some(&code_one)),
        })
    );

    update_signed(&teevm, &vk, &alice, &two, FROZEN_VERSION, &code_two).unwrap();
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: FROZEN_VERSION,
            signature_scheme: alice.scheme,
            public_key: bytes(&alice.public_key),
            previous_hash: Some(bytes(&code_two)),
            signature: developer_signature(&alice, FROZEN_VERSION, &code_two, Some(&code_two)),
        })
    );
    assert_eq!(
        update_signed(&teevm, &vk, &alice, &one, FROZEN_VERSION, &code_two),
        Err(Error::InvalidArgument("updatable module is frozen".to_string()))
    );
    assert_eq!(
        teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        keys_v1.keys
    );

    let immutable = teevm.deploy(&one).unwrap();
    let immutable_vk = vk_of(&immutable);
    assert_eq!(immutable_vk, code_one);
    assert_eq!(module_metadata(&teevm, &immutable_vk), Ok(ModuleMetadata::Immutable));
    let immutable_keys = teevm.public_keys(&immutable_vk, &[SignatureScheme::Ed25519]).unwrap();
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &immutable_vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &immutable_keys.keys,
        &immutable_keys.attestation,
    ));
    assert_eq!(
        update_signed(&teevm, &immutable_vk, &alice, &one, 2, &code_one),
        Err(Error::InvalidArgument(
            "signed is not allowed for an immutable module".to_string()
        ))
    );
    let bare = DeployRequest {
        wasm_module: bytes(&two),
        vk: bytes(&vk),
        signed: None,
    };
    assert_eq!(
        update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (bare,))
            .unwrap()
            .0,
        Err(Error::InvalidArgument(
            "signed is required for an updatable module".to_string()
        ))
    );
    assert_eq!(module_metadata(&teevm, &[0xee; 32]), Err(Error::ModuleNotFound));
}

#[test]
fn equal_version_redeploy_replaces_wasm_and_keeps_keys() {
    let teevm = TeeVm::install();
    let developer = signer(SignatureScheme::Ed25519, 0x51);
    let one = print_guest("one");
    let two = print_guest("two");
    let three = print_guest("three");
    let vk = program::updatable_vk(developer.scheme, &developer.public_key);
    let code_one = module_hash(&one);
    let code_two = module_hash(&two);
    let code_three = module_hash(&three);

    deploy_signed(&teevm, &developer, &one, 1).unwrap();
    let keys = teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap();
    let prepared = teevm.prepare(&vk, &[9; 32]).unwrap();
    let sealed = teevm.sealed_request(&vk, &[3; 32], b"secret", SignatureScheme::Ed25519);
    let first = teevm.prove(&vk, &[1; 32], b"", SignatureScheme::Ed25519).unwrap();
    assert_eq!(first.committed.as_slice(), b"one");

    update_signed(&teevm, &vk, &developer, &two, 1, &code_one).unwrap();
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 1,
            signature_scheme: developer.scheme,
            public_key: bytes(&developer.public_key),
            previous_hash: Some(bytes(&code_one)),
            signature: developer_signature(&developer, 1, &code_two, Some(&code_one)),
        })
    );
    let replaced = teevm.prove(&vk, &[2; 32], b"", SignatureScheme::Ed25519).unwrap();
    assert_eq!(replaced.committed.as_slice(), b"two");
    assert_eq!(
        teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        keys.keys
    );
    assert_eq!(teevm.prepare(&vk, &[9; 32]).unwrap(), prepared);
    let continued = teevm.run(sealed).unwrap();
    assert_eq!(continued.committed.as_slice(), b"two");

    update_signed(&teevm, &vk, &developer, &three, 2, &code_two).unwrap();
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 2,
            signature_scheme: developer.scheme,
            public_key: bytes(&developer.public_key),
            previous_hash: Some(bytes(&code_two)),
            signature: developer_signature(&developer, 2, &code_three, Some(&code_two)),
        })
    );
    let upgraded = teevm.prove(&vk, &[4; 32], b"", SignatureScheme::Ed25519).unwrap();
    assert_eq!(upgraded.committed.as_slice(), b"three");
    assert_eq!(
        teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        keys.keys
    );

    let balance = teevm.credits(teevm.user);
    assert_eq!(
        update_signed(&teevm, &vk, &developer, &one, 1, &code_three),
        Err(Error::InvalidArgument(
            "version must not be lower than 2, got 1".to_string()
        ))
    );
    assert_eq!(teevm.credits(teevm.user), balance, "a rejected version is not charged");
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 2,
            signature_scheme: developer.scheme,
            public_key: bytes(&developer.public_key),
            previous_hash: Some(bytes(&code_two)),
            signature: developer_signature(&developer, 2, &code_three, Some(&code_two)),
        })
    );
    let stayed = teevm.prove(&vk, &[5; 32], b"", SignatureScheme::Ed25519).unwrap();
    assert_eq!(stayed.committed.as_slice(), b"three");

    update_signed(&teevm, &vk, &developer, &one, 2, &code_three).unwrap();
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 2,
            signature_scheme: developer.scheme,
            public_key: bytes(&developer.public_key),
            previous_hash: Some(bytes(&code_three)),
            signature: developer_signature(&developer, 2, &code_one, Some(&code_three)),
        })
    );
    let rolled = teevm.prove(&vk, &[6; 32], b"", SignatureScheme::Ed25519).unwrap();
    assert_eq!(rolled.committed.as_slice(), b"one");
    assert_eq!(
        teevm.public_keys(&vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        keys.keys
    );
}

#[test]
fn updatable_records_survive_canister_upgrade() {
    let teevm = TeeVm::install();
    let alice = signer(SignatureScheme::Fn_Dsa_1024_V0_4_0, 0x61);
    let bob = signer(SignatureScheme::Fn_Dsa_1024_V0_4_0, 0x62);
    let live_wasm = print_guest("live");
    let frozen_wasm = print_guest("cold");
    let live_code = module_hash(&live_wasm);
    let frozen_code = module_hash(&frozen_wasm);
    let live_vk = program::updatable_vk(alice.scheme, &alice.public_key);
    let frozen_vk = program::updatable_vk(bob.scheme, &bob.public_key);

    deploy_signed(&teevm, &alice, &live_wasm, 1).unwrap();
    deploy_signed(&teevm, &bob, &frozen_wasm, FROZEN_VERSION).unwrap();

    let live_keys = teevm.public_keys(&live_vk, &[SignatureScheme::Ed25519]).unwrap();
    let frozen_keys = teevm.public_keys(&frozen_vk, &[SignatureScheme::Ed25519]).unwrap();

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();

    assert_eq!(
        module_metadata(&teevm, &live_vk),
        Ok(ModuleMetadata::Updatable {
            version: 1,
            signature_scheme: alice.scheme,
            public_key: bytes(&alice.public_key),
            previous_hash: None,
            signature: developer_signature(&alice, 1, &live_code, None),
        })
    );
    assert_eq!(
        module_metadata(&teevm, &frozen_vk),
        Ok(ModuleMetadata::Updatable {
            version: FROZEN_VERSION,
            signature_scheme: bob.scheme,
            public_key: bytes(&bob.public_key),
            previous_hash: None,
            signature: developer_signature(&bob, FROZEN_VERSION, &frozen_code, None,),
        })
    );
    assert_eq!(
        teevm.public_keys(&live_vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        live_keys.keys
    );
    assert_eq!(
        teevm.public_keys(&frozen_vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        frozen_keys.keys
    );
    assert_eq!(
        update_signed(&teevm, &frozen_vk, &bob, &frozen_wasm, FROZEN_VERSION, &frozen_code),
        Err(Error::InvalidArgument("updatable module is frozen".to_string()))
    );
    update_signed(&teevm, &live_vk, &alice, &live_wasm, 2, &live_code).unwrap();
    assert_eq!(
        module_metadata(&teevm, &live_vk),
        Ok(ModuleMetadata::Updatable {
            version: 2,
            signature_scheme: alice.scheme,
            public_key: bytes(&alice.public_key),
            previous_hash: Some(bytes(&live_code)),
            signature: developer_signature(&alice, 2, &live_code, Some(&live_code)),
        })
    );
    assert_eq!(
        teevm.public_keys(&live_vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        live_keys.keys
    );
}

#[test]
fn every_scheme_can_sign_an_updatable_deploy() {
    let teevm = TeeVm::install();
    for (index, scheme) in SignatureScheme::ALL.into_iter().enumerate() {
        let who = signer(scheme, 0x80 + u8::try_from(index).unwrap());
        let wasm = print_guest(&format!("s{index}"));
        let mut prefixed = scheme.id().as_bytes().to_vec();
        prefixed.extend_from_slice(&who.public_key);
        let vk = program::updatable_vk(scheme, &who.public_key);
        assert_eq!(vk, *blake3::hash(&prefixed).as_bytes());
        let code = module_hash(&wasm);
        assert_eq!(vk_of(&deploy_signed(&teevm, &who, &wasm, 1).unwrap()), vk);
        update_signed(&teevm, &vk, &who, &wasm, 2, &code).unwrap();
        assert_eq!(
            module_metadata(&teevm, &vk),
            Ok(ModuleMetadata::Updatable {
                version: 2,
                signature_scheme: scheme,
                public_key: bytes(&who.public_key),
                previous_hash: Some(bytes(&code)),
                signature: developer_signature(&who, 2, &code, Some(&code)),
            })
        );
    }
}

#[test]
fn a_programs_derived_key_signs_an_updatable_deploy() {
    let teevm = TeeVm::install();
    let governor = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let authorizing_nonce = [0xA1; 32];
    let child = print_guest("ruled");
    let version = 1u32;
    let code = module_hash(&child);
    let keys = teevm
        .public_keys_for(teevm.user, &governor, &authorizing_nonce, &SignatureScheme::ALL)
        .unwrap();

    for (index, scheme) in SignatureScheme::ALL.into_iter().enumerate() {
        let public_key = &keys.keys[&scheme];
        let vk = program::updatable_vk(scheme, public_key);
        assert_ne!(vk, governor);
        let message = program::signed_message(version, &code, None);
        assert!(!signing::ecdsa_prehash_is_zero(&message));
        let mut nonce = [0x21; 32];
        nonce[0] = u8::try_from(index).unwrap();
        let run = teevm
            .run(teevm.sealed_signing(
                teevm.user,
                &governor,
                &nonce,
                &message,
                &[scheme],
                &authorizing_nonce,
                Some(&message),
            ))
            .unwrap();
        assert_eq!(run.committed.as_slice(), message.as_slice());
        let signature = &run.signatures[&scheme];
        assert!(
            signing::verify_deploy(scheme, public_key, &message, signature),
            "{scheme:?} stdout signature must verify as a developer signature"
        );
        let request = DeployRequest {
            wasm_module: bytes(&child),
            vk: bytes(&vk),
            signed: Some(Signed {
                version,
                signature_scheme: scheme,
                public_key: public_key.clone(),
                previous_hash: None,
                signature: signature.clone(),
            }),
        };
        let deployed = update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (request,))
            .unwrap()
            .0
            .unwrap();
        assert_eq!(vk_of(&deployed), vk);
        assert_eq!(
            module_metadata(&teevm, &vk),
            Ok(ModuleMetadata::Updatable {
                version,
                signature_scheme: scheme,
                public_key: public_key.clone(),
                previous_hash: None,
                signature: signature.clone(),
            })
        );
        if scheme == SignatureScheme::Fn_Dsa_1024_V0_4_0 {
            let ran = teevm.prove(&vk, &[0x31; 32], b"", SignatureScheme::Ed25519).unwrap();
            assert_eq!(ran.committed.as_slice(), b"ruled");
        }
    }
}

fn legacy_signed_message(version: u32, code_hash: &[u8; 32]) -> [u8; 32] {
    program::signed_message(version, code_hash, None)
}

#[derive(CandidType)]
struct LegacySigned {
    version: u32,
    signature_scheme: SignatureScheme,
    public_key: ByteBuf,
    signature: ByteBuf,
}

#[derive(CandidType)]
struct LegacyDeploy {
    wasm_module: ByteBuf,
    vk: ByteBuf,
    signed: Option<LegacySigned>,
}

fn legacy_signature(signer: &Signer, version: u32, code_hash: &[u8; 32]) -> ByteBuf {
    let message = legacy_signed_message(version, code_hash);
    bytes(&signing::sign_deploy(signer.scheme, &signer.secret, &message, &[0; 32]).unwrap())
}

fn deploy_legacy(teevm: &TeeVm, signer: &Signer, wasm: &[u8], version: u32) -> [u8; 32] {
    let vk = program::updatable_vk(signer.scheme, &signer.public_key);
    let request = LegacyDeploy {
        wasm_module: bytes(wasm),
        vk: bytes(&vk),
        signed: Some(LegacySigned {
            version,
            signature_scheme: signer.scheme,
            public_key: bytes(&signer.public_key),
            signature: legacy_signature(signer, version, &module_hash(wasm)),
        }),
    };
    let deployed = update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (request,))
        .unwrap()
        .0
        .unwrap();
    assert_eq!(vk_of(&deployed), vk);
    vk
}

#[test]
fn upgrade_from_c320f92_keeps_programs_and_a_replacement_needs_the_current_hash() {
    let teevm = TeeVm::install_with(
        artifact(
            "TEEVM_C320F92_WASM",
            "wasm32-unknown-unknown/release/teevm_c320f92.wasm",
        ),
        ledger_wasm(),
    );
    let alice = signer(SignatureScheme::Ed25519, 0x91);
    let bob = signer(SignatureScheme::Ed25519, 0x92);
    let alice_wasm = print_guest("keep");
    let bob_wasm = print_guest("also");
    let alice_hash = module_hash(&alice_wasm);
    let alice_vk = deploy_legacy(&teevm, &alice, &alice_wasm, 1);
    let bob_vk = deploy_legacy(&teevm, &bob, &bob_wasm, 1);
    let plain_wasm = print_guest("plain");
    let plain = teevm.deploy(&plain_wasm).unwrap();
    let plain_vk = vk_of(&plain);
    let alice_keys = teevm.public_keys(&alice_vk, &[SignatureScheme::Ed25519]).unwrap();
    assert_eq!(teevm.hedge_status(), Ok(test_secret_ready()));

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();

    assert_eq!(teevm.hedge_status(), Ok(test_secret_ready()));
    assert_eq!(
        teevm.public_keys(&alice_vk, &[SignatureScheme::Ed25519]).unwrap().keys,
        alice_keys.keys
    );
    assert_eq!(
        teevm
            .public_keys(&bob_vk, &[SignatureScheme::Ed25519])
            .unwrap()
            .keys
            .len(),
        1
    );
    assert!(program_canister_ids(&teevm).is_empty());

    let prepare_sealed = |vk: &[u8; 32], nonce: &[u8; 32]| {
        let prepared = teevm.prepare(vk, nonce).unwrap();
        let ciphertext = envelope::seal(
            &prepared.encryption_key,
            vk,
            nonce,
            teevm.user.as_slice(),
            b"",
            &mut ChaCha20Rng::from_seed([0x42; 32]),
        )
        .unwrap();
        RunRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
            encrypted_input: ByteBuf::from(ciphertext),
            schemes: BTreeSet::from([SignatureScheme::Ed25519]),
            signing_nonce: bytes(&SIGNING_NONCE),
            committed: None,
        }
    };

    let alice_run = prepare_sealed(&alice_vk, &[1; 32]);
    let bob_run = prepare_sealed(&bob_vk, &[2; 32]);
    let plain_run = prepare_sealed(&plain_vk, &[6; 32]);
    let before_rejected_runs = teevm.credits(teevm.user).unwrap();
    for request in [alice_run.clone(), alice_run, bob_run.clone(), plain_run] {
        match teevm.run(request) {
            Err(Error::InvalidModule(message)) => assert!(message.contains("program canister"), "{message}"),
            other => panic!("expected InvalidModule for pre-canister record, got {other:?}"),
        }
    }
    assert_eq!(
        teevm.credits(teevm.user),
        Some(before_rejected_runs),
        "rejecting a pre-canister module must not charge the caller"
    );
    teevm.assert_nothing_reserved(teevm.user);
    assert_logged(&teevm, "run loading", false);
    assert!(
        program_canister_ids(&teevm).is_empty(),
        "rejected runs must not auto-migrate pre-canister records"
    );

    assert_eq!(module_metadata(&teevm, &plain_vk), Ok(ModuleMetadata::Immutable));
    let legacy = legacy_signature(&alice, 1, &alice_hash);
    assert_eq!(
        module_metadata(&teevm, &alice_vk),
        Ok(ModuleMetadata::Updatable {
            version: 1,
            signature_scheme: alice.scheme,
            public_key: bytes(&alice.public_key),
            previous_hash: None,
            signature: legacy.clone(),
        })
    );

    let balance = teevm.credits(teevm.user).unwrap();
    let replay = signed_request(&alice, &alice_vk, &alice_wasm, 1, None, legacy);
    assert_eq!(
        vk_of(
            &update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (replay,))
                .unwrap()
                .0
                .unwrap()
        ),
        alice_vk,
        "the same signed bits install a program canister for the stored record"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance - i128::from(PRICES.deploy(alice_wasm.len()))),
        "an idempotent deploy of a pre-canister record is charged"
    );
    assert_eq!(program_canister_ids(&teevm).len(), 1);
    assert_eq!(
        teevm
            .prove(&alice_vk, &[5; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"keep"
    );

    assert_eq!(vk_of(&teevm.deploy(&plain_wasm).unwrap()), plain_vk);
    assert_eq!(program_canister_ids(&teevm).len(), 2);
    assert_eq!(
        teevm
            .prove(&plain_vk, &[7; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"plain"
    );

    let next = print_guest("next");
    update_signed(&teevm, &alice_vk, &alice, &next, 1, &alice_hash).unwrap();
    assert_eq!(
        teevm
            .prove(&alice_vk, &[3; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"next"
    );
    assert_eq!(
        module_metadata(&teevm, &alice_vk),
        Ok(ModuleMetadata::Updatable {
            version: 1,
            signature_scheme: alice.scheme,
            public_key: bytes(&alice.public_key),
            previous_hash: Some(bytes(&alice_hash)),
            signature: developer_signature(&alice, 1, &module_hash(&next), Some(&alice_hash)),
        })
    );
    let balance_before_bob = teevm.credits(teevm.user).unwrap();
    assert!(matches!(teevm.run(bob_run), Err(Error::InvalidModule(_))));
    assert_eq!(teevm.credits(teevm.user), Some(balance_before_bob));
    assert_eq!(program_canister_ids(&teevm).len(), 2);
}

#[test]
fn old_developer_signature_cannot_restore_a_replaced_build() {
    let teevm = TeeVm::install();
    let developer = signer(SignatureScheme::Ed25519, 0x71);
    let before = print_guest("before");
    let fix = print_guest("fixed");
    let later = print_guest("later");
    let vk = program::updatable_vk(developer.scheme, &developer.public_key);
    let before_hash = module_hash(&before);
    let fix_hash = module_hash(&fix);
    let later_hash = module_hash(&later);
    let balance = teevm.credits(teevm.user);
    let nonzero = [0xab; 32];
    let bad_first = signed_request(
        &developer,
        &vk,
        &before,
        1,
        Some(&nonzero),
        developer_signature(&developer, 1, &before_hash, Some(&nonzero)),
    );
    assert_eq!(
        update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (bad_first,))
            .unwrap()
            .0,
        Err(Error::InvalidArgument(
            "previous wasm hash is not allowed on the first deploy".to_string()
        ))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        balance,
        "a rejected previous hash is not charged"
    );

    deploy_signed(&teevm, &developer, &before, 1).unwrap();
    let old_signature = developer_signature(&developer, 1, &before_hash, None);
    assert_eq!(
        teevm
            .prove(&vk, &[1; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"before"
    );

    let balance = teevm.credits(teevm.user);
    assert_eq!(
        update_signed(&teevm, &vk, &developer, &fix, 1, &[0x11; 32]),
        Err(Error::InvalidArgument(
            "previous wasm hash does not match the deployed module".to_string()
        ))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        balance,
        "a rejected previous hash is not charged"
    );
    assert_eq!(
        teevm
            .prove(&vk, &[2; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"before"
    );

    update_signed(&teevm, &vk, &developer, &fix, 1, &before_hash).unwrap();
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 1,
            signature_scheme: developer.scheme,
            public_key: bytes(&developer.public_key),
            previous_hash: Some(bytes(&before_hash)),
            signature: developer_signature(&developer, 1, &fix_hash, Some(&before_hash)),
        })
    );
    assert_eq!(
        teevm
            .prove(&vk, &[3; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"fixed"
    );

    let balance = teevm.credits(teevm.user);
    let replay = signed_request(&developer, &vk, &before, 1, None, old_signature.clone());
    assert_eq!(
        update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (replay,))
            .unwrap()
            .0,
        Err(Error::InvalidArgument(
            "previous wasm hash is required to replace a deployed module".to_string()
        ))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        balance,
        "a rejected previous hash is not charged"
    );

    let balance = teevm.credits(teevm.user);
    let replay_current = signed_request(&developer, &vk, &before, 1, Some(&fix_hash), old_signature);
    assert_eq!(
        update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (replay_current,))
            .unwrap()
            .0,
        Err(Error::InvalidArgument("signature did not verify".to_string()))
    );
    assert!(teevm.credits(teevm.user).unwrap() < balance.unwrap());
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 1,
            signature_scheme: developer.scheme,
            public_key: bytes(&developer.public_key),
            previous_hash: Some(bytes(&before_hash)),
            signature: developer_signature(&developer, 1, &fix_hash, Some(&before_hash)),
        })
    );
    assert_eq!(
        teevm
            .prove(&vk, &[4; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"fixed"
    );

    update_signed(&teevm, &vk, &developer, &later, 2, &fix_hash).unwrap();
    assert_eq!(
        module_metadata(&teevm, &vk),
        Ok(ModuleMetadata::Updatable {
            version: 2,
            signature_scheme: developer.scheme,
            public_key: bytes(&developer.public_key),
            previous_hash: Some(bytes(&fix_hash)),
            signature: developer_signature(&developer, 2, &later_hash, Some(&fix_hash)),
        })
    );
    assert_eq!(
        teevm
            .prove(&vk, &[5; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"later"
    );
}
