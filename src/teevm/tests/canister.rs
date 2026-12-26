//! End-to-end tests of the canister on PocketIC, with a real vetKD test key and the credit ledger.
//!
//! They need the canister, ledger, and guest builds; `scripts/test.sh` builds them and runs
//! everything.

use std::{collections::BTreeSet, io::Write, path::PathBuf, time::Duration};

use candid::{CandidType, Int, Nat, Principal, decode_one, encode_args, encode_one};
use flate2::{Compression, write::GzEncoder};
use ic_cdk_management_canister::{
    CanisterInstallMode as ManagementInstallMode, ChunkHash, ClearChunkStoreArgs, UploadChunkArgs, UploadChunkResult,
};
use lzma_rust2::{DICT_SIZE_MIN, XzOptions, XzWriter};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, RejectResponse, query_candid, query_candid_as,
    update_candid_as,
};
use rand_chacha_010::{
    ChaCha20Rng,
    rand_core::{Rng, SeedableRng},
};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use teevm::{
    MAX_DECOMPRESSED_WASM_BYTES,
    api::{
        AttestationKeyResponse, AttestationKeyResult, DeployRequest, DeployResponse, DeployResult, Error, HedgeState,
        HedgeStatus, HedgeStatusResult, InitArgs, MAX_RUN_INSTRUCTIONS, ModuleMetadata, ModuleMetadataRequest,
        ModuleMetadataResult, PRICES, PrepareError, PrepareRequest, PrepareResponse, PrepareResult, Prices,
        ProvisionResult, ProvisioningKeyResult, PublicKeyRequest, PublicKeyResponse, PublicKeyResult, RunRequest,
        RunResponse, RunResult, SetPricesResult, SignatureScheme, Signed,
    },
    envelope, hedge, module_hash,
    program::{self, FROZEN_VERSION},
    signing,
};
use teevm_ledger_api::{
    BalanceResult, CENT, DOLLAR, Error as LedgerError, GrantRequest, LEDGER_ID_VAR, SettleRequest, TEEVM_ID_VAR,
};
use wasm_encoder::{
    BlockType, CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, MemArg, MemorySection,
    MemoryType, Module, TypeSection,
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

/// A WASI command that never exits.
const SPIN: &str = r#"(module (memory (export "memory") 1) (func (export "_start") (loop $l (br $l))))"#;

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

/// A WASI command that counts down from `iterations`, optionally trapping at the end.
fn burn_guest(iterations: u32, trap_after: bool) -> Vec<u8> {
    let tail = if trap_after { "unreachable" } else { "" };
    let wat = format!(
        r#"(module
    (memory (export "memory") 1)
    (func (export "_start") (local $n i32)
        (local.set $n (i32.const {iterations}))
        (loop $l (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
        {tail}))"#
    );
    wat::parse_str(&wat).unwrap()
}

/// The reservation taken before a guest starts: `PRICES.run_reservation` ($1.00).
fn run_cap() -> i128 {
    i128::from(PRICES.reservation().expect("default run_reservation fits in i64"))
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

    fn set_prices(&self, prices: Prices) -> SetPricesResult {
        self.set_prices_as(self.controller, prices)
    }

    fn set_prices_as(&self, sender: Principal, prices: Prices) -> SetPricesResult {
        update_candid_as::<_, (SetPricesResult,)>(&self.pic, self.id, sender, "set_prices", (prices,))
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
        assert_eq!(
            paid,
            cents(10),
            "{check_scheme:?} mismatch pays the $0.10 base fee and refunds the rest ({paid})"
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
fn a_guest_that_loops_until_the_instruction_limit_is_charged_the_cap_and_releases_the_reservation() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    let before = teevm.credits(teevm.user).unwrap();
    let request = teevm.sealed_request(&vk, &[8; 32], b"", SignatureScheme::Ed25519);

    let prepared = teevm.credits(teevm.user).unwrap();
    assert_eq!(prepared, before, "default prepare is folded into run at $0");
    teevm.assert_nothing_reserved(teevm.user);
    assert_guest_hit_instruction_limit(teevm.run_raw(teevm.user, request).unwrap());
    assert_eq!(
        teevm.credits(teevm.user),
        Some(prepared - run_cap()),
        "a 40B instruction-limit hit pays up to the $1.00 reservation cap"
    );
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn a_guest_that_traps_bills_inferred_instructions_and_releases_the_reservation() {
    let teevm = TeeVm::install();
    let fast_trap =
        wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start") unreachable))"#).unwrap();
    let fast_vk = deployed_vk(&teevm, &fast_trap);
    let fast_request = teevm.sealed_request(&fast_vk, &[0x21; 32], b"x", SignatureScheme::Ed25519);
    let before_fast = teevm.credits(teevm.user).unwrap();
    teevm.assert_nothing_reserved(teevm.user);

    let result = teevm.run(fast_request);
    assert!(
        matches!(result, Err(Error::GuestFailed(ref reason)) if reason.contains("trap")),
        "{result:?}"
    );
    let fast_count = recorded_run_instructions(&teevm);
    assert_eq!(
        teevm.credits(teevm.user),
        Some(before_fast - i128::from(PRICES.run(fast_count))),
        "fast trap bills inferred instructions ({fast_count})"
    );
    assert_eq!(
        before_fast - teevm.credits(teevm.user).unwrap(),
        cents(10),
        "a fast trap stays within the 0.4B included allowance and pays $0.10"
    );
    teevm.assert_nothing_reserved(teevm.user);

    let heavy_trap = burn_guest(350_000_000, true);
    let heavy_vk = deployed_vk(&teevm, &heavy_trap);
    let heavy_request = teevm.sealed_request(&heavy_vk, &[0x23; 32], b"x", SignatureScheme::Ed25519);
    let before_heavy = teevm.credits(teevm.user).unwrap();
    let heavy_result = teevm.run(heavy_request);
    assert!(
        matches!(heavy_result, Err(Error::GuestFailed(ref reason)) if reason.contains("trap")),
        "{heavy_result:?}"
    );
    let heavy_count = recorded_run_instructions(&teevm);
    let heavy_paid = before_heavy - teevm.credits(teevm.user).unwrap();
    assert_eq!(
        heavy_paid,
        i128::from(PRICES.run(heavy_count).min(reservation())),
        "heavy trap bills inferred instructions ({heavy_count})"
    );
    assert!(
        heavy_paid > cents(10) && heavy_paid < run_cap(),
        "a heavy trap above 0.4B bills proportionally between $0.10 and $1.00 ({heavy_paid}, count {heavy_count})"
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
    assert!(count > 0 && count <= PRICES.run_included_instructions, "count {count}");
    assert_eq!(paid, cents(10), "under 0.4B guest instructions pays $0.10 flat");
    teevm.assert_nothing_reserved(teevm.user);

    let mid_vk = deployed_vk(&teevm, &burn_guest(150_000_000, false));
    let mid_request = teevm.sealed_request(&mid_vk, &[0x24; 32], b"", SignatureScheme::Ed25519);
    let before_mid = teevm.credits(teevm.user).unwrap();
    assert_eq!(teevm.run(mid_request).unwrap().committed.as_slice(), b"");
    let mid_count = recorded_run_instructions(&teevm);
    let mid_paid = before_mid - teevm.credits(teevm.user).unwrap();
    assert!(mid_count > PRICES.run_included_instructions, "mid_count {mid_count}");
    assert_eq!(mid_paid, i128::from(PRICES.run(mid_count)), "mid_count {mid_count}");
    assert!(mid_paid > cents(10) && mid_paid < run_cap(), "{mid_paid}");
    teevm.assert_nothing_reserved(teevm.user);

    let high_vk = deployed_vk(&teevm, &burn_guest(900_000_000, false));
    let high_request = teevm.sealed_request(&high_vk, &[0x25; 32], b"", SignatureScheme::Ed25519);
    let before_high = teevm.credits(teevm.user).unwrap();
    assert_eq!(teevm.run(high_request).unwrap().committed.as_slice(), b"");
    let high_count = recorded_run_instructions(&teevm);
    let high_paid = before_high - teevm.credits(teevm.user).unwrap();
    assert!(PRICES.run(high_count) > reservation(), "high_count {high_count}");
    assert_eq!(
        high_paid,
        run_cap(),
        "a successful run above 4B instructions caps at the $1.00 reservation"
    );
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
    assert!(
        matches!(
            teevm.prepare_as(stranger, &vk, &nonce),
            Err(PrepareError {
                error: Error::ModuleNotFound,
                encryption_key: Some(_),
            })
        ),
        "default prepare skips the ledger when prepare == 0"
    );
    assert!(
        matches!(
            teevm.prepare_as(Principal::anonymous(), &vk, &nonce),
            Err(PrepareError {
                error: Error::Unauthorized(_),
                encryption_key: None,
            })
        ),
        "prepare still refuses the anonymous caller even when price is 0"
    );
    teevm.deploy(&guest).unwrap();
    assert!(teevm.prepare_as(stranger, &vk, &nonce).is_ok());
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
    assert_eq!(
        paid,
        cents(10),
        "a small run within 0.4B guest instructions pays $0.10 flat, not the $1.00 reservation ({paid})"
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
    assert_eq!(charged(), 0, "default prepare is folded into run");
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
    assert_eq!(
        charged(),
        cents(10),
        "CAT stays within the 0.4B guest instruction allowance and pays $0.10 flat"
    );
    let longer = SECRET.repeat(100);
    assert_eq!(
        teevm.run_as(alice, request(&longer)).unwrap().committed.as_slice(),
        longer
    );
    assert_eq!(charged(), cents(10), "still within the 0.4B included allowance");

    let mid = deployed_vk(&teevm, &burn_guest(150_000_000, false));
    let mid_req = teevm.sealed_request_as(alice, &mid, &nonce, b"", scheme);
    assert_eq!(teevm.run_as(alice, mid_req).unwrap().committed.as_slice(), b"");
    let mid_paid = charged();
    assert!(
        mid_paid > cents(10) && mid_paid < run_cap(),
        "guest work above 0.4B bills above $0.10 and under the $1.00 reservation ({mid_paid})"
    );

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
    assert!(
        teevm.prepare_as(alice, &vk, &nonce).is_ok(),
        "default prepare == 0 succeeds without debiting"
    );
    assert_eq!(teevm.credits(alice), Some(1));

    // When a controller configures a non-zero prepare fee, ledger balance checks apply.
    teevm
        .set_prices(Prices {
            prepare: CENT,
            ..PRICES
        })
        .unwrap();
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
    teevm
        .set_prices(Prices {
            prepare: CENT,
            ..PRICES
        })
        .unwrap();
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
    let price = 2 * run_cap();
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

    teevm.grant(alice, 1).unwrap();
    assert_eq!(teevm.credits(alice), Some(1));
    assert_eq!(teevm.run_as(alice, request.clone()), Err(uncovered()));
    assert_eq!(
        teevm.credits(alice),
        Some(1),
        "a balance below reservation is not charged"
    );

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
    let heavy = deployed_vk(&teevm, &burn_guest(150_000_000, false));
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
    let decrypt_fail_paid = charged();
    assert_eq!(
        decrypt_fail_paid,
        i128::from(PRICES.run_base),
        "DecryptionFailed bills the $0.10 base fee only"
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
    let bad_ecdsa_count = recorded_run_instructions(&teevm);
    let bad_ecdsa_paid = charged();
    assert_eq!(
        bad_ecdsa_paid,
        i128::from(PRICES.run(bad_ecdsa_count)),
        "count {bad_ecdsa_count}"
    );
    assert_eq!(bad_ecdsa_paid, cents(10));
    assert_eq!(teevm.run_as(alice, request(&heavy)).unwrap().committed.as_slice(), b"");
    let heavy_paid = charged();
    assert!(heavy_paid > bad_ecdsa_paid && heavy_paid < run_cap(), "{heavy_paid}");
    assert_guest_hit_instruction_limit(teevm.run_raw(alice, request(&spin)).unwrap());
    assert_eq!(charged(), run_cap());
    teevm.assert_nothing_reserved(alice);
}

#[test]
fn set_prices_is_controller_only_validated_and_persists_across_upgrades() {
    let teevm = TeeVm::install();
    assert_eq!(teevm.prices(), PRICES);
    assert!(
        teevm
            .pic
            .query_call(teevm.id, teevm.controller, "get_prices", encode_args(()).unwrap())
            .is_err(),
        "teeVM has no get_prices method"
    );

    for caller in [teevm.user, Principal::anonymous()] {
        assert!(
            matches!(teevm.set_prices_as(caller, PRICES), Err(Error::Unauthorized(_))),
            "non-controller {caller} cannot call set_prices"
        );
    }

    for bad in [
        Prices {
            run_instruction_denominator: 0,
            ..PRICES
        },
        Prices {
            run_reservation: i64::MAX as u64 + 1,
            ..PRICES
        },
        Prices {
            run_base: 20 * CENT,
            run_reservation: 10 * CENT,
            ..PRICES
        },
        Prices {
            deploy_per_byte: u64::MAX,
            ..PRICES
        },
        Prices {
            run_instruction_numerator: u64::MAX,
            run_instruction_denominator: 1,
            ..PRICES
        },
    ] {
        assert!(
            matches!(teevm.set_prices(bad), Err(Error::InvalidArgument(_))),
            "invalid prices rejected: {bad:?}"
        );
    }
    assert_eq!(teevm.prices(), PRICES);

    let custom = Prices {
        deploy_base: 50 * CENT,
        deploy_per_byte: 50,
        prepare: 2 * CENT,
        public_key: 3 * CENT,
        run_base: 15 * CENT,
        run_included_instructions: 500_000_000,
        run_instruction_numerator: 50_000,
        run_instruction_denominator: 1_000_000,
        run_reservation: 2 * DOLLAR,
    };
    assert_eq!(teevm.set_prices(custom), Ok(custom));
    assert_eq!(teevm.prices(), custom);

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();
    assert_eq!(teevm.prices(), custom, "custom prices survive canister upgrades");

    let cat = wat::parse_str(CAT).unwrap();
    let before = teevm.credits(teevm.user).unwrap();
    let vk = deployed_vk(&teevm, &cat);
    let deploy_price = i128::from(custom.deploy(cat.len()));
    assert_eq!(teevm.credits(teevm.user), Some(before - deploy_price));
    teevm.prepare(&vk, &[37; 32]).unwrap();
    assert_eq!(
        teevm.credits(teevm.user),
        Some(before - deploy_price - i128::from(custom.prepare))
    );
    let req = teevm.sealed_request(&vk, &[38; 32], SECRET, SignatureScheme::Ed25519);
    let before_run = teevm.credits(teevm.user).unwrap();
    assert_eq!(teevm.run(req).unwrap().committed.as_slice(), SECRET);
    assert_eq!(
        before_run - teevm.credits(teevm.user).unwrap(),
        i128::from(custom.run_base)
    );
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
    let vk = deployed_vk(&teevm, &burn_guest(150_000_000, false));
    let request = teevm.sealed_request(&vk, &[44; 32], b"", SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user).unwrap();
    assert_eq!(teevm.run(request).unwrap().committed.as_slice(), b"");

    let count = recorded_run_instructions(&teevm);
    let paid = before - teevm.credits(teevm.user).unwrap();
    let price = i128::from(PRICES.run(count));
    assert_eq!(paid, price, "count {count}");
    assert!(count > PRICES.run_included_instructions, "{count}");
    assert_ne!(
        paid,
        cents(10) + i128::from(count - PRICES.run_included_instructions),
        "instructions above 0.4B are priced at 25,000 microcents per million, not one each"
    );
    assert!(price > cents(10) && price < run_cap());
}

#[test]
fn run_meters_guest_instructions_only_excluding_host_signing() {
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
    assert_eq!(no_sign_paid, cents(10));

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
    assert_eq!(ed25519_paid, cents(10));
    assert!(
        ed25519_count.abs_diff(no_sign_count) < 10_000,
        "Ed25519 host signing must not add to guest instruction count ({ed25519_count} vs {no_sign_count})"
    );

    let before_falcon = teevm.credits(teevm.user).unwrap();
    let falcon_response = teevm
        .run(make_request(SignatureScheme::Fn_Dsa_1024_V0_4_0, None))
        .unwrap();
    assert_eq!(falcon_response.committed.as_slice(), SECRET);
    let falcon_count = recorded_run_instructions(&teevm);
    let falcon_paid = before_falcon - teevm.credits(teevm.user).unwrap();
    assert_eq!(falcon_paid, cents(10));
    assert_eq!(
        falcon_count, ed25519_count,
        "Falcon-1024 host derivation and signing must not add to guest instruction count"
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

    let paid = before - teevm.credits(alice).unwrap();
    assert_eq!(
        paid,
        i128::from(PRICES.run_base),
        "decrypt failure charges the $0.10 base fee only, not host instructions ({paid})"
    );
    assert_eq!(
        teevm.credits(alice),
        Some(run_cap() - i128::from(PRICES.run_base)),
        "unused part of the reservation is refunded after decrypt failure"
    );
    teevm.assert_nothing_reserved(alice);

    let bob = principal(0x92);
    teevm.grant(alice, 100 * DOLLAR).unwrap();
    teevm.grant(bob, 100 * DOLLAR).unwrap();
    let alice_request = teevm.sealed_request_as(alice, &vk, &[0x91; 32], SECRET, SignatureScheme::Ed25519);
    let bob_before = teevm.credits(bob).unwrap();
    assert_eq!(teevm.run_as(bob, alice_request.clone()), Err(Error::DecryptionFailed));
    let bob_paid = bob_before - teevm.credits(bob).unwrap();
    assert_eq!(
        bob_paid,
        i128::from(PRICES.run_base),
        "a ciphertext sealed for another caller charges the $0.10 base fee and refunds the rest ({bob_paid})"
    );
    assert_eq!(teevm.run_as(alice, alice_request).unwrap().committed.as_slice(), SECRET);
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
    assert_eq!(
        signed_count, guest_count,
        "a hedged run meters guest instructions only, excluding raw_rand and signing ({signed_count} vs {guest_count})"
    );
}

fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn xz_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut options = XzOptions::with_preset(6);
    options.lzma_options.dict_size = u32::try_from(bytes.len())
        .unwrap_or(u32::MAX)
        .clamp(DICT_SIZE_MIN, options.lzma_options.dict_size);
    let mut encoder = XzWriter::new(Vec::new(), options).unwrap();
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn xz_stream_with_dict_prop(payload: &[u8], dict_size_prop: u8) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn push_vli(out: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            out.push((value as u8) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    assert!(!payload.is_empty() && payload.len() <= 65_536);
    let flags = [0x00, 0x01];
    let mut out = Vec::new();
    out.extend_from_slice(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
    out.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&flags).to_le_bytes());

    let block_header = [0x02, 0x00, 0x21, 0x01, dict_size_prop, 0x00, 0x00, 0x00];
    out.extend_from_slice(&block_header);
    out.extend_from_slice(&crc32(&block_header).to_le_bytes());

    let chunk_len = u16::try_from(payload.len() - 1).unwrap();
    out.push(0x01);
    out.extend_from_slice(&chunk_len.to_be_bytes());
    out.extend_from_slice(payload);
    out.push(0x00);

    let compressed_len = 3 + payload.len() + 1;
    let block_pad = (4 - (compressed_len % 4)) % 4;
    out.resize(out.len() + block_pad, 0);
    out.extend_from_slice(&crc32(payload).to_le_bytes());

    let unpadded_size = (12 + compressed_len + 4) as u64;
    let mut index = vec![0x00, 0x01];
    push_vli(&mut index, unpadded_size);
    push_vli(&mut index, payload.len() as u64);
    while !index.len().is_multiple_of(4) {
        index.push(0);
    }
    let index_crc = crc32(&index);
    index.extend_from_slice(&index_crc.to_le_bytes());
    let backward_size = u32::try_from((index.len() / 4) - 1).unwrap();
    out.extend_from_slice(&index);

    let mut footer_body = [0u8; 6];
    footer_body[..4].copy_from_slice(&backward_size.to_le_bytes());
    footer_body[4..].copy_from_slice(&flags);
    out.extend_from_slice(&crc32(&footer_body).to_le_bytes());
    out.extend_from_slice(&footer_body);
    out.extend_from_slice(b"YZ");
    out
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
    let gzipped_vk = module_hash(&gzipped);
    assert_eq!(vk, module_hash(&raw));
    assert_ne!(vk, gzipped_vk);

    let att_key = teevm.attestation_key().unwrap();
    let from_gzip_pk = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap();
    assert!(signing::verify_public_keys_attestation(
        &att_key,
        &vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &from_gzip_pk.keys,
        &from_gzip_pk.attestation,
    ));
    assert!(!signing::verify_public_keys_attestation(
        &att_key,
        &gzipped_vk,
        &SIGNING_NONCE,
        teevm.id.as_slice(),
        &from_gzip_pk.keys,
        &from_gzip_pk.attestation,
    ));
    assert_eq!(
        teevm.public_keys(&gzipped_vk, &[SignatureScheme::Ed25519]),
        Err(Error::ModuleNotFound)
    );

    let from_raw = teevm.deploy_as(alice, &raw).unwrap();
    assert_eq!(from_raw, from_gzip);
    assert_eq!(charged(), raw_price);
    let from_raw_pk = teevm.public_keys(&vk, &SignatureScheme::ALL).unwrap();
    assert_same_keys_fresh_attestation(&teevm, &vk, &SIGNING_NONCE, &from_gzip_pk, &from_raw_pk);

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

    teevm.grant(broke, 1).unwrap();
    assert_eq!(teevm.credits(broke), Some(1));
    assert_eq!(teevm.deploy_as(broke, &big_bomb), Err(uncovered()));
    assert_eq!(teevm.credits(broke), Some(1));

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

#[test]
fn deploy_xz_wasm_matches_raw_vk_price_and_execution() {
    let teevm = TeeVm::install();
    let alice = principal(0x77);
    let raw = sha256_guest();
    let gzipped = gzip_bytes(&raw);
    let xzed = xz_bytes(&raw);
    assert!(
        xzed.len() < gzipped.len(),
        "xz {} should be smaller than gzip {}",
        xzed.len(),
        gzipped.len()
    );
    let raw_price = i128::from(PRICES.deploy(raw.len()));
    let cat_raw = wat::parse_str(CAT).unwrap();
    let cat_xz = xz_bytes(&cat_raw);
    let cat_price = i128::from(PRICES.deploy(cat_raw.len()));
    teevm
        .grant(alice, u64::try_from(4 * raw_price + 2 * cat_price).unwrap())
        .unwrap();

    let mut balance = teevm.credits(alice).unwrap();
    let mut charged = || {
        let now = teevm.credits(alice).unwrap();
        std::mem::replace(&mut balance, now) - now
    };

    let from_xz = teevm.deploy_with_vk(alice, &xzed, &module_hash(&raw)).unwrap();
    assert_eq!(charged(), raw_price, "xz deploy charges per raw byte");
    let vk = vk_of(&from_xz);
    let xz_vk = module_hash(&xzed);
    assert_eq!(vk, module_hash(&raw));
    assert_ne!(vk, xz_vk);

    let from_raw = teevm.deploy_as(alice, &raw).unwrap();
    assert_eq!(from_raw, from_xz);
    assert_eq!(charged(), raw_price);

    let from_gzip = teevm.deploy_with_vk(alice, &gzipped, &module_hash(&raw)).unwrap();
    assert_eq!(from_gzip, from_xz);
    assert_eq!(charged(), raw_price);

    let mid = raw.len() / 2;
    let mut multi = xz_bytes(&raw[..mid]);
    multi.extend_from_slice(&xz_bytes(&raw[mid..]));
    assert_eq!(
        teevm.deploy_with_vk(alice, &multi, &module_hash(&raw)).unwrap(),
        from_xz
    );
    assert_eq!(charged(), raw_price);

    let expected_digest = Sha256::digest(SECRET);
    let run_response = teevm
        .prove_with_precommit(
            &vk,
            &[0x77; 32],
            SECRET,
            &SignatureScheme::ALL,
            Some(expected_digest.as_slice()),
        )
        .unwrap();
    assert_eq!(run_response.committed.as_slice(), expected_digest.as_slice());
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
    let cat_from_xz = teevm.deploy_with_vk(alice, &cat_xz, &module_hash(&cat_raw)).unwrap();
    assert_eq!(cat_from_xz, cat_from_raw);
    assert_eq!(charged(), cat_price);
}

#[test]
fn deploy_rejects_corrupt_truncated_trailing_oversized_and_high_dict_xz_cleanly() {
    let teevm = TeeVm::install();
    let alice = principal(0x78);
    let raw = sha256_guest();
    let valid = xz_bytes(&raw);
    let bad_wasm = b"not wasm";
    let base_fee = i128::from(PRICES.deploy_base);
    let bad_wasm_fee = i128::from(PRICES.deploy(bad_wasm.len()));

    let mut corrupt_body = valid.clone();
    corrupt_body[24] ^= 0xff;

    let mut corrupt_footer = valid.clone();
    let len = corrupt_footer.len();
    corrupt_footer[len - 12] ^= 0xff;

    let mut trailing_byte = valid.clone();
    trailing_byte.push(0xaa);

    let over_cap = xz_bytes(&vec![0u8; MAX_DECOMPRESSED_WASM_BYTES + 1]);
    let one_mib_zeros = xz_bytes(&vec![0u8; 1024 * 1024]);
    let mut big_bomb = Vec::new();
    for _ in 0..32 {
        big_bomb.extend_from_slice(&one_mib_zeros);
    }
    assert!(over_cap.len() < 64 * 1024);
    assert!(big_bomb.len() < 64 * 1024);

    let cat_raw = wat::parse_str(CAT).unwrap();
    let cases = [
        ("magic only", vec![0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]),
        ("truncated", valid[..valid.len() - 4].to_vec()),
        ("corrupt body", corrupt_body),
        ("corrupt footer", corrupt_footer),
        ("trailing byte", trailing_byte),
        ("over cap", over_cap),
        ("32 MiB bomb", big_bomb),
        ("empty xz", xz_bytes(b"")),
    ];
    let dict_cases = [
        (
            "16 MiB dict exceeds 16 MiB mem cap",
            xz_stream_with_dict_prop(&cat_raw, 24),
        ),
        ("32 MiB dict header", xz_stream_with_dict_prop(&cat_raw, 26)),
        ("64 MiB dict header", xz_stream_with_dict_prop(&cat_raw, 28)),
        ("4 GiB dict header", xz_stream_with_dict_prop(&cat_raw, 40)),
    ];
    let total_grant = base_fee * i128::try_from(cases.len() + dict_cases.len()).unwrap()
        + bad_wasm_fee
        + i128::from(PRICES.deploy(cat_raw.len()))
        + i128::from(PRICES.deploy(raw.len()));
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

    for (label, payload) in dict_cases {
        let result = teevm.deploy_as(alice, &payload);
        assert!(
            matches!(result, Err(Error::InvalidModule(ref msg)) if msg.contains("needed memory too big for mem_limit_kb")),
            "{label}: {result:?}"
        );
        assert_eq!(charged(), base_fee, "{label} keeps deploy_base charged");
    }

    let cat_12_mib_dict = xz_stream_with_dict_prop(&cat_raw, 23);
    let cat_deployed = teevm
        .deploy_with_vk(alice, &cat_12_mib_dict, &module_hash(&cat_raw))
        .unwrap();
    assert_eq!(vk_of(&cat_deployed), module_hash(&cat_raw));
    assert_eq!(charged(), i128::from(PRICES.deploy(cat_raw.len())));

    let xz_junk = xz_bytes(bad_wasm);
    assert!(matches!(teevm.deploy_as(alice, &xz_junk), Err(Error::InvalidModule(_))));
    assert_eq!(charged(), bad_wasm_fee);

    let deployed = teevm.deploy_with_vk(alice, &valid, &module_hash(&raw)).unwrap();
    assert_eq!(vk_of(&deployed), module_hash(&raw));
    assert_eq!(charged(), i128::from(PRICES.deploy(raw.len())));
    assert_eq!(teevm.credits(alice), Some(0));
}

fn realistic_6_mib_guest() -> Vec<u8> {
    let base = sha256_guest();
    let mut rng = ChaCha20Rng::from_seed([0x6b; 32]);

    let mut page_bank = Vec::with_capacity(40);
    for _ in 0..40 {
        let mut page = vec![0u8; 40_960];
        rng.fill_bytes(&mut page);
        page_bank.push(page);
    }

    let mut data_blob = Vec::with_capacity(4_600_000);
    for block in 0..112usize {
        let mut chunk = page_bank[block % page_bank.len()].clone();
        for pos in (0..chunk.len()).step_by(48) {
            chunk[pos] ^= (block as u8).wrapping_mul(31).wrapping_add((pos >> 8) as u8);
        }
        data_blob.extend_from_slice(&chunk);
    }

    let mut extra_funcs = Vec::new();
    let mem = wasm_encoder::MemArg {
        offset: 0,
        align: 2,
        target: wasm_encoder::MemArgTarget::Memory(0),
        ordering: None,
    };
    for idx in 0..320u32 {
        let mut func = wasm_encoder::Function::new([(4, wasm_encoder::ValType::I32)]);
        for step in 0..640u32 {
            let k = ((idx.wrapping_mul(2654435761) ^ step.wrapping_mul(2246822519)) & 0x3fff) as i32;
            func.instruction(&wasm_encoder::Instruction::LocalGet(step % 4));
            func.instruction(&wasm_encoder::Instruction::I32Const(k));
            func.instruction(&wasm_encoder::Instruction::I32Xor);
            if step.is_multiple_of(16) {
                func.instruction(&wasm_encoder::Instruction::I32Const(0));
                func.instruction(&wasm_encoder::Instruction::I32Load(mem));
                func.instruction(&wasm_encoder::Instruction::I32Add);
            }
            func.instruction(&wasm_encoder::Instruction::LocalSet((step + 1) % 4));
        }
        func.instruction(&wasm_encoder::Instruction::End);
        extra_funcs.push(func);
    }

    let mut types = wasm_encoder::TypeSection::new();
    let mut type_count = 0u32;
    let mut void_type_idx = None;
    let mut functions = wasm_encoder::FunctionSection::new();
    let mut code = wasm_encoder::CodeSection::new();
    let mut data = wasm_encoder::DataSection::new();
    let mut module = wasm_encoder::Module::new();
    let mut saw_data = false;

    for payload in wasmparser::Parser::new(0).parse_all(&base) {
        match payload.unwrap() {
            wasmparser::Payload::Version { .. } | wasmparser::Payload::End(_) => {}
            wasmparser::Payload::TypeSection(reader) => {
                for ty in reader.into_iter_err_on_gc_types() {
                    let ty = ty.unwrap();
                    let params: Vec<_> = ty
                        .params()
                        .iter()
                        .map(|v| match v {
                            wasmparser::ValType::I32 => wasm_encoder::ValType::I32,
                            wasmparser::ValType::I64 => wasm_encoder::ValType::I64,
                            wasmparser::ValType::F32 => wasm_encoder::ValType::F32,
                            wasmparser::ValType::F64 => wasm_encoder::ValType::F64,
                            other => panic!("unexpected val type {other:?}"),
                        })
                        .collect();
                    let results: Vec<_> = ty
                        .results()
                        .iter()
                        .map(|v| match v {
                            wasmparser::ValType::I32 => wasm_encoder::ValType::I32,
                            wasmparser::ValType::I64 => wasm_encoder::ValType::I64,
                            wasmparser::ValType::F32 => wasm_encoder::ValType::F32,
                            wasmparser::ValType::F64 => wasm_encoder::ValType::F64,
                            other => panic!("unexpected val type {other:?}"),
                        })
                        .collect();
                    if params.is_empty() && results.is_empty() {
                        void_type_idx = Some(type_count);
                    }
                    types.ty().function(params, results);
                    type_count += 1;
                }
                if void_type_idx.is_none() {
                    void_type_idx = Some(type_count);
                    types.ty().function([], []);
                }
                module.section(&types);
            }
            wasmparser::Payload::FunctionSection(reader) => {
                for func_ty in reader {
                    functions.function(func_ty.unwrap());
                }
                let void_ty = void_type_idx.unwrap();
                for _ in &extra_funcs {
                    functions.function(void_ty);
                }
                module.section(&functions);
            }
            wasmparser::Payload::CodeSectionStart { .. } => {}
            wasmparser::Payload::CodeSectionEntry(body) => {
                code.raw(body.as_bytes());
            }
            wasmparser::Payload::DataSection(reader) => {
                for func in &extra_funcs {
                    code.function(func);
                }
                module.section(&code);
                saw_data = true;
                for seg in reader {
                    let seg = seg.unwrap();
                    match seg.kind {
                        wasmparser::DataKind::Active {
                            memory_index,
                            offset_expr,
                        } => {
                            let mut op_reader = offset_expr.get_operators_reader();
                            let offset = match op_reader.read().unwrap() {
                                wasmparser::Operator::I32Const { value } => value,
                                other => panic!("unexpected offset op {other:?}"),
                            };
                            data.active(
                                memory_index,
                                &wasm_encoder::ConstExpr::i32_const(offset),
                                seg.data.iter().copied(),
                            );
                        }
                        wasmparser::DataKind::Passive => {
                            data.passive(seg.data.iter().copied());
                        }
                    }
                }
                data.passive(data_blob.iter().copied());
                module.section(&data);
            }
            other => {
                if let Some((id, range)) = other.as_section() {
                    module.section(&wasm_encoder::RawSection {
                        id,
                        data: &base[range.start as usize..range.end as usize],
                    });
                }
            }
        }
    }
    assert!(saw_data);
    module.finish()
}

#[test]
fn deploy_and_run_realistic_6_mib_xz_wasm_fits_instruction_budget() {
    let teevm = TeeVm::install();
    let alice = principal(0x79);
    let ingress_arg_limit = 2 * 1024 * 1024 - 4 * 1024;
    let raw = realistic_6_mib_guest();
    let mut gz_best = GzEncoder::new(Vec::new(), Compression::best());
    gz_best.write_all(&raw).unwrap();
    let gzipped = gz_best.finish().unwrap();
    let xzed = xz_bytes(&raw);

    eprintln!(
        "realistic guest: raw={} ({:.2} MiB), gzip-9={} ({:.2} MiB), xz-6={} ({:.2} MiB)",
        raw.len(),
        raw.len() as f64 / 1_048_576.0,
        gzipped.len(),
        gzipped.len() as f64 / 1_048_576.0,
        xzed.len(),
        xzed.len() as f64 / 1_048_576.0,
    );
    assert!(raw.len() >= 5_800_000 && raw.len() <= MAX_DECOMPRESSED_WASM_BYTES);
    assert!(
        gzipped.len() > ingress_arg_limit,
        "gzip-9 {} should exceed 2 MiB ingress budget",
        gzipped.len()
    );
    assert!(
        xzed.len() < ingress_arg_limit,
        "xz-6 {} must fit under 2 MiB ingress budget",
        xzed.len()
    );

    let raw_price = PRICES.deploy(raw.len());
    teevm.grant(alice, raw_price).unwrap();

    let deployed = teevm.deploy_with_vk(alice, &xzed, &module_hash(&raw)).unwrap();
    let decode_instructions = recorded_instructions(&teevm, "deploy decode");
    let prepare_instructions = recorded_instructions(&teevm, "deploy prepare");
    eprintln!(
        "PocketIC 6 MiB xz deploy: decode_instructions={} ({:.2}% of 40B), prepare_instructions={} ({:.2}% of 40B)",
        decode_instructions,
        decode_instructions as f64 / 40_000_000_000.0 * 100.0,
        prepare_instructions,
        prepare_instructions as f64 / 40_000_000_000.0 * 100.0,
    );
    assert!(decode_instructions < 40_000_000_000);
    assert!(prepare_instructions < 40_000_000_000);
    assert_eq!(teevm.credits(alice), Some(0));
    let vk = vk_of(&deployed);
    assert_eq!(vk, module_hash(&raw));

    let expected_digest = Sha256::digest(SECRET);
    let run_response = teevm
        .prove_with_precommit(
            &vk,
            &[0x79; 32],
            SECRET,
            &SignatureScheme::ALL,
            Some(expected_digest.as_slice()),
        )
        .unwrap();
    assert_eq!(run_response.committed.as_slice(), expected_digest.as_slice());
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
fn a_rejected_create_releases_the_full_deploy_fee_for_raw_and_gzip() {
    // Enough to install teeVM and derive the signing seed, not to attach the opening deposit.
    let teevm = TeeVm::install_with_cycle_budget(500_000_000_000);
    let credits = teevm.credits(teevm.user).unwrap();

    let raw = print_guest("raw");
    let raw_result = teevm.deploy(&raw);
    assert!(
        matches!(raw_result, Err(Error::BillingFailed(ref reason)) if reason.contains("create_canister")),
        "{raw_result:?}"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(credits),
        "platform-side create_canister failure refunds the full deploy_base + byte_fee"
    );
    teevm.assert_nothing_reserved(teevm.user);

    let gzip_raw = print_guest("gzip");
    let gzip_result = teevm.deploy_with_vk(teevm.user, &gzip_bytes(&gzip_raw), &module_hash(&gzip_raw));
    assert!(
        matches!(gzip_result, Err(Error::BillingFailed(ref reason)) if reason.contains("create_canister")),
        "{gzip_result:?}"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(credits),
        "gzip platform-side create_canister failure refunds the full deploy_base + byte_fee"
    );
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn a_failed_reinstall_refunds_the_full_deploy_fee() {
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
        Some(credits),
        "platform-side reinstall failure refunds the full deploy_base + byte_fee"
    );
    teevm.assert_nothing_reserved(teevm.user);
    match module_metadata(&teevm, &vk) {
        Ok(ModuleMetadata::Updatable { version, .. }) => assert_eq!(version, 1),
        other => panic!("the failed reinstall changed the stored module: {other:?}"),
    }
}

#[test]
fn repeated_traps_replenish_the_program_canister() {
    let teevm = TeeVm::install();
    let trap = burn_guest(350_000_000, true);
    let vk = deployed_vk(&teevm, &trap);
    let id = *program_canister_ids(&teevm).last().expect("program canister");
    let before = teevm.pic.cycle_balance(id);
    for i in 0..3u8 {
        let request = teevm.sealed_request(&vk, &[0x21 + i; 32], b"x", SignatureScheme::Ed25519);
        let result = teevm.run(request);
        assert!(
            matches!(result, Err(Error::GuestFailed(ref reason)) if reason.contains("trap")),
            "{result:?}"
        );
    }
    let after = teevm.pic.cycle_balance(id);
    assert!(
        after >= before,
        "repeated traps replenish spent cycles so they cannot drain the program canister ({before} -> {after})"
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

    assert_eq!(
        teevm.prices(),
        PRICES,
        "upgrading from c320f92 adopts the new default prices without migration"
    );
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

fn large_incompressible_guest(text: &str, payload_len: usize, seed: u8) -> Vec<u8> {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let mut noise = vec![0u8; payload_len];
    rng.fill_bytes(&mut noise);

    let base = print_guest(text);
    let mut module = wasm_encoder::Module::new();
    let mut saw_data = false;
    for payload in wasmparser::Parser::new(0).parse_all(&base) {
        match payload.unwrap() {
            wasmparser::Payload::DataSection(reader) => {
                saw_data = true;
                let mut data = wasm_encoder::DataSection::new();
                for seg in reader {
                    let seg = seg.unwrap();
                    match seg.kind {
                        wasmparser::DataKind::Active {
                            memory_index,
                            offset_expr,
                        } => {
                            let mut reader = offset_expr.get_operators_reader();
                            let op = reader.read().unwrap();
                            let offset = match op {
                                wasmparser::Operator::I32Const { value } => value,
                                other => panic!("unexpected offset op {other:?}"),
                            };
                            data.active(
                                memory_index,
                                &wasm_encoder::ConstExpr::i32_const(offset),
                                seg.data.iter().copied(),
                            );
                        }
                        wasmparser::DataKind::Passive => {
                            data.passive(seg.data.iter().copied());
                        }
                    }
                }
                data.passive(noise.iter().copied());
                module.section(&data);
            }
            wasmparser::Payload::Version { .. } | wasmparser::Payload::End(_) => {}
            other => {
                if let Some((id, range)) = other.as_section() {
                    module.section(&wasm_encoder::RawSection {
                        id,
                        data: &base[range.start as usize..range.end as usize],
                    });
                }
            }
        }
    }
    assert!(saw_data);
    module.finish()
}

fn large_raw_ic_wasm(payload_len: usize) -> Vec<u8> {
    let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
    let mut noise = vec![0u8; payload_len];
    rng.fill_bytes(&mut noise);

    let mut module = wasm_encoder::Module::new();
    let mut mems = wasm_encoder::MemorySection::new();
    mems.memory(wasm_encoder::MemoryType {
        minimum: 1,
        maximum: None,
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut data = wasm_encoder::DataSection::new();
    data.passive(noise);
    module.section(&data);
    module.finish()
}

fn management_forwarder_wasm() -> Vec<u8> {
    wat::parse_str(
        r#"(module
            (import "ic0" "msg_arg_data_size" (func $arg_size (result i32)))
            (import "ic0" "msg_arg_data_copy" (func $arg_copy (param i32 i32 i32)))
            (import "ic0" "msg_reject_msg_size" (func $rej_size (result i32)))
            (import "ic0" "msg_reject_msg_copy" (func $rej_copy (param i32 i32 i32)))
            (import "ic0" "call_new" (func $call_new (param i32 i32 i32 i32 i32 i32 i32 i32)))
            (import "ic0" "call_data_append" (func $call_data_append (param i32 i32)))
            (import "ic0" "call_perform" (func $call_perform (result i32)))
            (import "ic0" "msg_reply_data_append" (func $reply_append (param i32 i32)))
            (import "ic0" "msg_reply" (func $reply))
            (import "ic0" "trap" (func $trap (param i32 i32)))
            (memory (export "memory") 40)
            (data (i32.const 0) "upload_chunk")
            (data (i32.const 32) "clear_chunk_store")
            (data (i32.const 64) "install_chunked_code")
            (data (i32.const 96) "failed")
            (func $on_reply (param i32)
                (local $sz i32)
                (local.set $sz (call $arg_size))
                (call $arg_copy (i32.const 256) (i32.const 0) (local.get $sz))
                (call $reply_append (i32.const 256) (local.get $sz))
                (call $reply))
            (func $on_reject (param i32)
                (local $sz i32)
                (local.set $sz (call $rej_size))
                (call $rej_copy (i32.const 256) (i32.const 0) (local.get $sz))
                (call $trap (i32.const 256) (local.get $sz)))
            (table 2 funcref)
            (elem (i32.const 0) $on_reply $on_reject)
            (func $forward (param $mptr i32) (param $mlen i32)
                (local $sz i32)
                (local.set $sz (call $arg_size))
                (call $arg_copy (i32.const 256) (i32.const 0) (local.get $sz))
                (call $call_new (i32.const 0) (i32.const 0) (local.get $mptr) (local.get $mlen) (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 0))
                (call $call_data_append (i32.const 256) (local.get $sz))
                (if (call $call_perform) (then (call $trap (i32.const 96) (i32.const 6)))))
            (func (export "canister_update fwd_upload") (call $forward (i32.const 0) (i32.const 12)))
            (func (export "canister_update fwd_clear") (call $forward (i32.const 32) (i32.const 17)))
            (func (export "canister_update fwd_install") (call $forward (i32.const 64) (i32.const 20)))
        )"#,
    )
    .unwrap()
}

#[derive(CandidType)]
struct InstallChunkedCodeCompleteArgs {
    mode: ManagementInstallMode,
    target_canister: Principal,
    store_canister: Option<Principal>,
    chunk_hashes_list: Vec<ChunkHash>,
    wasm_module_hash: Vec<u8>,
    arg: Vec<u8>,
    sender_canister_version: Option<u64>,
}

#[test]
fn chunked_deploy_and_reinstall_above_single_message_succeed_and_clear_chunks() {
    let teevm = TeeVm::install();
    let developer = signer(SignatureScheme::Ed25519, 0x61);
    let vk = program::updatable_vk(developer.scheme, &developer.public_key);

    let first_raw = large_incompressible_guest("chunked-v1", 2_075_000, 0x41);
    let first_gz = gzip_bytes(&first_raw);
    assert!(first_gz.len() > 1_500_000, "first_gz={}", first_gz.len());
    assert!(first_gz.len() < 2 * 1024 * 1024, "first_gz={}", first_gz.len());
    let first_hash = module_hash(&first_raw);
    let first_sig = developer_signature(&developer, 1, &first_hash, None);
    let first_req = signed_request(&developer, &vk, &first_gz, 1, None, first_sig);
    let deployed = update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (first_req,))
        .unwrap()
        .0
        .unwrap();
    assert_eq!(vk_of(&deployed), vk);

    let id = *program_canister_ids(&teevm).last().expect("program canister");
    assert!(
        teevm.pic.stored_chunks(id, Some(teevm.id)).unwrap().is_empty(),
        "chunk store should be cleared after chunked create"
    );
    let status = teevm.pic.canister_status(id, Some(teevm.id)).unwrap();
    let daily = nat_u128(&status.idle_cycles_burned_per_day);
    let freeze = daily.saturating_mul(60).div_ceil(86_400);
    assert!(nat_u128(&status.cycles) >= daily.saturating_mul(92).saturating_add(freeze));
    assert_eq!(
        teevm
            .prove(&vk, &[1; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"chunked-v1"
    );

    let second_raw = large_incompressible_guest("chunked-v2", 1_650_000, 0x42);
    let second_gz = gzip_bytes(&second_raw);
    assert!(second_gz.len() > 1_500_000, "second_gz={}", second_gz.len());
    let second_hash = module_hash(&second_raw);
    let second_sig = developer_signature(&developer, 2, &second_hash, Some(&first_hash));
    let second_req = signed_request(&developer, &vk, &second_gz, 2, Some(&first_hash), second_sig);
    let updated = update_candid_as::<_, (DeployResult,)>(&teevm.pic, teevm.id, teevm.user, "deploy", (second_req,))
        .unwrap()
        .0
        .unwrap();
    assert_eq!(vk_of(&updated), vk);

    assert_eq!(
        *program_canister_ids(&teevm).last().expect("program canister"),
        id,
        "chunked reinstall keeps the same program canister"
    );
    assert!(
        teevm.pic.stored_chunks(id, Some(teevm.id)).unwrap().is_empty(),
        "chunk store should be cleared after chunked reinstall"
    );
    assert_eq!(
        teevm
            .prove(&vk, &[2; 32], b"", SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        b"chunked-v2"
    );
}

#[test]
fn seven_node_chunked_install_budget_covers_upload_chunk_fees_in_pocket_ic() {
    let pic = PocketIcBuilder::new().with_application_subnet().build();
    let controller = principal(0xC0);
    let fwd = pic.create_canister_with_settings(Some(controller), None);
    pic.add_cycles(fwd, 50_000_000_000_000);
    pic.install_canister(fwd, management_forwarder_wasm(), vec![], Some(controller));

    let raw = large_raw_ic_wasm(2_150_000);
    let gz = gzip_bytes(&raw);
    let chunk_count = gz.len().div_ceil(1024 * 1024) as u128;
    assert_eq!(chunk_count, 3);

    let mem_base = raw.len() as u128 + 65_536 + 3 * 1024 * 1024;
    let chunk_mem = chunk_count * (1024 * 1024);
    let idle_sec = |mem: u128| 10_000u128 + (317_500u128 * mem).div_ceil(1024 * 1024 * 1024);
    let old_reserve = idle_sec(mem_base) * 60;
    let old_deposit = 300_005_000_000u128 + old_reserve + old_reserve / 8;

    let new_reserve = idle_sec(mem_base + chunk_mem) * 60;
    let new_deposit = 300_005_000_000u128 + new_reserve + new_reserve / 8 + chunk_count * 200_000_000;

    let run_chunked_install = |initial_cycles: u128| -> (Principal, Result<Vec<u8>, RejectResponse>) {
        let cid = pic
            .create_canister_with_params(
                Some(controller),
                pocket_ic::CreateCanisterParams {
                    settings: Some(CanisterSettings {
                        controllers: Some(vec![controller, fwd]),
                        freezing_threshold: Some(Nat::from(60u64)),
                        ..CanisterSettings::default()
                    }),
                    cycles: Some(initial_cycles),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut hashes = Vec::new();
        let mut balance = pic.cycle_balance(cid);
        for chunk in gz.chunks(1024 * 1024) {
            let arg = encode_one(UploadChunkArgs {
                canister_id: cid,
                chunk: chunk.to_vec(),
            })
            .unwrap();
            let reply = pic.update_call(fwd, controller, "fwd_upload", arg).unwrap();
            let uploaded: UploadChunkResult = decode_one(&reply).unwrap();
            hashes.push(ChunkHash { hash: uploaded.hash });
            let after = pic.cycle_balance(cid);
            assert_eq!(balance - after, 200_000_000);
            balance = after;
        }
        let install_arg = encode_one(InstallChunkedCodeCompleteArgs {
            mode: ManagementInstallMode::Install,
            target_canister: cid,
            store_canister: None,
            chunk_hashes_list: hashes,
            wasm_module_hash: Sha256::digest(&gz).to_vec(),
            arg: vec![],
            sender_canister_version: None,
        })
        .unwrap();
        let res = pic.update_call(fwd, controller, "fwd_install", install_arg);
        (cid, res)
    };

    let (_, old_res) = run_chunked_install(old_deposit);
    let err = old_res.expect_err("deposit without upload_chunk fees must fail install_chunked_code");
    assert!(
        err.reject_message.contains("out of cycles"),
        "unexpected reject: {err:?}"
    );

    let (ok_id, new_res) = run_chunked_install(new_deposit);
    new_res.expect("deposit accounting for upload_chunk fees must succeed");

    let mem_before_clear = nat_u128(&pic.canister_status(ok_id, Some(controller)).unwrap().memory_size);
    let cycles_before_clear = pic.cycle_balance(ok_id);
    let clear_arg = encode_one(ClearChunkStoreArgs { canister_id: ok_id }).unwrap();
    pic.update_call(fwd, controller, "fwd_clear", clear_arg).unwrap();
    assert_eq!(pic.cycle_balance(ok_id), cycles_before_clear);
    let mem_after_clear = nat_u128(&pic.canister_status(ok_id, Some(controller)).unwrap().memory_size);
    assert_eq!(mem_before_clear - mem_after_clear, chunk_mem);
}

#[test]
fn outlined_heavy_guest_installs_and_over_complex_guest_fails_before_create() {
    let build_single_func_guest = |func: Function| {
        let mut types = TypeSection::new();
        types.ty().function([], []);
        let mut functions = FunctionSection::new();
        functions.function(0);
        let mut memories = MemorySection::new();
        memories.memory(MemoryType {
            minimum: 1,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("_start", ExportKind::Func, 0);
        let mut code = CodeSection::new();
        code.function(&func);
        let mut module = Module::new();
        module.section(&types);
        module.section(&functions);
        module.section(&memories);
        module.section(&exports);
        module.section(&code);
        module.finish()
    };

    let mem = |offset: u64| MemArg {
        offset,
        align: 0,
        target: wasm_encoder::MemArgTarget::Memory(0),
        ordering: None,
    };
    let mut heavy = Function::new([]);
    for i in 0..4_386u32 {
        let offset = u64::from((i % 16) + 1);
        if i % 2 == 0 {
            heavy.instruction(&Instruction::I32Const(0));
            heavy.instruction(&Instruction::I32Load(mem(offset)));
            heavy.instruction(&Instruction::Drop);
        } else {
            heavy.instruction(&Instruction::I32Const(0));
            heavy.instruction(&Instruction::I32Const(i as i32));
            heavy.instruction(&Instruction::I32Store(mem(offset)));
        }
    }
    heavy.instruction(&Instruction::End);
    let heavy_wasm = build_single_func_guest(heavy);

    let target = 1_000_001u64;
    let pairs = (target - 1) / 51;
    let nops = (target - 1) % 51;
    let mut over_complex = Function::new([]);
    for _ in 0..pairs {
        over_complex.instruction(&Instruction::Block(BlockType::Empty));
        over_complex.instruction(&Instruction::End);
    }
    for _ in 0..nops {
        over_complex.instruction(&Instruction::Nop);
    }
    over_complex.instruction(&Instruction::End);
    let over_complex_wasm = build_single_func_guest(over_complex);

    let teevm = TeeVm::install();

    let before_canisters = program_canister_ids(&teevm);
    let err = teevm
        .deploy(&over_complex_wasm)
        .expect_err("over-complex guest must be rejected before canister creation");
    match err {
        Error::InvalidModule(msg) => {
            assert!(msg.contains("function 14"), "{msg}");
            assert!(msg.contains("1000001"), "{msg}");
            assert!(msg.contains("1000000"), "{msg}");
        }
        other => panic!("expected Error::InvalidModule, got {other:?}"),
    }
    assert_eq!(
        program_canister_ids(&teevm),
        before_canisters,
        "over-complex rejection must not create a program canister"
    );

    let vk = deployed_vk(&teevm, &heavy_wasm);
    assert_eq!(program_canister_ids(&teevm).len(), before_canisters.len() + 1);
    let run = teevm.prove(&vk, &[7; 32], b"", SignatureScheme::Ed25519).unwrap();
    assert!(run.committed.is_empty());
}

#[test]
fn oob_active_element_is_rejected_before_canister_creation_and_billed() {
    let oob_elem = wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (table 1 funcref)
            (func $f)
            (func (export "_start"))
            (elem (i32.const 1) $f))"#,
    )
    .unwrap();

    let teevm = TeeVm::install();
    let before_canisters = program_canister_ids(&teevm);
    let before_credits = teevm.credits(teevm.user).unwrap();

    let err = teevm
        .deploy(&oob_elem)
        .expect_err("out-of-bounds active element must fail deploy");
    assert!(
        matches!(err, Error::InvalidModule(ref msg) if msg.contains("active element")),
        "expected Error::InvalidModule for active element bounds, got {err:?}"
    );
    assert_eq!(
        program_canister_ids(&teevm),
        before_canisters,
        "rejected module must not create or delete a program canister"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(before_credits - i128::from(PRICES.deploy(oob_elem.len()))),
        "caller-caused invalid module must be billed, not refunded"
    );
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn ic_wasm_limit_bypasses_are_rejected_before_canister_creation_and_billed() {
    let build_single_func = |func: Function, extra_global: Option<wasm_encoder::ValType>| {
        let mut types = TypeSection::new();
        types.ty().function([], []);
        let mut functions = FunctionSection::new();
        functions.function(0);
        let mut memories = MemorySection::new();
        memories.memory(MemoryType {
            minimum: 1,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("_start", ExportKind::Func, 0);
        let mut code = CodeSection::new();
        code.function(&func);
        let mut module = Module::new();
        module.section(&types);
        module.section(&functions);
        module.section(&memories);
        if let Some(vt) = extra_global {
            let mut globals = wasm_encoder::GlobalSection::new();
            globals.global(
                wasm_encoder::GlobalType {
                    val_type: vt,
                    mutable: false,
                    shared: false,
                },
                &wasm_encoder::ConstExpr::ref_null(wasm_encoder::HeapType::FUNC),
            );
            module.section(&globals);
        }
        module.section(&exports);
        module.section(&code);
        module.finish()
    };

    // 1. 10,001 i32 locals (exceeds IC MAX_WASM_FUNCTION_NUM_LOCALS = 10,000).
    let mut too_many_locals_fn = Function::new([(10_001, wasm_encoder::ValType::I32)]);
    too_many_locals_fn.instruction(&Instruction::End);
    let too_many_locals = build_single_func(too_many_locals_fn, None);

    // 2. 1,000,001 instructions (1,000,000 `nop`s + `end`, exceeds IC WASM_FUNCTION_SIZE_LIMIT = 1,000,000).
    let mut too_many_insns_fn = Function::new([]);
    for _ in 0..1_000_000 {
        too_many_insns_fn.instruction(&Instruction::Nop);
    }
    too_many_insns_fn.instruction(&Instruction::End);
    let too_many_insns = build_single_func(too_many_insns_fn, None);

    // 3. Reference-type global (rejected by IC validate_global_section).
    let mut ref_global_fn = Function::new([]);
    ref_global_fn.instruction(&Instruction::End);
    let ref_global = build_single_func(ref_global_fn, Some(wasm_encoder::ValType::FUNCREF));

    // 4. Valid wide-encoding function: 400,000 `i64.const 128; drop` pairs (~800,001 instructions,
    // > 1,000,000 encoded bytes) must be accepted rather than falsely rejected by a byte-length cap.
    let mut wide_valid_fn = Function::new([]);
    for _ in 0..400_000 {
        wide_valid_fn.instruction(&Instruction::I64Const(128));
        wide_valid_fn.instruction(&Instruction::Drop);
    }
    wide_valid_fn.instruction(&Instruction::End);
    let wide_valid = build_single_func(wide_valid_fn, None);
    assert!(
        wide_valid.len() > 1_000_000,
        "wide valid guest should exceed 1,000,000 encoded bytes, got {}",
        wide_valid.len()
    );

    let teevm = TeeVm::install();
    teevm.grant(teevm.user, PRICES.deploy(wide_valid.len()) * 2).unwrap();
    for (name, wasm, needle) in [
        ("10,001 locals", too_many_locals, "10000"),
        ("1,000,001 instructions", too_many_insns, "instructions"),
        ("funcref global", ref_global, "global"),
    ] {
        let before_canisters = program_canister_ids(&teevm);
        let before_credits = teevm.credits(teevm.user).unwrap();
        let err = teevm.deploy(&wasm).expect_err(&format!("{name} must fail deploy"));
        assert!(
            matches!(err, Error::InvalidModule(ref msg) if msg.contains(needle)),
            "{name}: expected Error::InvalidModule containing `{needle}`, got {err:?}"
        );
        assert_eq!(
            program_canister_ids(&teevm),
            before_canisters,
            "{name}: must not create a program canister"
        );
        assert_eq!(
            teevm.credits(teevm.user),
            Some(before_credits - i128::from(PRICES.deploy(wasm.len()))),
            "{name}: caller must be billed, not refunded"
        );
        teevm.assert_nothing_reserved(teevm.user);
    }

    let before_credits = teevm.credits(teevm.user).unwrap();
    teevm
        .deploy(&wide_valid)
        .expect("800,001-instruction function with >1,000,000 encoded bytes must deploy");
    assert_eq!(
        teevm.credits(teevm.user),
        Some(before_credits - i128::from(PRICES.deploy(wide_valid.len()))),
        "valid wide-encoding deploy must be billed normally"
    );
    teevm.assert_nothing_reserved(teevm.user);
}

#[test]
fn concurrent_replacement_funding_does_not_hide_trapped_run_instructions() {
    let teevm = TeeVm::install();
    let developer = signer(SignatureScheme::Ed25519, 0x77);
    let runner = principal(0x78);
    teevm.grant(runner, 10 * reservation()).unwrap();

    // Burns ~2B guest instructions then traps (~$0.50, well above the $0.10 run_base floor).
    let trap_v1 = burn_guest(400_000_000, true);
    let vk = vk_of(&deploy_signed(&teevm, &developer, &trap_v1, 1).unwrap());

    // Baseline cost of running trap_v1 with no concurrent replacement.
    let baseline_before = teevm.credits(runner).unwrap();
    let baseline_req = teevm.sealed_request_as(runner, &vk, &[0x90; 32], b"", SignatureScheme::Ed25519);
    let baseline_res = teevm.run_as(runner, baseline_req);
    assert!(
        matches!(baseline_res, Err(Error::GuestFailed(ref msg)) if msg.contains("trap")),
        "{baseline_res:?}"
    );
    let baseline_cost = baseline_before - teevm.credits(runner).unwrap();
    assert!(
        baseline_cost > i128::from(PRICES.run_base) + cents(20),
        "baseline trap must burn well above run_base, got {baseline_cost}"
    );

    // Advance time so idle burn drops the program canister below `pre_install_balance`
    // (still well above `one_run_cycles`), forcing `fund_for_install` to deposit cycles
    // during replacement. Interleave `run` and replacement `deploy` at staggered tick
    // offsets so a deposit lands between `run`'s `before` and `after` balance reads
    // unless replacements hold `guard_canister`.
    let mut prev_hash = module_hash(&trap_v1);
    for (idx, run_delay_ticks) in [0usize, 1, 2, 3, 4].into_iter().enumerate() {
        // Burn ~140B idle cycles on the program canister so `fund_for_install` always deposits
        // well above the trapped run's cycle cost while keeping the canister well funded for `run`.
        teevm.pic.advance_time(Duration::from_secs(45 * 24 * 60 * 60));
        teevm.pic.tick();
        teevm.pic.add_cycles(teevm.id, 10_000_000_000_000);
        let version = (idx as u32) + 2;
        let replacement = wat::parse_str(format!(
            r#"(module
                (memory (export "memory") 512)
                (func (export "_start") (local $n i32)
                    (local.set $n (i32.const 400000000))
                    (loop $l (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
                    (drop (i32.const {version}))
                    unreachable))"#
        ))
        .unwrap();
        let next_hash = module_hash(&replacement);
        let signature = developer_signature(&developer, version, &next_hash, Some(&prev_hash));
        let deploy_req = signed_request(&developer, &vk, &replacement, version, Some(&prev_hash), signature);
        let run_req = teevm.sealed_request_as(runner, &vk, &[0x91 + idx as u8; 32], b"", SignatureScheme::Ed25519);

        let before = teevm.credits(runner).unwrap();
        let deploy_id = teevm
            .pic
            .submit_call(teevm.id, teevm.user, "deploy", encode_one(deploy_req).unwrap())
            .unwrap();
        for _ in 0..run_delay_ticks {
            teevm.pic.tick();
        }
        let run_id = teevm
            .pic
            .submit_call(teevm.id, runner, "run", encode_one(run_req).unwrap())
            .unwrap();

        let deploy_raw = teevm.pic.await_call(deploy_id).unwrap();
        let run_raw = teevm.pic.await_call(run_id).unwrap();
        let deploy_res: DeployResult = decode_one(&deploy_raw).unwrap();
        let run_res: RunResult = decode_one(&run_raw).unwrap();
        deploy_res.expect("replacement deploy must succeed");
        assert!(
            matches!(run_res, Err(Error::GuestFailed(ref msg)) if msg.contains("trap")),
            "trapped run must still report trap, got {run_res:?}"
        );
        let charged = before - teevm.credits(runner).unwrap();
        assert!(
            charged >= baseline_cost - cents(5),
            "offset {idx}: concurrent replacement hid trapped-run cycles (charged {charged}, baseline {baseline_cost})"
        );
        teevm.assert_nothing_reserved(runner);
        prev_hash = next_hash;
    }
}
