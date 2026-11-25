//! End-to-end tests of the canister on PocketIC, with a real vetKD test key.
//!
//! They need the canister and guest builds; `scripts/test.sh` builds both and runs everything.

use std::{cell::Cell, path::PathBuf, time::Duration};

use candid::{CandidType, Deserialize, Principal, encode_one, utils::ArgumentEncoder};
use pocket_ic::{PocketIc, PocketIcBuilder, RejectResponse, query_candid, update_candid, update_candid_as};
use rand_chacha_09::{ChaCha20Rng, rand_core::SeedableRng};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use teevm::{
    api::{
        DeployRequest, DeployResponse, DeployResult, Error, ExtendStorageRequest, ExtendStorageResult, InitArgs,
        ModuleState, ModuleStatus, ModuleStatusResult, Operation, Payment, PaymentStatusResult, PrepareRequest,
        PrepareResponse, PrepareResult, PublicKeyRequest, PublicKeyResult, RunRequest, RunResponse, RunResult,
        SignatureAlgorithm,
    },
    billing::{self, DAY_NS, MAX_MEGA_FUEL},
    envelope, module_hash, signing,
};

const KEY_NAME: &str = "test_key_1";
const SECRET: &[u8] = b"correct horse battery staple";
/// What an update call pays per instruction on PocketIC's application subnet. Each call also pays
/// about 7 million cycles of fixed fees, which the instruction estimates include.
const CYCLES_PER_INSTRUCTION: u128 = 1;

fn gateway() -> Principal {
    Principal::self_authenticating(b"teevm test gateway")
}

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

/// The canister from before signing keys were created at deploy (`4b260aa`).
fn legacy_canister_wasm() -> Vec<u8> {
    artifact("TEEVM_LEGACY_WASM", "wasm32-unknown-unknown/release/teevm-legacy.wasm")
}

/// Reads a preimage on stdin and prints its SHA-256.
fn sha256_guest() -> Vec<u8> {
    artifact("SHA256_PREIMAGE_WASM", "wasm32-wasip1/release/sha256-preimage.wasm")
}
fn init_args() -> InitArgs {
    InitArgs {
        vetkd_key_name: KEY_NAME.to_string(),
        gateways: Some(vec![gateway()]),
    }
}

fn bytes(slice: &[u8]) -> ByteBuf {
    ByteBuf::from(slice.to_vec())
}

struct TeeVm {
    pic: PocketIc,
    id: Principal,
    payments: Cell<u64>,
}

impl TeeVm {
    fn install() -> Self {
        let teevm = Self::install_wasm(canister_wasm());
        teevm.wait_until_ready();
        teevm
    }

    fn install_wasm(wasm: Vec<u8>) -> Self {
        let pic = PocketIcBuilder::new()
            .with_test_threshold_keys_subnet()
            .with_application_subnet()
            .build();
        let id = pic.create_canister();
        pic.add_cycles(id, 100_000_000_000_000);
        pic.install_canister(id, wasm, encode_one(init_args()).unwrap(), None);
        Self {
            pic,
            id,
            payments: Cell::new(0),
        }
    }

    /// The decryption key is fetched by a timer after install and upgrade.
    fn wait_until_ready(&self) {
        for _ in 0..100 {
            match self.prepare(&[0; 32], &[0; 32]) {
                Err(Error::NotReady) => self.pic.tick(),
                _ => return,
            }
        }
        panic!("the decryption key never arrived");
    }

    fn upgrade(&self, args: Vec<u8>) -> Result<(), RejectResponse> {
        self.pic.upgrade_canister(self.id, canister_wasm(), args, None)?;
        self.wait_until_ready();
        Ok(())
    }

    fn wait_for_signing_keys(&self, vk: &[u8; 32]) {
        for _ in 0..400 {
            let mut waiting = false;
            for algorithm in SignatureAlgorithm::ALL {
                match self.public_key(vk, algorithm) {
                    Ok(_) => {}
                    Err(Error::NotReady) | Err(Error::KeyDerivationFailed(_)) => {
                        waiting = true;
                        break;
                    }
                    Err(error) => panic!("public_key failed while keys were filling: {error:?}"),
                }
            }
            if !waiting {
                return;
            }
            // A failed fetch waits at least one second before the next batch.
            self.pic.advance_time(Duration::from_secs(1));
            for _ in 0..20 {
                self.pic.tick();
            }
        }
        panic!("signing keys were not filled after upgrade");
    }

    /// A module an older canister stored has no lease until the upgrade backfill reaches it.
    fn wait_for_lease(&self, vk: &[u8; 32]) -> ModuleStatus {
        for _ in 0..400 {
            match self.module_status(vk) {
                Err(Error::NotReady) => {
                    self.pic.advance_time(Duration::from_secs(1));
                    for _ in 0..20 {
                        self.pic.tick();
                    }
                }
                status => return status.expect("module_status after the backfill"),
            }
        }
        panic!("the module never got a lease after upgrade");
    }

    fn now(&self) -> u64 {
        self.pic.get_time().as_nanos_since_unix_epoch()
    }

    /// A payment of `amount` with an ID no earlier call used.
    fn payment(&self, amount: u64) -> Payment {
        let n = self.payments.get() + 1;
        self.payments.set(n);
        Payment {
            id: bytes(&Sha256::digest(n.to_le_bytes())),
            amount,
        }
    }

    fn call_as<R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        sender: Principal,
        method: &str,
        args: impl ArgumentEncoder,
    ) -> R {
        update_candid_as::<_, (R,)>(&self.pic, self.id, sender, method, args)
            .unwrap_or_else(|reject| panic!("{method} was rejected: {reject:?}"))
            .0
    }

    /// A call from the gateway with `payment`.
    fn paid<A: CandidType, R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        request: A,
        payment: &Payment,
    ) -> R {
        self.call_as(gateway(), method, (request, payment.clone()))
    }

    fn deploy(&self, wasm: &[u8]) -> DeployResult {
        self.deploy_paid(wasm, &self.payment(billing::deploy_price(wasm.len())))
    }

    fn deploy_paid(&self, wasm: &[u8], payment: &Payment) -> DeployResult {
        let request = DeployRequest {
            wasm_module: bytes(wasm),
        };
        self.paid::<_, DeployResult>("deploy", request, payment)
    }

    fn public_key(&self, vk: &[u8], algorithm: SignatureAlgorithm) -> PublicKeyResult {
        self.public_key_paid(vk, algorithm, &self.payment(billing::PUBLIC_KEY_PRICE))
    }

    fn public_key_paid(&self, vk: &[u8], algorithm: SignatureAlgorithm, payment: &Payment) -> PublicKeyResult {
        let request = PublicKeyRequest {
            vk: bytes(vk),
            algorithm,
        };
        self.paid::<_, PublicKeyResult>("public_key", request, payment)
    }

    fn prepare(&self, vk: &[u8], nonce: &[u8]) -> PrepareResult {
        self.prepare_paid(vk, nonce, &self.payment(billing::PREPARE_PRICE))
    }

    fn prepare_paid(&self, vk: &[u8], nonce: &[u8], payment: &Payment) -> PrepareResult {
        let request = PrepareRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
        };
        self.paid::<_, PrepareResult>("prepare", request, payment)
    }

    fn encryption_key(&self, vk: &[u8; 32], nonce: &[u8; 32]) -> ByteBuf {
        self.prepare(vk, nonce).expect("prepare").encryption_key
    }

    fn run(&self, request: RunRequest) -> RunResult {
        let payment = self.payment(billing::run_price(request.mega_fuel_limit));
        self.run_paid(request, &payment)
    }

    fn run_paid(&self, request: RunRequest, payment: &Payment) -> RunResult {
        self.paid::<_, RunResult>("run", request, payment)
    }

    fn extend_storage(&self, vk: &[u8], days: u32) -> ExtendStorageResult {
        self.extend_storage_paid(vk, days, &self.payment(billing::extend_storage_price(days)))
    }

    fn extend_storage_paid(&self, vk: &[u8], days: u32, payment: &Payment) -> ExtendStorageResult {
        let request = ExtendStorageRequest { vk: bytes(vk), days };
        self.paid::<_, ExtendStorageResult>("extend_storage", request, payment)
    }

    fn module_status(&self, vk: &[u8]) -> ModuleStatusResult {
        query_candid::<_, (ModuleStatusResult,)>(&self.pic, self.id, "module_status", (bytes(vk),))
            .unwrap()
            .0
    }

    fn payment_status(&self, payment: &Payment) -> PaymentStatusResult {
        query_candid::<_, (PaymentStatusResult,)>(&self.pic, self.id, "payment_status", (payment.id.clone(),))
            .unwrap()
            .0
    }

    fn charged(&self, payment: &Payment) -> bool {
        self.payment_status(payment).unwrap().is_some()
    }

    /// Runs `request` and also returns about how many IC instructions the call used, from the cycles
    /// it burned. Panics if the call is rejected, for example at the instruction limit.
    fn run_metered(&self, request: RunRequest) -> (RunResult, u128) {
        let payment = self.payment(billing::run_price(request.mega_fuel_limit));
        let before = self.pic.cycle_balance(self.id);
        let reply = update_candid_as::<_, (RunResult,)>(&self.pic, self.id, gateway(), "run", (request, payment));
        let instructions = (before - self.pic.cycle_balance(self.id)) / CYCLES_PER_INSTRUCTION;
        match reply {
            Ok((result,)) => (result, instructions),
            Err(reject) => panic!("run was rejected after about {instructions} instructions: {reject:?}"),
        }
    }

    /// The client flow: get the encryption key, seal the private input to it, run.
    fn prove(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        public_input: Option<String>,
        algorithm: SignatureAlgorithm,
    ) -> RunResult {
        self.run(self.sealed_request(vk, nonce, private_input, public_input, algorithm))
    }

    fn sealed_request(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        public_input: Option<String>,
        algorithm: SignatureAlgorithm,
    ) -> RunRequest {
        let encryption_key = self.encryption_key(vk, nonce);
        RunRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
            encrypted_input: bytes(&seal(&encryption_key, vk, nonce, private_input)),
            public_input,
            algorithm,
            mega_fuel_limit: MAX_MEGA_FUEL,
        }
    }
}

fn seal(encryption_key: &[u8], vk: &[u8; 32], nonce: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    envelope::seal(
        encryption_key,
        vk,
        nonce,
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

fn scheme_key<'a>(response: &'a DeployResponse, algorithm: SignatureAlgorithm) -> &'a [u8] {
    response
        .public_keys
        .iter()
        .find(|key| key.algorithm == algorithm)
        .unwrap_or_else(|| panic!("deploy did not return {algorithm:?}"))
        .public_key
        .as_slice()
}

fn assert_signed(algorithm: SignatureAlgorithm, public_key: &[u8], response: &RunResponse) {
    assert!(!response.signature.is_empty(), "{algorithm:?} signature is empty");
    assert!(
        signing::verify(algorithm, public_key, &response.committed, &response.signature),
        "{algorithm:?} signature does not verify"
    );
}

fn expected_public_key_len(algorithm: SignatureAlgorithm) -> usize {
    match algorithm {
        SignatureAlgorithm::Ecdsa_Secp256k1 => 33,
        SignatureAlgorithm::Schnorr_Secp256k1 => 32,
        SignatureAlgorithm::Ed25519 => 32,
        SignatureAlgorithm::Falcon_1024 => 1793,
    }
}

/// Asserts `time` is `days` after a moment in `[from, to]`.
fn assert_days_after(time: u64, days: u64, from: u64, to: u64) {
    let (low, high) = (from + days * DAY_NS, to + days * DAY_NS);
    assert!(
        (low..=high).contains(&time),
        "{time} is not {days} days after [{from}, {to}]"
    );
}

/// The previous canister: no payments, and `prepare` before deploy answers with an error record.
struct Legacy;

#[derive(CandidType, Deserialize, Clone, Debug)]
struct LegacyPrepareResponse {
    encryption_key: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct LegacyPrepareError {
    error: Error,
    encryption_key: Option<ByteBuf>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct LegacyRunResponse {
    committed: ByteBuf,
    signature: ByteBuf,
    public_key: ByteBuf,
}

impl Legacy {
    fn install() -> TeeVm {
        let teevm = TeeVm::install_wasm(legacy_canister_wasm());
        for _ in 0..100 {
            match Self::prepare(&teevm, &[0; 32], &[0; 32]) {
                Err(LegacyPrepareError {
                    error: Error::NotReady, ..
                }) => teevm.pic.tick(),
                _ => return teevm,
            }
        }
        panic!("the legacy decryption key never arrived");
    }

    fn prepare(teevm: &TeeVm, vk: &[u8; 32], nonce: &[u8; 32]) -> Result<LegacyPrepareResponse, LegacyPrepareError> {
        let request = PrepareRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
        };
        update_candid::<_, (Result<LegacyPrepareResponse, LegacyPrepareError>,)>(
            &teevm.pic,
            teevm.id,
            "prepare",
            (request,),
        )
        .unwrap()
        .0
    }

    /// `deploy` on the previous canister returns the VK and stores no signing keys.
    fn deploy(teevm: &TeeVm, wasm: &[u8]) -> [u8; 32] {
        let request = DeployRequest {
            wasm_module: bytes(wasm),
        };
        let vk = update_candid::<_, (Result<ByteBuf, Error>,)>(&teevm.pic, teevm.id, "deploy", (request,))
            .unwrap()
            .0
            .expect("legacy deploy");
        vk.as_slice().try_into().expect("vk is 32 bytes")
    }

    fn prove(
        teevm: &TeeVm,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        algorithm: SignatureAlgorithm,
    ) -> LegacyRunResponse {
        let encryption_key = Self::prepare(teevm, vk, nonce)
            .expect("the module is deployed")
            .encryption_key;
        // The legacy `RunRequest` has no fuel limit; Candid drops the extra field.
        let request = RunRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
            encrypted_input: bytes(&seal(&encryption_key, vk, nonce, private_input)),
            public_input: None,
            algorithm,
            mega_fuel_limit: MAX_MEGA_FUEL,
        };
        update_candid::<_, (Result<LegacyRunResponse, Error>,)>(&teevm.pic, teevm.id, "run", (request,))
            .unwrap()
            .0
            .expect("legacy run")
    }
}

#[test]
fn deploy_returns_the_vk_and_every_public_key() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let absent = [0xab; 32];

    assert_eq!(
        teevm.public_key(&absent, SignatureAlgorithm::Ed25519),
        Err(Error::ModuleNotFound)
    );

    let deployed = teevm.deploy(&guest).unwrap();
    let vk = vk_of(&deployed);
    assert_eq!(vk, module_hash(&guest));
    let again = teevm.deploy(&guest).unwrap();
    assert_eq!((&again.vk, &again.public_keys), (&deployed.vk, &deployed.public_keys));
    assert_eq!(again.expires_at, deployed.expires_at + 100 * DAY_NS);

    let lengths = [33, 32, 32, 1793];
    assert_eq!(deployed.public_keys.len(), SignatureAlgorithm::ALL.len());
    for (key, (algorithm, length)) in deployed
        .public_keys
        .iter()
        .zip(SignatureAlgorithm::ALL.into_iter().zip(lengths))
    {
        assert_eq!(key.algorithm, algorithm);
        assert_eq!(key.public_key.len(), length, "{algorithm:?}");
        assert_eq!(teevm.public_key(&vk, algorithm).unwrap(), key.public_key);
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
fn prepare_before_deploy_returns_the_key() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let vk = module_hash(&guest);
    let nonce = [1; 32];

    let Ok(PrepareResponse {
        encryption_key: early_key,
        expires_at: None,
    }) = teevm.prepare(&vk, &nonce)
    else {
        panic!("prepare before deploy must return the key and no expiry");
    };
    let sealed_early = seal(&early_key, &vk, &nonce, SECRET);

    let deployed = teevm.deploy(&guest).unwrap();
    assert_eq!(
        teevm.prepare(&vk, &nonce),
        Ok(PrepareResponse {
            encryption_key: early_key.clone(),
            expires_at: Some(deployed.expires_at + DAY_NS),
        })
    );
    assert_ne!(teevm.encryption_key(&vk, &[2; 32]), early_key);

    let response = teevm
        .run(RunRequest {
            vk: bytes(&vk),
            nonce: bytes(&nonce),
            encrypted_input: bytes(&sealed_early),
            public_input: None,
            algorithm: SignatureAlgorithm::Ed25519,
            mega_fuel_limit: MAX_MEGA_FUEL,
        })
        .unwrap();
    assert_eq!(response.committed.as_slice(), Sha256::digest(SECRET).as_slice());

    assert_eq!(
        teevm.prepare(&vk[..31], &nonce),
        Err(Error::InvalidArgument("vk must be 32 bytes, got 31".to_string()))
    );
}

#[test]
fn run_commits_stdout_and_signs_it_with_the_module_key() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let deployed = teevm.deploy(&guest).unwrap();
    let vk = vk_of(&deployed);
    let digest = Sha256::digest(SECRET);

    for algorithm in SignatureAlgorithm::ALL {
        let public_key = scheme_key(&deployed, algorithm);
        let response = teevm
            .prove(&vk, &[3; 32], SECRET, Some(hex::encode(digest)), algorithm)
            .unwrap();
        assert_eq!(response.committed.as_slice(), digest.as_slice());
        assert_signed(algorithm, public_key, &response);

        let again = teevm.prove(&vk, &[4; 32], SECRET, None, algorithm).unwrap();
        assert_eq!(again.committed, response.committed);
        assert_eq!(again.signature, response.signature, "{algorithm:?}");
        assert_signed(algorithm, public_key, &again);
    }
}

#[test]
fn run_rejects_bad_inputs() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let nonce = [5; 32];
    let algorithm = SignatureAlgorithm::Ed25519;

    let other_digest = hex::encode(Sha256::digest(b"another preimage"));
    assert_eq!(
        teevm.prove(&vk, &nonce, SECRET, Some(other_digest), algorithm),
        Err(Error::PublicInputMismatch)
    );
    assert!(matches!(
        teevm.prove(&vk, &nonce, SECRET, Some("not hex".to_string()), algorithm),
        Err(Error::InvalidArgument(_))
    ));

    let encryption_key = teevm.encryption_key(&vk, &nonce);
    let sealed = bytes(&seal(&encryption_key, &vk, &nonce, SECRET));
    let request = |vk: &[u8; 32], nonce: &[u8; 32]| RunRequest {
        vk: bytes(vk),
        nonce: bytes(nonce),
        encrypted_input: sealed.clone(),
        public_input: None,
        algorithm,
        mega_fuel_limit: MAX_MEGA_FUEL,
    };
    assert_eq!(teevm.run(request(&vk, &[6; 32])), Err(Error::DecryptionFailed));
    assert_eq!(teevm.run(request(&[9; 32], &nonce)), Err(Error::ModuleNotFound));
}

#[test]
fn keys_are_bound_to_the_module() {
    let teevm = TeeVm::install();
    let sha256 = teevm.deploy(&sha256_guest()).unwrap();
    let cat = teevm.deploy(&wat::parse_str(CAT).unwrap()).unwrap();
    let algorithm = SignatureAlgorithm::Schnorr_Secp256k1;

    let hashed = teevm.prove(&vk_of(&sha256), &[7; 32], SECRET, None, algorithm).unwrap();
    let echoed = teevm
        .prove(&vk_of(&cat), &[7; 32], SECRET, Some(hex::encode(SECRET)), algorithm)
        .unwrap();

    assert_eq!(echoed.committed.as_slice(), SECRET);
    assert_signed(algorithm, scheme_key(&cat, algorithm), &echoed);
    assert_signed(algorithm, scheme_key(&sha256, algorithm), &hashed);
    assert_ne!(scheme_key(&cat, algorithm), scheme_key(&sha256, algorithm));
}

#[test]
fn reusing_a_nonce_with_other_input_draws_other_randomness() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(XOR_PAD).unwrap());
    let nonce = [11; 32];
    let padded = |private_input: &[u8]| {
        teevm
            .prove(&vk, &nonce, private_input, None, SignatureAlgorithm::Ed25519)
            .unwrap()
            .committed
            .into_vec()
    };

    let victim = padded(SECRET);
    assert_ne!(victim, SECRET);
    assert_eq!(padded(SECRET), victim, "the same inputs must draw the same bytes");
    assert_eq!(
        teevm
            .prove(&vk, &[12; 32], SECRET, None, SignatureAlgorithm::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        victim,
        "changing only the nonce must not change the guest random stream"
    );

    // An attacker who copies the victim's VK and sends zeros learns only its own pad.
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
        let response = teevm
            .prove(&vk, &nonce, b"", None, SignatureAlgorithm::Ed25519)
            .unwrap();
        assert_eq!(response.committed.as_slice(), [0; 32]);
        teevm.pic.advance_time(Duration::from_secs(3600));
    }
}

#[test]
fn runaway_guest_fails_cleanly() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());

    assert_eq!(
        teevm.prove(&vk, &[8; 32], b"", None, SignatureAlgorithm::Ed25519),
        Err(Error::GuestFailed("ran out of fuel".to_string()))
    );
}

/// Deploys a guest that never exits, runs it, and prints about how many instructions the run used.
fn assert_runs_out_of_fuel(name: &str, guest: &str) {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(guest).unwrap());
    let request = teevm.sealed_request(&vk, &[15; 32], b"", None, SignatureAlgorithm::Ed25519);

    let (result, instructions) = teevm.run_metered(request);
    println!("{name}: about {instructions} IC instructions");
    assert_eq!(result, Err(Error::GuestFailed("ran out of fuel".to_string())));
}

#[test]
fn call_indirect_loop_runs_out_of_fuel_before_the_instruction_limit() {
    assert_runs_out_of_fuel(
        "call_indirect loop",
        r#"(module
            (type $nothing (func))
            (memory (export "memory") 1)
            (table 1 funcref)
            (elem (i32.const 0) $nop)
            (func $nop)
            (func (export "_start") (loop $l (call_indirect (type $nothing) (i32.const 0)) (br $l))))"#,
    );
}

#[test]
fn one_byte_memory_copy_loop_runs_out_of_fuel_before_the_instruction_limit() {
    assert_runs_out_of_fuel(
        "1-byte memory.copy loop",
        r#"(module
            (memory (export "memory") 1)
            (func (export "_start") (loop $l (memory.copy (i32.const 0) (i32.const 1) (i32.const 1)) (br $l))))"#,
    );
}

#[test]
fn repeated_argument_copies_run_out_of_fuel() {
    let teevm = TeeVm::install();
    let copy_args = wat::parse_str(
        r#"(module
            (import "wasi_snapshot_preview1" "args_get" (func $args_get (param i32 i32) (result i32)))
            (memory (export "memory") 32)
            (func (export "_start") (loop $l (drop (call $args_get (i32.const 0) (i32.const 64))) (br $l))))"#,
    )
    .unwrap();
    let vk = deployed_vk(&teevm, &copy_args);
    let large_argument = "00".repeat(500_000);

    assert_eq!(
        teevm.prove(&vk, &[10; 32], b"", Some(large_argument), SignatureAlgorithm::Ed25519),
        Err(Error::GuestFailed("ran out of fuel".to_string()))
    );
}

#[test]
fn modules_keys_and_encryption_keys_survive_upgrade() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&sha256_guest()).unwrap();
    let vk = vk_of(&deployed);
    let nonce = [9; 32];
    let algorithms = [SignatureAlgorithm::Ed25519, SignatureAlgorithm::Falcon_1024];
    let before = algorithms.map(|algorithm| teevm.prove(&vk, &nonce, SECRET, None, algorithm).unwrap());
    let encryption_key = teevm.encryption_key(&vk, &nonce);
    let status = teevm.module_status(&vk).unwrap();

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();
    teevm.upgrade(encode_one(None::<InitArgs>).unwrap()).unwrap();

    assert_eq!(teevm.module_status(&vk).unwrap(), status);
    assert_eq!(teevm.encryption_key(&vk, &nonce), encryption_key);
    for algorithm in SignatureAlgorithm::ALL {
        assert_eq!(
            teevm.public_key(&vk, algorithm).unwrap().as_slice(),
            scheme_key(&deployed, algorithm),
            "{algorithm:?} key changed"
        );
    }
    for (algorithm, before) in algorithms.into_iter().zip(before) {
        let after = teevm.prove(&vk, &nonce, SECRET, None, algorithm).unwrap();
        assert_eq!(after.signature, before.signature, "{algorithm:?}");
        assert_signed(algorithm, scheme_key(&deployed, algorithm), &after);
    }

    let other_key = InitArgs {
        vetkd_key_name: "key_1".to_string(),
        gateways: None,
    };
    assert!(teevm.upgrade(encode_one(other_key).unwrap()).is_err());
}

#[test]
fn upgrade_fills_signing_keys_when_none_were_stored() {
    let teevm = Legacy::install();
    let sha256 = Legacy::deploy(&teevm, &sha256_guest());
    let cat = Legacy::deploy(&teevm, &wat::parse_str(CAT).unwrap());

    let upgraded_at = teevm.now();
    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();
    for vk in [sha256, cat] {
        let status = teevm.wait_for_lease(&vk);
        assert_eq!(status.state, ModuleState::Live);
        assert_days_after(status.expires_at, 100, upgraded_at, teevm.now());
    }
    teevm.wait_for_signing_keys(&sha256);
    teevm.wait_for_signing_keys(&cat);

    for vk in [sha256, cat] {
        for algorithm in SignatureAlgorithm::ALL {
            let public_key = teevm.public_key(&vk, algorithm).unwrap();
            assert_eq!(public_key.len(), expected_public_key_len(algorithm), "{algorithm:?}");
            let response = teevm.prove(&vk, &[21; 32], SECRET, None, algorithm).unwrap();
            assert_signed(algorithm, &public_key, &response);
        }
    }
    assert_eq!(
        teevm
            .prove(&sha256, &[21; 32], SECRET, None, SignatureAlgorithm::Ed25519)
            .unwrap()
            .committed
            .as_slice(),
        Sha256::digest(SECRET).as_slice()
    );
}

#[test]
fn upgrade_fills_only_the_missing_signing_keys() {
    let teevm = Legacy::install();
    let vk = Legacy::deploy(&teevm, &sha256_guest());
    let nonce = [22; 32];
    let kept = SignatureAlgorithm::Ed25519;
    let before = Legacy::prove(&teevm, &vk, &nonce, SECRET, kept);
    assert!(signing::verify(
        kept,
        &before.public_key,
        &before.committed,
        &before.signature
    ));

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();
    teevm.wait_for_signing_keys(&vk);

    assert_eq!(teevm.public_key(&vk, kept).unwrap(), before.public_key);
    let after = teevm.prove(&vk, &nonce, SECRET, None, kept).unwrap();
    assert_eq!(after.committed, before.committed);
    assert_eq!(after.signature, before.signature);

    for algorithm in SignatureAlgorithm::ALL {
        if algorithm == kept {
            continue;
        }
        let public_key = teevm.public_key(&vk, algorithm).unwrap();
        assert_eq!(public_key.len(), expected_public_key_len(algorithm), "{algorithm:?}");
        assert_ne!(public_key, before.public_key);
        let response = teevm.prove(&vk, &[23; 32], SECRET, None, algorithm).unwrap();
        assert_signed(algorithm, &public_key, &response);
    }
}

#[test]
fn only_gateways_make_paid_calls_and_controllers_choose_them() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let vk = module_hash(&guest);
    let stranger = Principal::self_authenticating(b"not a gateway");
    let payment = teevm.payment(10_000_000);

    // PocketIC's anonymous principal is the controller; that does not make it a gateway.
    for caller in [stranger, Principal::anonymous()] {
        let deploy: DeployResult = teevm.call_as(
            caller,
            "deploy",
            (
                DeployRequest {
                    wasm_module: bytes(&guest),
                },
                payment.clone(),
            ),
        );
        let prepare: PrepareResult = teevm.call_as(
            caller,
            "prepare",
            (
                PrepareRequest {
                    vk: bytes(&vk),
                    nonce: bytes(&[1; 32]),
                },
                payment.clone(),
            ),
        );
        let public_key: PublicKeyResult = teevm.call_as(
            caller,
            "public_key",
            (
                PublicKeyRequest {
                    vk: bytes(&vk),
                    algorithm: SignatureAlgorithm::Ed25519,
                },
                payment.clone(),
            ),
        );
        let extend: ExtendStorageResult = teevm.call_as(
            caller,
            "extend_storage",
            (
                ExtendStorageRequest {
                    vk: bytes(&vk),
                    days: 1,
                },
                payment.clone(),
            ),
        );
        let run: RunResult = teevm.call_as(
            caller,
            "run",
            (
                RunRequest {
                    vk: bytes(&vk),
                    nonce: bytes(&[1; 32]),
                    encrypted_input: bytes(b""),
                    public_input: None,
                    algorithm: SignatureAlgorithm::Ed25519,
                    mega_fuel_limit: 1,
                },
                payment.clone(),
            ),
        );
        assert_eq!(deploy, Err(Error::PaymentRequired));
        assert_eq!(prepare, Err(Error::PaymentRequired));
        assert_eq!(public_key, Err(Error::PaymentRequired));
        assert_eq!(extend, Err(Error::PaymentRequired));
        assert_eq!(run, Err(Error::PaymentRequired));
    }
    assert_eq!(teevm.payment_status(&payment), Ok(None));

    let set_gateways = |sender: Principal, gateways: Vec<Principal>| {
        update_candid_as::<_, ()>(&teevm.pic, teevm.id, sender, "set_gateways", (gateways,))
    };
    assert!(set_gateways(stranger, vec![stranger]).is_err());
    set_gateways(Principal::anonymous(), vec![stranger]).unwrap();
    let deployed: DeployResult = teevm.call_as(
        stranger,
        "deploy",
        (
            DeployRequest {
                wasm_module: bytes(&guest),
            },
            teevm.payment(billing::deploy_price(guest.len())),
        ),
    );
    assert_eq!(deployed.map(|response| vk_of(&response)), Ok(vk));
    assert_eq!(teevm.deploy(&guest), Err(Error::PaymentRequired));
}

#[test]
fn payments_must_cover_the_price() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let price = billing::deploy_price(guest.len());
    let short = teevm.payment(price - 1);
    assert_eq!(
        teevm.deploy_paid(&guest, &short),
        Err(Error::InsufficientPayment {
            required: price,
            paid: price - 1
        })
    );
    assert_eq!(teevm.payment_status(&short), Ok(None));
    let vk = deployed_vk(&teevm, &guest);

    let request = teevm.sealed_request(&vk, &[30; 32], SECRET, None, SignatureAlgorithm::Ed25519);
    let ten = RunRequest {
        mega_fuel_limit: 10,
        ..request.clone()
    };
    assert_eq!(
        teevm.run_paid(ten, &teevm.payment(199_999)),
        Err(Error::InsufficientPayment {
            required: 200_000,
            paid: 199_999
        })
    );
    for mega_fuel_limit in [0, MAX_MEGA_FUEL + 1] {
        let invalid = RunRequest {
            mega_fuel_limit,
            ..request.clone()
        };
        assert!(matches!(teevm.run(invalid), Err(Error::InvalidArgument(_))));
    }

    let generous = teevm.payment(billing::run_price(MAX_MEGA_FUEL) + 5);
    teevm.run_paid(request, &generous).unwrap();
    let receipt = teevm.payment_status(&generous).unwrap().expect("charged");
    assert_eq!((receipt.operation, receipt.amount), (Operation::Run, generous.amount));

    assert_eq!(
        teevm.extend_storage(&vk, 0),
        Err(Error::InvalidArgument("days must be at least 1".to_string()))
    );
    let bad_id = Payment {
        id: bytes(&[1; 31]),
        amount: billing::PREPARE_PRICE,
    };
    assert!(matches!(
        teevm.prepare_paid(&vk, &[1; 32], &bad_id),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn a_payment_pays_for_one_request_and_its_retries() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let payment = teevm.payment(billing::deploy_price(guest.len()));
    let deployed = teevm.deploy_paid(&guest, &payment).unwrap();
    let vk = vk_of(&deployed);
    let receipt = teevm.payment_status(&payment).unwrap().expect("charged");
    assert_eq!((receipt.operation, receipt.amount), (Operation::Deploy, payment.amount));

    // A retry answers again and buys nothing more.
    assert_eq!(teevm.deploy_paid(&guest, &payment), Ok(deployed.clone()));
    assert_eq!(teevm.module_status(&vk).unwrap().expires_at, deployed.expires_at);
    assert_eq!(teevm.payment_status(&payment), Ok(Some(receipt)));
    // Any other request with the same payment is refused.
    assert_eq!(
        teevm.deploy_paid(&wat::parse_str(CAT).unwrap(), &payment),
        Err(Error::PaymentAlreadyUsed)
    );
    assert_eq!(
        teevm.prepare_paid(&vk, &[1; 32], &payment),
        Err(Error::PaymentAlreadyUsed)
    );

    let prepare = teevm.payment(billing::PREPARE_PRICE);
    let first = teevm.prepare_paid(&vk, &[31; 32], &prepare).unwrap();
    assert_eq!(first.expires_at, Some(deployed.expires_at + DAY_NS));
    assert_eq!(teevm.prepare_paid(&vk, &[31; 32], &prepare), Ok(first));
    assert_eq!(
        teevm.prepare_paid(&vk, &[32; 32], &prepare),
        Err(Error::PaymentAlreadyUsed)
    );

    let request = teevm.sealed_request(&vk, &[33; 32], SECRET, None, SignatureAlgorithm::Ed25519);
    let run = teevm.payment(billing::run_price(MAX_MEGA_FUEL));
    let response = teevm.run_paid(request.clone(), &run).unwrap();
    assert_eq!(teevm.run_paid(request.clone(), &run), Ok(response));
    let other = RunRequest {
        public_input: Some(hex::encode(Sha256::digest(SECRET))),
        ..request
    };
    assert_eq!(teevm.run_paid(other, &run), Err(Error::PaymentAlreadyUsed));

    // A rejection that is not charged leaves the payment free for another request.
    let unused = teevm.payment(billing::PUBLIC_KEY_PRICE);
    assert_eq!(
        teevm.public_key_paid(&[0xab; 32], SignatureAlgorithm::Ed25519, &unused),
        Err(Error::ModuleNotFound)
    );
    assert_eq!(teevm.payment_status(&unused), Ok(None));
    teevm
        .public_key_paid(&vk, SignatureAlgorithm::Ed25519, &unused)
        .unwrap();
    assert!(teevm.charged(&unused));
}

#[test]
fn storage_expires_is_renewed_and_is_deleted_after_the_grace_period() {
    let teevm = TeeVm::install();
    let guest = sha256_guest();
    let before = teevm.now();
    let deployed = teevm.deploy(&guest).unwrap();
    let vk = vk_of(&deployed);
    assert_days_after(deployed.expires_at, 100, before, teevm.now());
    assert_eq!(
        teevm.module_status(&vk),
        Ok(ModuleStatus {
            state: ModuleState::Live,
            expires_at: deployed.expires_at,
            deleted_at: deployed.expires_at + 30 * DAY_NS,
        })
    );

    // `prepare` and `public_key` each add a day.
    let nonce = [40; 32];
    let request = teevm.sealed_request(&vk, &nonce, SECRET, None, SignatureAlgorithm::Ed25519);
    teevm.public_key(&vk, SignatureAlgorithm::Ed25519).unwrap();
    let expires_at = deployed.expires_at + 2 * DAY_NS;
    assert_eq!(teevm.module_status(&vk).unwrap().expires_at, expires_at);
    let response = teevm.run(request.clone()).unwrap();

    // Expired: `run`, `prepare`, and `public_key` refuse the module and charge nothing.
    teevm.pic.advance_time(Duration::from_nanos(expires_at - teevm.now()));
    let expired = Error::ModuleExpired {
        expired_at: expires_at,
        deleted_at: expires_at + 30 * DAY_NS,
    };
    let refused = [
        teevm.payment(billing::run_price(MAX_MEGA_FUEL)),
        teevm.payment(billing::PREPARE_PRICE),
        teevm.payment(billing::PUBLIC_KEY_PRICE),
    ];
    assert_eq!(teevm.run_paid(request.clone(), &refused[0]), Err(expired.clone()));
    assert_eq!(teevm.prepare_paid(&vk, &nonce, &refused[1]), Err(expired.clone()));
    assert_eq!(
        teevm.public_key_paid(&vk, SignatureAlgorithm::Ed25519, &refused[2]),
        Err(expired)
    );
    for payment in &refused {
        assert_eq!(teevm.payment_status(payment), Ok(None));
    }
    assert_eq!(teevm.module_status(&vk).unwrap().state, ModuleState::Expired);

    // Renewing an expired module starts from now; extending a live one adds to its expiry.
    teevm.pic.advance_time(Duration::from_secs(10 * 86_400));
    let renewed_from = teevm.now();
    let renewed = teevm.extend_storage(&vk, 5).unwrap();
    assert_days_after(renewed, 5, renewed_from, teevm.now());
    assert_eq!(teevm.run(request.clone()), Ok(response.clone()));
    let extended = teevm.extend_storage(&vk, 3).unwrap();
    assert_eq!(extended, renewed + 3 * DAY_NS);

    // After the grace period the module is gone, and the hourly sweep removes its bytes and keys.
    teevm
        .pic
        .advance_time(Duration::from_nanos(extended + 30 * DAY_NS - teevm.now()));
    for _ in 0..5 {
        teevm.pic.tick();
    }
    assert_eq!(teevm.module_status(&vk), Err(Error::ModuleNotFound));
    assert_eq!(teevm.run(request.clone()), Err(Error::ModuleNotFound));
    assert_eq!(teevm.extend_storage(&vk, 1), Err(Error::ModuleNotFound));
    assert_eq!(teevm.prepare(&vk, &nonce).unwrap().expires_at, None);

    // Deploying again derives the same keys from vetKD; at about 10 billion cycles per key, the
    // cost shows the sweep really dropped the stored ones.
    let cycles = teevm.pic.cycle_balance(teevm.id);
    let redeployed = teevm.deploy(&guest).unwrap();
    assert!(cycles - teevm.pic.cycle_balance(teevm.id) > 4_000_000_000);
    assert_eq!(redeployed.public_keys, deployed.public_keys);
    assert_eq!(teevm.run(request), Ok(response));
}

#[test]
fn extensions_stop_at_the_storage_horizon() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());

    let too_long = teevm.payment(billing::extend_storage_price(631));
    assert_eq!(
        teevm.extend_storage_paid(&vk, 631, &too_long),
        Err(Error::StorageHorizonExceeded { max_days: 630 })
    );
    assert_eq!(teevm.payment_status(&too_long), Ok(None));
    let at_horizon = teevm.extend_storage(&vk, 630).unwrap();
    assert_eq!(
        teevm.extend_storage(&vk, 1),
        Err(Error::StorageHorizonExceeded { max_days: 0 })
    );

    // At the horizon `prepare` is still charged, and its day is cut to what fits.
    let prepare = teevm.payment(billing::PREPARE_PRICE);
    let expires_at = teevm
        .prepare_paid(&vk, &[50; 32], &prepare)
        .unwrap()
        .expires_at
        .unwrap();
    assert_days_after(expires_at, 730, at_horizon - 730 * DAY_NS, teevm.now());
    assert!(teevm.charged(&prepare));
}

#[test]
fn a_run_pays_for_its_declared_fuel_whether_or_not_it_finishes() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let digest = hex::encode(Sha256::digest(SECRET));
    let request = teevm.sealed_request(&vk, &[60; 32], SECRET, Some(digest), SignatureAlgorithm::Ed25519);

    let full = teevm.run(request.clone()).unwrap();
    assert!(full.fuel_used > 0);
    let needed = full.fuel_used.div_ceil(billing::FUEL_PER_MEGA_FUEL);
    let just_enough = RunRequest {
        mega_fuel_limit: u32::try_from(needed).unwrap(),
        ..request.clone()
    };
    assert_eq!(teevm.run(just_enough), Ok(full));

    let spin = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    let spin_request = RunRequest {
        mega_fuel_limit: 1,
        ..teevm.sealed_request(&spin, &[61; 32], b"", None, SignatureAlgorithm::Ed25519)
    };
    let out_of_fuel = teevm.payment(billing::run_price(1));
    assert_eq!(
        teevm.run_paid(spin_request, &out_of_fuel),
        Err(Error::GuestFailed("ran out of fuel".to_string()))
    );
    assert_eq!(
        teevm
            .payment_status(&out_of_fuel)
            .unwrap()
            .map(|receipt| receipt.amount),
        Some(110_000)
    );

    let mismatch = teevm.payment(billing::run_price(MAX_MEGA_FUEL));
    let wrong_output = RunRequest {
        public_input: Some(hex::encode(b"wrong")),
        ..request.clone()
    };
    assert_eq!(teevm.run_paid(wrong_output, &mismatch), Err(Error::PublicInputMismatch));
    assert!(teevm.charged(&mismatch));

    let garbled = teevm.payment(billing::run_price(MAX_MEGA_FUEL));
    let unreadable = RunRequest {
        encrypted_input: bytes(&[0; 64]),
        ..request
    };
    assert_eq!(teevm.run_paid(unreadable, &garbled), Err(Error::DecryptionFailed));
    assert_eq!(teevm.payment_status(&garbled), Ok(None));
}
