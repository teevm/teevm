//! End-to-end tests of the canister on PocketIC, with a real vetKD test key.
//!
//! They need the canister and guest builds; `scripts/test.sh` builds both and runs everything.

use std::{path::PathBuf, time::Duration};

use candid::{CandidType, Deserialize, Principal, encode_one};
use pocket_ic::{PocketIc, PocketIcBuilder, RejectResponse, update_candid};
use rand_chacha_09::{ChaCha20Rng, rand_core::SeedableRng};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use teevm::{
    api::{
        DeployRequest, DeployResponse, DeployResult, Error, InitArgs, PrepareError, PrepareRequest, PrepareResponse,
        PrepareResult, PublicKeyRequest, PublicKeyResult, RunRequest, RunResponse, RunResult, SignatureAlgorithm,
    },
    envelope, module_hash, signing,
};

const KEY_NAME: &str = "test_key_1";
const SECRET: &[u8] = b"correct horse battery staple";
/// What an update call pays per instruction on PocketIC's application subnet. Each call also pays
/// about 7 million cycles of fixed fees, which the instruction estimates include.
const CYCLES_PER_INSTRUCTION: u128 = 1;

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
    }
}

fn bytes(slice: &[u8]) -> ByteBuf {
    ByteBuf::from(slice.to_vec())
}

struct TeeVm {
    pic: PocketIc,
    id: Principal,
}

impl TeeVm {
    fn install() -> Self {
        Self::install_wasm(canister_wasm())
    }

    fn install_wasm(wasm: Vec<u8>) -> Self {
        let pic = PocketIcBuilder::new()
            .with_test_threshold_keys_subnet()
            .with_application_subnet()
            .build();
        let id = pic.create_canister();
        pic.add_cycles(id, 100_000_000_000_000);
        pic.install_canister(id, wasm, encode_one(init_args()).unwrap(), None);
        let teevm = Self { pic, id };
        teevm.wait_until_ready();
        teevm
    }

    /// The decryption key is fetched by a timer after install and upgrade.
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

    fn deploy(&self, wasm: &[u8]) -> DeployResult {
        let request = DeployRequest {
            wasm_module: bytes(wasm),
        };
        update_candid::<_, (DeployResult,)>(&self.pic, self.id, "deploy", (request,))
            .unwrap()
            .0
    }

    fn public_key(&self, vk: &[u8], algorithm: SignatureAlgorithm) -> PublicKeyResult {
        let request = PublicKeyRequest {
            vk: bytes(vk),
            algorithm,
        };
        update_candid::<_, (PublicKeyResult,)>(&self.pic, self.id, "public_key", (request,))
            .unwrap()
            .0
    }

    fn prepare(&self, vk: &[u8], nonce: &[u8]) -> PrepareResult {
        let request = PrepareRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
        };
        update_candid::<_, (PrepareResult,)>(&self.pic, self.id, "prepare", (request,))
            .unwrap()
            .0
    }

    fn run(&self, request: RunRequest) -> RunResult {
        update_candid::<_, (RunResult,)>(&self.pic, self.id, "run", (request,))
            .unwrap()
            .0
    }

    /// Runs `request` and also returns about how many IC instructions the call used, from the cycles
    /// it burned. Panics if the call is rejected, for example at the instruction limit.
    fn run_metered(&self, request: RunRequest) -> (RunResult, u128) {
        let before = self.pic.cycle_balance(self.id);
        let reply = update_candid::<_, (RunResult,)>(&self.pic, self.id, "run", (request,));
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
        let PrepareResponse { encryption_key } = self.prepare(vk, nonce).expect("the module is deployed");
        RunRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
            encrypted_input: bytes(&seal(&encryption_key, vk, nonce, private_input)),
            public_input,
            algorithm,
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

/// `deploy` on the previous canister returns the VK and stores no signing keys.
fn legacy_deploy(teevm: &TeeVm, wasm: &[u8]) -> [u8; 32] {
    let request = DeployRequest {
        wasm_module: bytes(wasm),
    };
    let vk = update_candid::<_, (Result<ByteBuf, Error>,)>(&teevm.pic, teevm.id, "deploy", (request,))
        .unwrap()
        .0
        .expect("legacy deploy");
    vk.as_slice().try_into().expect("vk is 32 bytes")
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct LegacyRunResponse {
    committed: ByteBuf,
    signature: ByteBuf,
    public_key: ByteBuf,
}

fn legacy_prove(
    teevm: &TeeVm,
    vk: &[u8; 32],
    nonce: &[u8; 32],
    private_input: &[u8],
    algorithm: SignatureAlgorithm,
) -> LegacyRunResponse {
    let PrepareResponse { encryption_key } = teevm.prepare(vk, nonce).expect("the module is deployed");
    let request = RunRequest {
        vk: bytes(vk),
        nonce: bytes(nonce),
        encrypted_input: bytes(&seal(&encryption_key, vk, nonce, private_input)),
        public_input: None,
        algorithm,
    };
    update_candid::<_, (Result<LegacyRunResponse, Error>,)>(&teevm.pic, teevm.id, "run", (request,))
        .unwrap()
        .0
        .expect("legacy run")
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
    assert_eq!(teevm.deploy(&guest).unwrap(), deployed);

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
    let sealed_early = seal(&early_key, &vk, &nonce, SECRET);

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
            public_input: None,
            algorithm: SignatureAlgorithm::Ed25519,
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

    let encryption_key = teevm.prepare(&vk, &nonce).unwrap().encryption_key;
    let sealed = bytes(&seal(&encryption_key, &vk, &nonce, SECRET));
    let request = |vk: &[u8; 32], nonce: &[u8; 32]| RunRequest {
        vk: bytes(vk),
        nonce: bytes(nonce),
        encrypted_input: sealed.clone(),
        public_input: None,
        algorithm,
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
    let spin =
        wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start") (loop $l (br $l))))"#).unwrap();
    let vk = deployed_vk(&teevm, &spin);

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
    let encryption_key = teevm.prepare(&vk, &nonce).unwrap();

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();
    teevm.upgrade(encode_one(None::<InitArgs>).unwrap()).unwrap();

    assert_eq!(teevm.prepare(&vk, &nonce).unwrap(), encryption_key);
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
    };
    assert!(teevm.upgrade(encode_one(other_key).unwrap()).is_err());
}

#[test]
fn upgrade_fills_signing_keys_when_none_were_stored() {
    let teevm = TeeVm::install_wasm(legacy_canister_wasm());
    let sha256 = legacy_deploy(&teevm, &sha256_guest());
    let cat = legacy_deploy(&teevm, &wat::parse_str(CAT).unwrap());

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();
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
    let teevm = TeeVm::install_wasm(legacy_canister_wasm());
    let vk = legacy_deploy(&teevm, &sha256_guest());
    let nonce = [22; 32];
    let kept = SignatureAlgorithm::Ed25519;
    let before = legacy_prove(&teevm, &vk, &nonce, SECRET, kept);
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
