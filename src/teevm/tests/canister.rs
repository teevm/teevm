//! End-to-end tests of the canister on PocketIC, with a real vetKD test key and the credit ledger.
//!
//! They need the canister, ledger, and guest builds; `scripts/test.sh` builds them and runs
//! everything.

use std::{path::PathBuf, time::Duration};

use candid::{CandidType, Deserialize, Int, Nat, Principal, decode_one, encode_args, encode_one};
use hpke::{Deserializable, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, ErrorCode, PocketIc, PocketIcBuilder, RejectResponse, query_candid,
    query_candid_as, update_candid, update_candid_as,
};
use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use teevm::{
    api::{
        DeployRequest, DeployResponse, DeployResult, Error, InitArgs, MAX_RUN_INSTRUCTIONS, PRICES, PrepareError,
        PrepareRequest, PrepareResponse, PrepareResult, Prices, PublicKeyRequest, PublicKeyResult, RunRequest,
        RunResponse, RunResult, SignatureScheme,
    },
    envelope, module_hash, signing,
};
use teevm_ledger_api::{BalanceResult, CENT, DOLLAR, Error as LedgerError, GrantRequest, LEDGER_ID_VAR, TEEVM_ID_VAR};

const KEY_NAME: &str = "test_key_1";
const SECRET: &[u8] = b"correct horse battery staple";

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

/// The canister from before signing keys were created at deploy (`4b260aa`).
fn legacy_canister_wasm() -> Vec<u8> {
    artifact("TEEVM_LEGACY_WASM", "wasm32-unknown-unknown/release/teevm-legacy.wasm")
}

fn ledger_wasm() -> Vec<u8> {
    artifact("TEEVM_LEDGER_WASM", "wasm32-unknown-unknown/release/teevm_ledger.wasm")
}

/// The ledger at `8719e40`. Its `charge` still applies below zero, and it has no `credit_unused`.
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

fn assert_instruction_limit(reject: &RejectResponse) {
    assert_eq!(
        reject.error_code,
        ErrorCode::CanisterInstructionLimitExceeded,
        "{reject:?}"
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
        Self::install_wasm(canister_wasm())
    }

    /// Installs teeVM with its ledger, each told the other's ID the way `icp deploy` does it, and
    /// grants [`TeeVm::user`] $1,000.
    fn install_wasm(wasm: Vec<u8>) -> Self {
        Self::install_with(wasm, ledger_wasm())
    }

    fn install_with(wasm: Vec<u8>, ledger_module: Vec<u8>) -> Self {
        let pic = PocketIcBuilder::new()
            .with_test_threshold_keys_subnet()
            .with_application_subnet()
            .build();
        let controller = principal(0xC0);
        let id = pic.create_canister_with_settings(Some(controller), None);
        let ledger = pic.create_canister_with_settings(Some(controller), None);
        pic.add_cycles(id, 100_000_000_000_000);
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
        teevm
            .pic
            .install_canister(id, wasm, encode_one(init_args()).unwrap(), Some(controller));
        teevm.grant(teevm.user, 1_000 * DOLLAR).unwrap();
        teevm.wait_until_ready();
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

    fn prices(&self) -> Prices {
        query_candid::<_, (Prices,)>(&self.pic, self.id, "prices", ())
            .unwrap()
            .0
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
        self.pic
            .upgrade_canister(self.id, canister_wasm(), args, Some(self.controller))?;
        self.wait_until_ready();
        Ok(())
    }

    fn wait_for_signing_keys(&self, vk: &[u8; 32]) {
        for _ in 0..400 {
            match self.public_keys(vk, &SignatureScheme::ALL) {
                Ok(_) => return,
                Err(Error::NotReady) | Err(Error::KeyDerivationFailed(_)) => {}
                Err(error) => panic!("public_keys failed while keys were filling: {error:?}"),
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
        self.deploy_as(self.user, wasm)
    }

    fn deploy_as(&self, sender: Principal, wasm: &[u8]) -> DeployResult {
        let request = DeployRequest {
            wasm_module: bytes(wasm),
        };
        update_candid_as::<_, (DeployResult,)>(&self.pic, self.id, sender, "deploy", (request,))
            .unwrap()
            .0
    }

    fn public_keys(&self, vk: &[u8], schemes: &[SignatureScheme]) -> PublicKeyResult {
        self.public_keys_as(self.user, vk, schemes)
    }

    fn public_keys_as(&self, sender: Principal, vk: &[u8], schemes: &[SignatureScheme]) -> PublicKeyResult {
        let request = PublicKeyRequest {
            vk: bytes(vk),
            schemes: schemes.to_vec(),
        };
        update_candid_as::<_, (PublicKeyResult,)>(&self.pic, self.id, sender, "public_keys", (request,))
            .unwrap()
            .0
    }

    fn public_key(&self, vk: &[u8], scheme: SignatureScheme) -> Result<ByteBuf, Error> {
        self.public_key_as(self.user, vk, scheme)
    }

    fn public_key_as(&self, sender: Principal, vk: &[u8], scheme: SignatureScheme) -> Result<ByteBuf, Error> {
        self.public_keys_as(sender, vk, &[scheme]).map(|keys| {
            let [key] = <[ByteBuf; 1]>::try_from(keys).expect("one scheme returns one public key");
            key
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
    fn prove(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        public_input: Option<String>,
        scheme: SignatureScheme,
    ) -> RunResult {
        self.prove_with(vk, nonce, private_input, public_input, &[scheme])
    }

    fn prove_with(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        public_input: Option<String>,
        schemes: &[SignatureScheme],
    ) -> RunResult {
        self.run(self.sealed_request_with(vk, nonce, private_input, public_input, schemes))
    }

    fn sealed_request(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        public_input: Option<String>,
        scheme: SignatureScheme,
    ) -> RunRequest {
        self.sealed_request_with(vk, nonce, private_input, public_input, &[scheme])
    }

    fn sealed_request_with(
        &self,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        public_input: Option<String>,
        schemes: &[SignatureScheme],
    ) -> RunRequest {
        self.sealed_for(self.user, vk, nonce, private_input, public_input, schemes)
    }

    /// Prepares as the funded user. The encryption key does not depend on the caller; the
    /// ciphertext is bound to `sender`, who must be the principal that calls `run`.
    fn sealed_request_as(
        &self,
        sender: Principal,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        public_input: Option<String>,
        scheme: SignatureScheme,
    ) -> RunRequest {
        self.sealed_for(sender, vk, nonce, private_input, public_input, &[scheme])
    }

    fn sealed_for(
        &self,
        sender: Principal,
        vk: &[u8; 32],
        nonce: &[u8; 32],
        private_input: &[u8],
        public_input: Option<String>,
        schemes: &[SignatureScheme],
    ) -> RunRequest {
        let PrepareResponse { encryption_key } = self.prepare(vk, nonce).expect("the module is deployed");
        RunRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
            encrypted_input: bytes(&seal(&encryption_key, vk, nonce, &sender, private_input)),
            public_input,
            schemes: schemes.to_vec(),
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

/// The HPKE info from before the caller was bound. The legacy canister opens with this.
fn seal_legacy(encryption_key: &[u8], vk: &[u8; 32], nonce: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let public_key = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(encryption_key).unwrap();
    let info = [b"teevm/v0/private-input".as_slice(), vk, nonce].concat();
    let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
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

/// `m` from DESIGN.md, built here rather than by `signing::statement`.
fn statement_from_spec(scheme: SignatureScheme, vk: &[u8; 32], public_input: Option<&[u8]>, stdout: &[u8]) -> [u8; 32] {
    let scheme_id: &[u8] = match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => b"ecdsa-secp256k1",
        SignatureScheme::Schnorr_Secp256k1 => b"schnorr-secp256k1",
        SignatureScheme::Ed25519 => b"ed25519",
        SignatureScheme::Falcon_1024 => b"falcon-1024",
    };
    let mut public_bytes = vec![u8::from(public_input.is_some())];
    if let Some(bytes) = public_input {
        public_bytes.extend_from_slice(bytes);
    }
    let mut preimage = Vec::new();
    for field in [
        b"teevm/v0/sig".as_slice(),
        scheme_id,
        vk.as_slice(),
        Sha256::digest(&public_bytes).as_slice(),
        Sha256::digest(stdout).as_slice(),
    ] {
        preimage.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        preimage.extend_from_slice(field);
    }
    Sha256::digest(&preimage).into()
}

fn vk_of(response: &DeployResponse) -> [u8; 32] {
    response.vk.as_slice().try_into().expect("vk is 32 bytes")
}

fn deployed_vk(teevm: &TeeVm, wasm: &[u8]) -> [u8; 32] {
    vk_of(&teevm.deploy(wasm).unwrap())
}

fn scheme_key<'a>(response: &'a DeployResponse, scheme: SignatureScheme) -> &'a [u8] {
    response
        .public_keys
        .iter()
        .find(|key| key.scheme == scheme)
        .unwrap_or_else(|| panic!("deploy did not return {scheme:?}"))
        .public_key
        .as_slice()
}

fn assert_signed(
    scheme: SignatureScheme,
    public_key: &[u8],
    vk: &[u8; 32],
    public_input: Option<&[u8]>,
    response: &RunResponse,
) {
    let [signature] = response.signatures.as_slice() else {
        panic!(
            "{scheme:?} should return one signature, got {}",
            response.signatures.len()
        );
    };
    let message = statement_from_spec(scheme, vk, public_input, &response.committed);
    assert_eq!(
        message,
        signing::statement(scheme, vk, public_input, &response.committed),
        "{scheme:?} statement helper drifted from the spec"
    );
    assert!(!signature.is_empty(), "{scheme:?} signature is empty");
    assert!(
        signing::verify(scheme, public_key, &message, signature),
        "{scheme:?} signature does not verify over the documented statement"
    );
    if response.committed.as_slice() != message {
        assert!(
            !signing::verify(scheme, public_key, &response.committed, signature),
            "{scheme:?} still signs raw stdout"
        );
    }
}

fn expected_public_key_len(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => 33,
        SignatureScheme::Schnorr_Secp256k1 => 32,
        SignatureScheme::Ed25519 => 32,
        SignatureScheme::Falcon_1024 => 1793,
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

/// `run` on the previous canister takes one scheme in a field still named `algorithm`, and
/// returns that signature with the public key. The field name is the old Candid label, so an
/// upgrade test can call that canister.
#[derive(CandidType, Deserialize, Clone, Debug)]
struct LegacyRunRequest {
    vk: ByteBuf,
    nonce: ByteBuf,
    encrypted_input: ByteBuf,
    public_input: Option<String>,
    algorithm: SignatureScheme,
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
    scheme: SignatureScheme,
) -> LegacyRunResponse {
    let PrepareResponse { encryption_key } = teevm.prepare(vk, nonce).expect("the module is deployed");
    let request = LegacyRunRequest {
        vk: bytes(vk),
        nonce: bytes(nonce),
        encrypted_input: bytes(&seal_legacy(&encryption_key, vk, nonce, private_input)),
        public_input: None,
        algorithm: scheme,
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
        teevm.public_key(&absent, SignatureScheme::Ed25519),
        Err(Error::ModuleNotFound)
    );

    let deployed = teevm.deploy(&guest).unwrap();
    let vk = vk_of(&deployed);
    assert_eq!(vk, module_hash(&guest));
    assert_eq!(teevm.deploy(&guest).unwrap(), deployed);

    let lengths = [33, 32, 32, 1793];
    assert_eq!(deployed.public_keys.len(), SignatureScheme::ALL.len());
    for (key, (scheme, length)) in deployed
        .public_keys
        .iter()
        .zip(SignatureScheme::ALL.into_iter().zip(lengths))
    {
        assert_eq!(key.scheme, scheme);
        assert_eq!(key.public_key.len(), length, "{scheme:?}");
        assert_eq!(teevm.public_key(&vk, scheme).unwrap(), key.public_key);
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
            public_input: None,
            schemes: vec![SignatureScheme::Ed25519],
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
        let public_key = scheme_key(&deployed, scheme);
        let public_input = hex::encode(digest);
        let response = teevm
            .prove(&vk, &[3; 32], SECRET, Some(public_input.clone()), scheme)
            .unwrap();
        assert_eq!(response.committed.as_slice(), digest.as_slice());
        assert_signed(scheme, public_key, &vk, Some(digest.as_slice()), &response);
        let hex_text_message = statement_from_spec(scheme, &vk, Some(public_input.as_bytes()), &response.committed);
        assert!(
            !signing::verify(scheme, public_key, &hex_text_message, &response.signatures[0]),
            "{scheme:?} committed the hex text instead of the decoded bytes"
        );

        // The nonce is not part of the statement, so a different nonce signs the same bytes.
        let again = teevm
            .prove(&vk, &[4; 32], SECRET, Some(public_input.clone()), scheme)
            .unwrap();
        assert_eq!(again.committed, response.committed);
        assert_eq!(again.signatures, response.signatures, "{scheme:?}");
        assert_signed(scheme, public_key, &vk, Some(digest.as_slice()), &again);

        let without = teevm.prove(&vk, &[8; 32], SECRET, None, scheme).unwrap();
        assert_eq!(without.committed, response.committed);
        assert_ne!(without.signatures, response.signatures, "{scheme:?}");
        assert_signed(scheme, public_key, &vk, None, &without);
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
    public_input: Option<String>,
    schemes: Vec<UnknownScheme>,
}

#[derive(CandidType)]
struct UnknownPublicKeyRequest {
    vk: ByteBuf,
    schemes: Vec<UnknownScheme>,
}

#[test]
fn run_signs_each_requested_scheme_over_the_same_stdout() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&sha256_guest()).unwrap();
    let vk = vk_of(&deployed);
    let digest = Sha256::digest(SECRET);
    let public_input = Some(hex::encode(digest));
    let schemes = [
        SignatureScheme::Falcon_1024,
        SignatureScheme::Ed25519,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ecdsa_Secp256k1,
    ];

    let response = teevm
        .prove_with(&vk, &[51; 32], SECRET, public_input.clone(), &schemes)
        .unwrap();
    assert_eq!(response.committed.as_slice(), digest.as_slice());
    assert_eq!(response.signatures.len(), schemes.len());
    for (scheme, signature) in schemes.iter().zip(&response.signatures) {
        let message = statement_from_spec(*scheme, &vk, Some(digest.as_slice()), &response.committed);
        assert!(
            signing::verify(*scheme, scheme_key(&deployed, *scheme), &message, signature),
            "{scheme:?}"
        );
    }

    let empty = teevm.sealed_request_with(&vk, &[52; 32], SECRET, public_input, &[]);
    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.run(empty),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "an empty list does not start the guest and is not charged"
    );
    assert_eq!(
        teevm.run(RunRequest {
            vk: bytes(&[0xab; 32]),
            nonce: bytes(&[55; 32]),
            encrypted_input: ByteBuf::from(vec![]),
            public_input: None,
            schemes: vec![],
        }),
        Err(Error::InvalidArgument("schemes must name at least one".to_string())),
        "an empty list is rejected before the module is loaded"
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "rejecting an empty list for a missing module is not charged"
    );

    let repeated = vec![SignatureScheme::Falcon_1024; 4_000];
    let request = teevm.sealed_request_with(&vk, &[53; 32], SECRET, None, &repeated);
    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.run(request),
        Err(Error::InvalidArgument("scheme falcon-1024 is repeated".to_string()))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "a repeated scheme does not start the guest"
    );

    let balance = teevm.credits(teevm.user).unwrap();
    let unknown = UnknownRunRequest {
        vk: bytes(&vk),
        nonce: bytes(&[54; 32]),
        encrypted_input: ByteBuf::from(vec![]),
        public_input: None,
        schemes: vec![UnknownScheme::NotAScheme],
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
fn public_keys_follow_the_requested_schemes() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&sha256_guest()).unwrap();
    let vk = vk_of(&deployed);
    let schemes = [
        SignatureScheme::Falcon_1024,
        SignatureScheme::Ed25519,
        SignatureScheme::Schnorr_Secp256k1,
        SignatureScheme::Ecdsa_Secp256k1,
    ];

    let before = teevm.credits(teevm.user).unwrap();
    let keys = teevm.public_keys(&vk, &schemes).unwrap();
    assert_eq!(before - teevm.credits(teevm.user).unwrap(), cents(1));
    assert_eq!(keys.len(), schemes.len());
    for (scheme, key) in schemes.iter().zip(&keys) {
        assert_eq!(key.as_slice(), scheme_key(&deployed, *scheme), "{scheme:?}");
    }

    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.public_keys(&vk, &[]),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "an empty list does not read a key and is not charged"
    );

    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.public_keys(&vk, &[SignatureScheme::Ed25519; 4_000]),
        Err(Error::InvalidArgument("scheme ed25519 is repeated".to_string()))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "a repeated scheme does not read a key and is not charged"
    );
    assert_eq!(
        teevm.public_keys(
            &[0xab; 32],
            &[SignatureScheme::Falcon_1024, SignatureScheme::Falcon_1024],
        ),
        Err(Error::InvalidArgument("scheme falcon-1024 is repeated".to_string())),
        "a repeated scheme is rejected before the module is loaded"
    );
    assert_eq!(
        teevm.public_keys(&[0xab; 32], &[]),
        Err(Error::InvalidArgument("schemes must name at least one".to_string())),
        "an empty list is rejected before the module is loaded"
    );

    let balance = teevm.credits(teevm.user).unwrap();
    let unknown = UnknownPublicKeyRequest {
        vk: bytes(&vk),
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
fn a_repeated_scheme_is_rejected_uncharged() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let request = teevm.sealed_request_with(
        &vk,
        &[56; 32],
        SECRET,
        None,
        &[
            SignatureScheme::Ed25519,
            SignatureScheme::Falcon_1024,
            SignatureScheme::Ed25519,
        ],
    );
    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.run(request),
        Err(Error::InvalidArgument("scheme ed25519 is repeated".to_string()))
    );
    assert_eq!(
        teevm.credits(teevm.user),
        Some(balance),
        "a repeated scheme is not charged"
    );
}

#[test]
fn run_rejects_bad_inputs() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let nonce = [5; 32];
    let scheme = SignatureScheme::Ed25519;

    let other_digest = hex::encode(Sha256::digest(b"another preimage"));
    assert_eq!(
        teevm.prove(&vk, &nonce, SECRET, Some(other_digest), scheme),
        Err(Error::PublicInputMismatch)
    );
    assert!(matches!(
        teevm.prove(&vk, &nonce, SECRET, Some("not hex".to_string()), scheme),
        Err(Error::InvalidArgument(_))
    ));

    let encryption_key = teevm.prepare(&vk, &nonce).unwrap().encryption_key;
    let sealed = bytes(&seal(&encryption_key, &vk, &nonce, &teevm.user, SECRET));
    let request = |vk: &[u8; 32], nonce: &[u8; 32]| RunRequest {
        vk: bytes(vk),
        nonce: bytes(nonce),
        encrypted_input: sealed.clone(),
        public_input: None,
        schemes: vec![scheme],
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

    let hashed = teevm.prove(&vk_of(&sha256), &[7; 32], SECRET, None, scheme).unwrap();
    let echoed = teevm
        .prove(&vk_of(&cat), &[7; 32], SECRET, Some(hex::encode(SECRET)), scheme)
        .unwrap();

    assert_eq!(echoed.committed.as_slice(), SECRET);
    assert_signed(scheme, scheme_key(&cat, scheme), &vk_of(&cat), Some(SECRET), &echoed);
    assert_signed(scheme, scheme_key(&sha256, scheme), &vk_of(&sha256), None, &hashed);
    assert_ne!(scheme_key(&cat, scheme), scheme_key(&sha256, scheme));
}

#[test]
fn reusing_a_nonce_with_other_input_draws_other_randomness() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(XOR_PAD).unwrap());
    let nonce = [11; 32];
    let padded = |private_input: &[u8]| {
        teevm
            .prove(&vk, &nonce, private_input, None, SignatureScheme::Ed25519)
            .unwrap()
            .committed
            .into_vec()
    };

    let victim = padded(SECRET);
    assert_ne!(victim, SECRET);
    assert_eq!(padded(SECRET), victim, "the same inputs must draw the same bytes");
    assert_eq!(
        teevm
            .prove(&vk, &[12; 32], SECRET, None, SignatureScheme::Ed25519)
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
        let response = teevm.prove(&vk, &nonce, b"", None, SignatureScheme::Ed25519).unwrap();
        assert_eq!(response.committed.as_slice(), [0; 32]);
        teevm.pic.advance_time(Duration::from_secs(3600));
    }
}

#[test]
fn a_guest_that_never_returns_is_rejected_and_keeps_the_reservation() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(SPIN).unwrap());
    let before = teevm.credits(teevm.user).unwrap();
    let request = teevm.sealed_request(&vk, &[8; 32], b"", None, SignatureScheme::Ed25519);

    // prepare inside sealed_request already charged $0.01.
    let prepared = teevm.credits(teevm.user).unwrap();
    assert_eq!(prepared, before - cents(1));
    assert_instruction_limit(&teevm.run_raw(teevm.user, request).unwrap_err());
    assert_eq!(
        teevm.credits(teevm.user),
        Some(prepared - run_cap()),
        "the instruction limit never reaches a credit, so the reservation stands"
    );
}

#[test]
fn modules_keys_and_encryption_keys_survive_upgrade() {
    let teevm = TeeVm::install();
    let deployed = teevm.deploy(&sha256_guest()).unwrap();
    let vk = vk_of(&deployed);
    let nonce = [9; 32];
    let schemes = [SignatureScheme::Ed25519, SignatureScheme::Falcon_1024];
    let before = schemes.map(|scheme| teevm.prove(&vk, &nonce, SECRET, None, scheme).unwrap());
    let encryption_key = teevm.prepare(&vk, &nonce).unwrap();

    teevm.upgrade(encode_one(init_args()).unwrap()).unwrap();
    teevm.upgrade(encode_one(None::<InitArgs>).unwrap()).unwrap();

    assert_eq!(teevm.prepare(&vk, &nonce).unwrap(), encryption_key);
    for scheme in SignatureScheme::ALL {
        assert_eq!(
            teevm.public_key(&vk, scheme).unwrap().as_slice(),
            scheme_key(&deployed, scheme),
            "{scheme:?} key changed"
        );
    }
    for (scheme, before) in schemes.into_iter().zip(before) {
        let after = teevm.prove(&vk, &nonce, SECRET, None, scheme).unwrap();
        assert_eq!(after.signatures, before.signatures, "{scheme:?}");
        assert_signed(scheme, scheme_key(&deployed, scheme), &vk, None, &after);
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
        for scheme in SignatureScheme::ALL {
            let public_key = teevm.public_key(&vk, scheme).unwrap();
            assert_eq!(public_key.len(), expected_public_key_len(scheme), "{scheme:?}");
            let response = teevm.prove(&vk, &[21; 32], SECRET, None, scheme).unwrap();
            assert_signed(scheme, &public_key, &vk, None, &response);
        }
    }
    assert_eq!(
        teevm
            .prove(&sha256, &[21; 32], SECRET, None, SignatureScheme::Ed25519)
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
    let kept = SignatureScheme::Ed25519;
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
    assert_ne!(after.signatures, vec![before.signature.clone()]);
    assert_signed(kept, &before.public_key, &vk, None, &after);

    for scheme in SignatureScheme::ALL {
        if scheme == kept {
            continue;
        }
        let public_key = teevm.public_key(&vk, scheme).unwrap();
        assert_eq!(public_key.len(), expected_public_key_len(scheme), "{scheme:?}");
        assert_ne!(public_key, before.public_key);
        let response = teevm.prove(&vk, &[23; 32], SECRET, None, scheme).unwrap();
        assert_signed(scheme, &public_key, &vk, None, &response);
    }
}

#[test]
fn anonymous_callers_are_refused() {
    let teevm = TeeVm::install();
    let anonymous = Principal::anonymous();
    let guest = sha256_guest();
    let vk = deployed_vk(&teevm, &guest);
    let nonce = [30; 32];
    let request = teevm.sealed_request(&vk, &nonce, SECRET, None, SignatureScheme::Ed25519);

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
    let request = teevm.sealed_request_as(stranger, &vk, &nonce, SECRET, None, scheme);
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

    let request = teevm.sealed_request_as(alice, &vk, &nonce, SECRET, None, scheme);
    let first = teevm.run_as(alice, request.clone()).unwrap();
    assert_eq!(first.committed.as_slice(), Sha256::digest(SECRET).as_slice());
    assert_signed(scheme, &teevm.public_key(&vk, scheme).unwrap(), &vk, None, &first);

    let bob_before = teevm.credits(bob).unwrap();
    assert_eq!(teevm.run_as(bob, request.clone()), Err(Error::DecryptionFailed));
    let count = recorded_run_instructions(&teevm);
    let bob_paid = bob_before - teevm.credits(bob).unwrap();
    assert_eq!(bob_paid, i128::from(PRICES.run(count)), "count {count}");
    assert!(
        bob_paid > cents(10) && bob_paid < run_cap(),
        "a ciphertext sealed for someone else is charged base plus instructions and refunded ({bob_paid})"
    );

    // The same principal may submit the ciphertext again. The guest is deterministic, so the
    // statement, and the signature, match. teeVM does not record the nonce.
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
        encrypted_input: bytes(&seal_legacy(&encryption_key, &vk, &nonce, SECRET)),
        public_input: None,
        schemes: vec![SignatureScheme::Ed25519],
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
fn public_input_matches_decoded_bytes_not_hex_text() {
    let teevm = TeeVm::install();
    let cat = teevm.deploy(&wat::parse_str(CAT).unwrap()).unwrap();
    let cat_vk = vk_of(&cat);
    let echo_argv1 = wat::parse_str(
        r#"(module
            (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (local $ptr i32) (local $len i32)
                (drop (call $sizes (i32.const 0) (i32.const 4)))
                (drop (call $args (i32.const 16) (i32.const 256)))
                (local.set $ptr (i32.load (i32.const 20)))
                (local.set $len (i32.sub (i32.sub (i32.load (i32.const 4)) (i32.sub (local.get $ptr) (i32.const 256))) (i32.const 1)))
                (i32.store (i32.const 8) (local.get $ptr))
                (i32.store (i32.const 12) (local.get $len))
                (drop (call $fd_write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 0)))))"#,
    )
    .unwrap();
    let argv_vk = deployed_vk(&teevm, &echo_argv1);

    let scheme = SignatureScheme::Ed25519;
    let decoded = b"\xde\xad\xbe\xef";
    let hex_text = hex::encode(decoded);

    let ok = teevm
        .prove(&cat_vk, &[0x72; 32], decoded, Some(hex_text.clone()), scheme)
        .unwrap();
    assert_eq!(ok.committed.as_slice(), decoded);
    assert_signed(scheme, scheme_key(&cat, scheme), &cat_vk, Some(decoded), &ok);

    assert_eq!(
        teevm.prove(
            &cat_vk,
            &[0x73; 32],
            hex_text.as_bytes(),
            Some(hex_text.clone()),
            scheme
        ),
        Err(Error::PublicInputMismatch),
        "printing the hex text must fail the decoded-bytes stdout check"
    );
    assert_eq!(
        teevm.prove(&argv_vk, &[0x74; 32], b"", Some(hex_text), scheme),
        Err(Error::PublicInputMismatch),
        "echoing argv[1] hex text must fail the decoded-bytes stdout check"
    );
}

#[test]
fn uppercase_hex_public_input_is_rejected_uncharged() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &sha256_guest());
    let upper = hex::encode(Sha256::digest(SECRET)).to_ascii_uppercase();
    assert!(
        upper.bytes().any(|byte| byte.is_ascii_uppercase()),
        "the digest hex must contain a letter so this is not the lowercase form: {upper}"
    );
    let request = teevm.sealed_request(&vk, &[0x71; 32], SECRET, Some(upper), SignatureScheme::Ed25519);
    let balance = teevm.credits(teevm.user).unwrap();
    assert_eq!(
        teevm.run(request),
        Err(Error::InvalidArgument("public_input must be lowercase hex".to_string()))
    );
    assert_eq!(teevm.credits(teevm.user), Some(balance), "uppercase hex is not charged");
}

#[test]
fn oversized_stdout_is_output_too_large() {
    let teevm = TeeVm::install();
    // 1025 writes of 1024 bytes is past the 1 MiB stdout cap.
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
    let request = teevm.sealed_request(&vk, &[0x73; 32], b"", None, SignatureScheme::Ed25519);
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
    assert_eq!(charged(), cents(1));
    teevm.public_keys_as(alice, &vk, &SignatureScheme::ALL).unwrap();
    assert_eq!(charged(), cents(1), "several schemes cost the same $0.01");
    assert_eq!(
        teevm.public_keys_as(alice, &vk, &[]),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert_eq!(charged(), 0, "an empty list is not charged");

    let request = |private_input: &[u8]| RunRequest {
        vk: bytes(&vk),
        nonce: bytes(&nonce),
        encrypted_input: bytes(&seal(&encryption_key, &vk, &nonce, &alice, private_input)),
        public_input: None,
        schemes: vec![scheme],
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
    let request = teevm.sealed_request_as(alice, &spin, &nonce, b"", None, scheme);
    charged();
    assert_instruction_limit(&teevm.run_raw(alice, request).unwrap_err());
    assert_eq!(
        charged(),
        run_cap(),
        "a guest that hits the instruction limit keeps the reservation"
    );
}

#[test]
fn a_prepare_that_would_go_negative_writes_nothing() {
    let teevm = TeeVm::install();
    let alice = principal(0x62);
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let nonce = [33; 32];
    let request = teevm.sealed_request_as(alice, &vk, &nonce, SECRET, None, SignatureScheme::Ed25519);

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
    let alice_request = teevm.sealed_request_as(alice, &spin, &nonce, b"", None, SignatureScheme::Ed25519);
    let bob_request = teevm.sealed_request_as(bob, &spin, &nonce, b"", None, SignatureScheme::Ed25519);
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
    assert_instruction_limit(first.as_ref().unwrap_err());
    assert_instruction_limit(second.as_ref().unwrap_err());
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
    let request = teevm.sealed_request_as(alice, &spin, &nonce, b"", None, SignatureScheme::Ed25519);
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
    let request = teevm.sealed_request_as(alice, &spin, &nonce, b"", None, SignatureScheme::Ed25519);

    teevm.grant(bob, reservation()).unwrap();
    let before = teevm.credits(bob).unwrap();
    assert_eq!(
        teevm
            .run_as(
                bob,
                teevm.sealed_request_as(bob, &vk, &nonce, SECRET, None, SignatureScheme::Ed25519)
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
    assert_instruction_limit(&teevm.run_raw(alice, request.clone()).unwrap_err());
    assert_eq!(
        teevm.credits(alice),
        Some(0),
        "the reservation lands on zero, and the instruction limit keeps it"
    );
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
    let request = |vk: &[u8; 32]| teevm.sealed_request_as(alice, vk, &nonce, SECRET, None, scheme);
    let start = teevm.credits(alice).unwrap();

    let not_hex = RunRequest {
        public_input: Some("not hex".to_string()),
        ..request(&cat)
    };
    assert!(matches!(teevm.run_as(alice, not_hex), Err(Error::InvalidArgument(_))));
    let missing = RunRequest {
        vk: bytes(&[9; 32]),
        ..request(&cat)
    };
    assert_eq!(teevm.run_as(alice, missing), Err(Error::ModuleNotFound));
    assert_eq!(teevm.public_key_as(alice, &[9; 32], scheme), Err(Error::ModuleNotFound));
    assert_eq!(
        teevm.public_keys_as(alice, &cat, &[scheme, scheme]),
        Err(Error::InvalidArgument("scheme ed25519 is repeated".to_string()))
    );
    assert_eq!(
        teevm.public_keys_as(alice, &cat, &[]),
        Err(Error::InvalidArgument("schemes must name at least one".to_string()))
    );
    assert_eq!(
        teevm.run_as(
            alice,
            RunRequest {
                schemes: vec![],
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
    let mismatch = RunRequest {
        public_input: Some(hex::encode(b"not the secret")),
        ..request(&cat)
    };
    assert_eq!(teevm.run_as(alice, mismatch), Err(Error::PublicInputMismatch));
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
    // The spin spends the reservation, so it goes last.
    assert_instruction_limit(&teevm.run_raw(alice, request(&spin)).unwrap_err());
    assert_eq!(charged(), run_cap());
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
    let request = teevm.sealed_request(&vk, &[39; 32], SECRET, None, SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user);

    teevm.pic.stop_canister(teevm.ledger, Some(teevm.controller)).unwrap();
    assert!(
        matches!(teevm.run(request.clone()), Err(Error::BillingFailed(_))),
        "the ledger does not answer, so the guest does not start"
    );
    teevm.pic.start_canister(teevm.ledger, Some(teevm.controller)).unwrap();

    // Anyone may read a balance, but only teeVM may charge.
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
    let request = teevm.sealed_request_as(alice, &vk, &[47; 32], SECRET, None, SignatureScheme::Ed25519);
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

/// The instruction count `run` priced, from its log line.
fn recorded_run_instructions(teevm: &TeeVm) -> u64 {
    let logs = teevm
        .pic
        .fetch_canister_logs(teevm.id, teevm.controller)
        .expect("canister logs");
    for record in logs.iter().rev() {
        let text = String::from_utf8_lossy(&record.content);
        if let Some(count) = text.strip_prefix("run instructions ") {
            return count.trim().parse().expect(count);
        }
    }
    panic!("run did not record an instruction count: {logs:?}");
}

#[test]
fn a_finished_run_charges_exactly_the_recorded_instruction_count() {
    let teevm = TeeVm::install();
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    // The priced count is performance_counter(0) for the execution after the charge await,
    // which loads and runs the guest, up to the credit await.
    let request = teevm.sealed_request(&vk, &[44; 32], SECRET, None, SignatureScheme::Ed25519);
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
fn an_older_ledger_keeps_the_reservation() {
    let teevm = TeeVm::install_with(canister_wasm(), ledger_base_wasm());
    let vk = deployed_vk(&teevm, &wat::parse_str(CAT).unwrap());
    let request = teevm.sealed_request(&vk, &[45; 32], SECRET, None, SignatureScheme::Ed25519);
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
    // `_start` is the Wasm start function. `proc_exit(0)` used to be swallowed as a setup error.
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
    let request = teevm.sealed_request(&vk, &[46; 32], b"", None, SignatureScheme::Ed25519);
    let before = teevm.credits(teevm.user).unwrap();

    assert_eq!(teevm.run(request).unwrap().committed.as_slice(), b"A");
    let count = recorded_run_instructions(&teevm);
    let paid = before - teevm.credits(teevm.user).unwrap();
    assert_eq!(paid, i128::from(PRICES.run(count)), "count {count}");
    assert!(paid < run_cap(), "proc_exit(0) is refunded down from the reservation");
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
        public_input: None,
        schemes: vec![SignatureScheme::Ed25519],
    };

    // Charge runs before decrypt: a caller below the reservation gets BillingFailed, not
    // DecryptionFailed, and pays nothing.
    let short = reservation() - 1;
    teevm.grant(alice, short).unwrap();
    assert_eq!(teevm.run_as(alice, bad_request.clone()), Err(uncovered()));
    assert_eq!(teevm.credits(alice), Some(i128::from(short)));

    // Once the reservation fits, decrypt runs once after the charge, fails without loading the
    // guest, and credits back the unused part of the reservation.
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
