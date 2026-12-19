//! wasm32-unknown-unknown guest for the Go teeVM client.
//!
//! Input and output use one length-prefixed binary encoding: little-endian integers,
//! blobs as `u32` length plus bytes, strings as UTF-8 blobs, optional blobs as a
//! `u8` present flag. The Go host uses the same encoding.
//!
//! `call` returns `(out_ptr << 32) | out_len`. On error it returns 0 and stores a
//! structured last-error blob: `u32` code, message blob, optional encryption key,
//! canister or ledger variant blob.

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
use ic_dummy_getrandom_for_wasm as _;

mod codec;
mod ic;
mod identity;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

use candid::{Principal, encode_args};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_core::{
    ArgumentError, CERTIFICATE_MAX_AGE, ClientError, Error as CanisterError, LedgerError, MAINNET_ROOT_KEY,
    ModuleMetadata, ModuleMetadataRequest, ModuleMetadataResult, PrepareRequest, PrepareResult, Prices,
    PublicKeyRequest, PublicKeyResult, RootKey, RunRequest, RunResult, SignatureScheme, SigningNonce, Vk,
    check_against_stored, ecdsa_prehash_is_zero, immutable, module_hash, seal, signed_message, updatable_first,
    updatable_replace, updatable_vk, verify_attestation_key, verify_public_keys, verify_stdout,
};

use crate::codec::{Reader, Writer};
use crate::ic::{CallReply, RequestStatus};
use crate::identity::Identity;

const OP_SET_IDENTITY: i32 = 1;
const OP_IDENTITY_PRINCIPAL: i32 = 2;
const OP_IDENTITY_DER: i32 = 3;
const OP_SIGN: i32 = 4;
const OP_SET_ROOT_KEY: i32 = 5;
const OP_ENCODE_QUERY: i32 = 6;
const OP_ENCODE_CALL: i32 = 7;
const OP_ENCODE_READ_STATE: i32 = 8;
const OP_DECODE_QUERY: i32 = 9;
const OP_DECODE_CALL: i32 = 10;
const OP_DECODE_READ_STATE: i32 = 11;
const OP_REQUEST_STATUS: i32 = 12;
const OP_CANDID_EMPTY: i32 = 13;
const OP_CANDID_PRINCIPAL: i32 = 14;
const OP_DECODE_PRICES: i32 = 15;
const OP_DECODE_BALANCE: i32 = 16;
const OP_ENCODE_METADATA: i32 = 17;
const OP_DECODE_METADATA: i32 = 18;
const OP_DECODE_ATTESTATION_KEY: i32 = 19;
const OP_ENCODE_PUBLIC_KEYS: i32 = 20;
const OP_DECODE_PUBLIC_KEYS: i32 = 21;
const OP_ENCODE_PREPARE: i32 = 22;
const OP_DECODE_PREPARE: i32 = 23;
const OP_ENCODE_DEPLOY: i32 = 24;
const OP_DECODE_DEPLOY: i32 = 25;
const OP_ENCODE_RUN: i32 = 26;
const OP_DECODE_RUN: i32 = 27;
const OP_SEAL: i32 = 28;
const OP_IMMUTABLE: i32 = 29;
const OP_UPDATABLE_FIRST: i32 = 30;
const OP_UPDATABLE_REPLACE: i32 = 31;
const OP_CHECK_AGAINST_STORED: i32 = 32;
const OP_MODULE_HASH: i32 = 33;
const OP_SIGNED_MESSAGE: i32 = 34;
const OP_UPDATABLE_VK: i32 = 35;
const OP_VERIFY_ATTESTATION_KEY: i32 = 36;
const OP_VERIFY_PUBLIC_KEYS: i32 = 37;
const OP_VERIFY_STDOUT: i32 = 38;
const OP_PARSE_PRINCIPAL_TEXT: i32 = 39;
const OP_PARSE_PRINCIPAL_BYTES: i32 = 40;
const OP_PRINCIPAL_TEXT: i32 = 41;
const OP_MAINNET_ROOT_KEY: i32 = 42;
const OP_CERTIFICATE_MAX_AGE: i32 = 43;
const OP_ECDSA_PREHASH_IS_ZERO: i32 = 44;
const OP_ENCODE_PRICES: i32 = 45;
const OP_ENCODE_READ_PATHS: i32 = 46;
const OP_VERIFY_QUERY: i32 = 47;
const OP_CHECK_SECP256K1: i32 = 48;

const ERR_GENERIC: u16 = 1;
const ERR_ARGUMENT: u16 = 2;
const ERR_DECODE: u16 = 3;
const ERR_CANISTER: u16 = 4;
const ERR_PREPARE: u16 = 5;
const ERR_LEDGER: u16 = 6;
const ERR_SEAL: u16 = 7;
const ERR_VERIFICATION: u16 = 8;
const ERR_IDENTITY: u16 = 9;
const ERR_MODULE_NOT_FOUND: u16 = 11;

struct Guest {
    identity: Identity,
    root_key: RootKey,
    last_error: Vec<u8>,
}

impl Guest {
    fn new() -> Self {
        Self {
            identity: Identity::anonymous(),
            root_key: RootKey::mainnet(),
            last_error: Vec::new(),
        }
    }
}

fn guest() -> &'static Mutex<Guest> {
    static GUEST: OnceLock<Mutex<Guest>> = OnceLock::new();
    GUEST.get_or_init(|| Mutex::new(Guest::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: i32) -> i32 {
    let len = usize::try_from(len).unwrap_or(0);
    let mut buf = vec![0u8; len].into_boxed_slice();
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn dealloc(ptr: i32, len: i32) {
    if ptr == 0 || len <= 0 {
        return;
    }
    unsafe {
        drop(Vec::from_raw_parts(ptr as *mut u8, len as usize, len as usize));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn last_error_ptr() -> i32 {
    let guest = guest().lock().expect("guest");
    guest.last_error.as_ptr() as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn last_error_len() -> i32 {
    let guest = guest().lock().expect("guest");
    i32::try_from(guest.last_error.len()).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn call(op: i32, in_ptr: i32, in_len: i32) -> i64 {
    let input = if in_len <= 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(in_ptr as *const u8, in_len as usize) }
    };
    let mut guest = guest().lock().expect("guest");
    match dispatch(&mut guest, op, input) {
        Ok(output) => {
            guest.last_error.clear();
            let len = output.len();
            let ptr = alloc_bytes(&output);
            (((ptr as u32) as i64) << 32) | ((len as u32) as i64)
        }
        Err(error) => {
            guest.last_error = error.encode();
            0
        }
    }
}

fn alloc_bytes(bytes: &[u8]) -> i32 {
    let ptr = alloc(i32::try_from(bytes.len()).unwrap_or(0));
    if !bytes.is_empty() {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
        }
    }
    ptr
}

struct Fail {
    code: u16,
    message: String,
    encryption_key: Option<Vec<u8>>,
    variant: String,
}

impl Fail {
    fn new(code: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            encryption_key: None,
            variant: String::new(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Writer::new();
        out.u32(u32::from(self.code));
        out.string(&self.message);
        out.optional_blob(self.encryption_key.as_deref());
        out.string(&self.variant);
        out.into_bytes()
    }
}

fn dispatch(guest: &mut Guest, op: i32, input: &[u8]) -> Result<Vec<u8>, Fail> {
    let mut reader = Reader::new(input);
    let output = match op {
        OP_SET_IDENTITY => set_identity(guest, &mut reader)?,
        OP_IDENTITY_PRINCIPAL => guest.identity.sender().as_slice().to_vec(),
        OP_IDENTITY_DER => guest.identity.public_key_der().unwrap_or_default(),
        OP_SIGN => {
            let message = reader.blob().map_err(generic)?;
            reader.finish().map_err(generic)?;
            guest.identity.sign(message).map_err(identity)?.unwrap_or_default()
        }
        OP_SET_ROOT_KEY => {
            let bytes = reader.blob().map_err(generic)?;
            reader.finish().map_err(generic)?;
            guest.root_key = RootKey::from_der(bytes.to_vec()).map_err(argument)?;
            Vec::new()
        }
        OP_ENCODE_QUERY => encode_query(guest, &mut reader)?,
        OP_ENCODE_CALL => encode_call(guest, &mut reader)?,
        OP_ENCODE_READ_STATE => encode_read_state(guest, &mut reader)?,
        OP_ENCODE_READ_PATHS => encode_read_paths(guest, &mut reader)?,
        OP_DECODE_QUERY => decode_query(&mut reader)?,
        OP_VERIFY_QUERY => verify_query(guest, &mut reader)?,
        OP_CHECK_SECP256K1 => {
            let secret = reader.bytes32().map_err(generic)?;
            reader.finish().map_err(generic)?;
            Identity::secp256k1(secret).map_err(identity)?;
            Vec::new()
        }
        OP_DECODE_CALL => decode_call(&mut reader)?,
        OP_DECODE_READ_STATE => {
            let body = reader.blob().map_err(generic)?;
            reader.finish().map_err(generic)?;
            ic::decode_read_state(body).map_err(generic)?
        }
        OP_REQUEST_STATUS => request_status(guest, &mut reader)?,
        OP_CANDID_EMPTY => encode_args(()).map_err(|_| decode_fail())?,
        OP_CANDID_PRINCIPAL => {
            let principal = principal_bytes(reader.blob().map_err(generic)?)?;
            reader.finish().map_err(generic)?;
            encode_args((principal,)).map_err(|_| decode_fail())?
        }
        OP_DECODE_PRICES => decode_prices(&mut reader)?,
        OP_DECODE_BALANCE => decode_balance(&mut reader)?,
        OP_ENCODE_METADATA => {
            let vk = Vk::parse(reader.blob().map_err(generic)?).map_err(argument)?;
            reader.finish().map_err(generic)?;
            encode_one(&ModuleMetadataRequest {
                vk: ByteBuf::from(vk.as_bytes().to_vec()),
            })?
        }
        OP_DECODE_METADATA => decode_metadata(&mut reader)?,
        OP_DECODE_ATTESTATION_KEY => decode_attestation_key(&mut reader)?,
        OP_ENCODE_PUBLIC_KEYS => encode_public_keys(&mut reader)?,
        OP_DECODE_PUBLIC_KEYS => decode_public_keys(&mut reader)?,
        OP_ENCODE_PREPARE => encode_prepare(&mut reader)?,
        OP_DECODE_PREPARE => decode_prepare(&mut reader)?,
        OP_ENCODE_DEPLOY => encode_deploy(&mut reader)?,
        OP_DECODE_DEPLOY => decode_deploy(&mut reader)?,
        OP_ENCODE_RUN => encode_run(&mut reader)?,
        OP_DECODE_RUN => decode_run(&mut reader)?,
        OP_SEAL => seal_input(&mut reader)?,
        OP_IMMUTABLE => build_immutable(&mut reader)?,
        OP_UPDATABLE_FIRST => build_updatable_first(&mut reader)?,
        OP_UPDATABLE_REPLACE => build_updatable_replace(&mut reader)?,
        OP_CHECK_AGAINST_STORED => check_stored(&mut reader)?,
        OP_MODULE_HASH => module_hash(reader.blob().map_err(generic)?).to_vec(),
        OP_SIGNED_MESSAGE => signed_msg(&mut reader)?,
        OP_UPDATABLE_VK => {
            let scheme = parse_scheme(reader.string().map_err(generic)?)?;
            let key = reader.blob().map_err(generic)?;
            reader.finish().map_err(generic)?;
            updatable_vk(scheme, key).to_vec()
        }
        OP_VERIFY_ATTESTATION_KEY => verify_attestation(guest, &mut reader)?,
        OP_VERIFY_PUBLIC_KEYS => verify_keys(&mut reader)?,
        OP_VERIFY_STDOUT => verify_output(&mut reader)?,
        OP_PARSE_PRINCIPAL_TEXT => {
            let text = reader.string().map_err(generic)?;
            reader.finish().map_err(generic)?;
            Principal::from_text(text)
                .map_err(|error| Fail::new(ERR_ARGUMENT, error.to_string()))?
                .as_slice()
                .to_vec()
        }
        OP_PARSE_PRINCIPAL_BYTES => {
            let bytes = reader.blob().map_err(generic)?;
            reader.finish().map_err(generic)?;
            principal_bytes(bytes)?.as_slice().to_vec()
        }
        OP_PRINCIPAL_TEXT => {
            let principal = principal_bytes(reader.blob().map_err(generic)?)?;
            reader.finish().map_err(generic)?;
            principal.to_text().into_bytes()
        }
        OP_MAINNET_ROOT_KEY => MAINNET_ROOT_KEY.to_vec(),
        OP_CERTIFICATE_MAX_AGE => CERTIFICATE_MAX_AGE.to_le_bytes().to_vec(),
        OP_ECDSA_PREHASH_IS_ZERO => {
            let bytes = reader.blob().map_err(generic)?;
            reader.finish().map_err(generic)?;
            vec![u8::from(ecdsa_prehash_is_zero(bytes))]
        }
        OP_ENCODE_PRICES => encode_prices(&mut reader)?,
        _ => return Err(Fail::new(ERR_GENERIC, format!("unknown wasm op {op}"))),
    };
    Ok(output)
}

fn set_identity(guest: &mut Guest, reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let kind = reader.u8().map_err(generic)?;
    guest.identity = match kind {
        0 => {
            reader.finish().map_err(generic)?;
            Identity::anonymous()
        }
        1 => {
            let seed = reader.bytes32().map_err(generic)?;
            reader.finish().map_err(generic)?;
            Identity::ed25519(seed)
        }
        2 => {
            let secret = reader.bytes32().map_err(generic)?;
            reader.finish().map_err(generic)?;
            Identity::secp256k1(secret).map_err(identity)?
        }
        _ => return Err(Fail::new(ERR_IDENTITY, "unknown identity kind")),
    };
    Ok(Vec::new())
}

fn encode_query(guest: &Guest, reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let canister = principal_bytes(reader.blob().map_err(generic)?)?;
    let method = reader.string().map_err(generic)?;
    let args = reader.blob().map_err(generic)?;
    let expiry = reader.u64().map_err(generic)?;
    let nonce = reader.blob().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let (envelope, request_id) =
        ic::encode_query(&guest.identity, canister, method, args, expiry, nonce).map_err(generic)?;
    pack_envelope(envelope, request_id)
}

fn encode_call(guest: &Guest, reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let canister = principal_bytes(reader.blob().map_err(generic)?)?;
    let method = reader.string().map_err(generic)?;
    let args = reader.blob().map_err(generic)?;
    let expiry = reader.u64().map_err(generic)?;
    let nonce = reader.blob().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let (envelope, request_id) =
        ic::encode_call(&guest.identity, canister, method, args, expiry, nonce).map_err(generic)?;
    pack_envelope(envelope, request_id)
}

fn encode_read_state(guest: &Guest, reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let request_id = reader.bytes32().map_err(generic)?;
    let expiry = reader.u64().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let (envelope, read_id) = ic::encode_read_state(&guest.identity, &request_id, expiry).map_err(generic)?;
    pack_envelope(envelope, read_id)
}

fn encode_read_paths(guest: &Guest, reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let path_count = reader.u32().map_err(generic)?;
    let mut paths = Vec::new();
    for _ in 0..path_count {
        let label_count = reader.u32().map_err(generic)?;
        let mut path = Vec::new();
        for _ in 0..label_count {
            path.push(reader.blob().map_err(generic)?.to_vec());
        }
        paths.push(path);
    }
    let expiry = reader.u64().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let (envelope, read_id) = ic::encode_read_paths(&guest.identity, paths, expiry).map_err(generic)?;
    pack_envelope(envelope, read_id)
}

fn pack_envelope(envelope: Vec<u8>, request_id: [u8; 32]) -> Result<Vec<u8>, Fail> {
    let mut out = Writer::new();
    out.blob(&envelope);
    out.blob(&request_id);
    Ok(out.into_bytes())
}

fn decode_query(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let body = reader.blob().map_err(generic)?;
    reader.finish().map_err(generic)?;
    match ic::decode_query(body).map_err(generic)? {
        Ok(reply) => Ok(reply),
        Err(message) => Err(Fail::new(ERR_GENERIC, message)),
    }
}

fn verify_query(guest: &Guest, reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let body = reader.blob().map_err(generic)?;
    let request_id = reader.blob().map_err(generic)?;
    let certificate = reader.blob().map_err(generic)?;
    let canister = principal_bytes(reader.blob().map_err(generic)?)?;
    let root_bytes = reader.blob().map_err(generic)?;
    let now_ns = reader.u128().map_err(generic)?;
    let max_age_ns = reader.u128().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let root_key = root_from_input(guest, root_bytes)?;
    match ic::verify_query(body, request_id, certificate, canister, &root_key, now_ns, max_age_ns)
        .map_err(|message| Fail::new(ERR_VERIFICATION, message))?
    {
        Ok(reply) => Ok(reply),
        Err(message) => Err(Fail::new(ERR_GENERIC, message)),
    }
}

fn decode_call(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let body = reader.blob().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let mut out = Writer::new();
    match ic::decode_call(body).map_err(generic)? {
        CallReply::Accepted => out.u8(0),
        CallReply::Replied(certificate) => {
            out.u8(1);
            out.blob(&certificate);
        }
        CallReply::Rejected(message) => {
            out.u8(2);
            out.string(&message);
        }
    }
    Ok(out.into_bytes())
}

fn request_status(guest: &Guest, reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let canister = principal_bytes(reader.blob().map_err(generic)?)?;
    let request_id = reader.blob().map_err(generic)?;
    let certificate = reader.blob().map_err(generic)?;
    let root_bytes = reader.blob().map_err(generic)?;
    let now_ns = reader.u128().map_err(generic)?;
    let max_age_ns = reader.u128().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let root_key = root_from_input(guest, root_bytes)?;
    let mut out = Writer::new();
    match ic::request_status(canister, request_id, certificate, &root_key, now_ns, max_age_ns)
        .map_err(|message| Fail::new(ERR_VERIFICATION, message))?
    {
        RequestStatus::Pending => out.u8(0),
        RequestStatus::Replied(reply) => {
            out.u8(1);
            out.blob(&reply);
        }
        RequestStatus::Rejected(message) => {
            out.u8(2);
            out.string(&message);
        }
    }
    Ok(out.into_bytes())
}

fn decode_prices(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let prices: Prices = decode_one(reader.blob().map_err(generic)?)?;
    reader.finish().map_err(generic)?;
    let mut out = Writer::new();
    out.u64(prices.deploy_base);
    out.u64(prices.deploy_per_byte);
    out.u64(prices.prepare);
    out.u64(prices.public_key);
    out.u64(prices.run_base);
    out.u64(prices.run_instruction_numerator);
    out.u64(prices.run_instruction_denominator);
    Ok(out.into_bytes())
}

fn encode_prices(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let prices = Prices {
        deploy_base: reader.u64().map_err(generic)?,
        deploy_per_byte: reader.u64().map_err(generic)?,
        prepare: reader.u64().map_err(generic)?,
        public_key: reader.u64().map_err(generic)?,
        run_base: reader.u64().map_err(generic)?,
        run_instruction_numerator: reader.u64().map_err(generic)?,
        run_instruction_denominator: reader.u64().map_err(generic)?,
    };
    reader.finish().map_err(generic)?;
    encode_one(&prices)
}

fn decode_balance(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let result: teevm_core::BalanceResult = decode_one(reader.blob().map_err(generic)?)?;
    reader.finish().map_err(generic)?;
    let balance = result.map_err(ledger)?;
    let value = i64::try_from(&balance.0).map_err(|_| Fail::new(ERR_GENERIC, "balance does not fit in i64"))?;
    let mut out = Writer::new();
    out.i64(value);
    Ok(out.into_bytes())
}

fn decode_metadata(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let result: ModuleMetadataResult = decode_one(reader.blob().map_err(generic)?)?;
    reader.finish().map_err(generic)?;
    let metadata = result.map_err(canister)?;
    Ok(encode_metadata(&metadata))
}

fn encode_metadata(metadata: &ModuleMetadata) -> Vec<u8> {
    let mut out = Writer::new();
    match metadata {
        ModuleMetadata::Immutable => out.u8(0),
        ModuleMetadata::Updatable {
            version,
            signature_scheme,
            public_key,
            previous_hash,
            signature,
        } => {
            out.u8(1);
            out.u32(*version);
            out.string(signature_scheme.id());
            out.blob(public_key);
            out.optional_blob(previous_hash.as_ref().map(|hash| hash.as_slice()));
            out.blob(signature);
        }
    }
    out.into_bytes()
}

fn decode_attestation_key(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let result: teevm_core::AttestationKeyResult = decode_one(reader.blob().map_err(generic)?)?;
    reader.finish().map_err(generic)?;
    let response = result.map_err(canister)?;
    let mut out = Writer::new();
    out.blob(&response.public_key);
    out.blob(&response.certificate);
    Ok(out.into_bytes())
}

fn encode_public_keys(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let vk = Vk::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let signing_nonce = SigningNonce::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let schemes = read_schemes(reader)?;
    reader.finish().map_err(generic)?;
    encode_one(&PublicKeyRequest {
        vk: ByteBuf::from(vk.as_bytes().to_vec()),
        signing_nonce: ByteBuf::from(signing_nonce.as_bytes().to_vec()),
        schemes,
    })
}

fn decode_public_keys(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let result: PublicKeyResult = decode_one(reader.blob().map_err(generic)?)?;
    reader.finish().map_err(generic)?;
    let response = result.map_err(canister)?;
    let mut out = Writer::new();
    out.u32(u32::try_from(response.keys.len()).expect("key count"));
    for (scheme, key) in response.keys {
        out.string(scheme.id());
        out.blob(&key);
    }
    out.blob(&response.attestation);
    Ok(out.into_bytes())
}

fn encode_prepare(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let vk = Vk::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let nonce = teevm_core::Nonce::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    reader.finish().map_err(generic)?;
    encode_one(&PrepareRequest {
        vk: ByteBuf::from(vk.as_bytes().to_vec()),
        nonce: ByteBuf::from(nonce.as_bytes().to_vec()),
    })
}

fn decode_prepare(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let result: PrepareResult = decode_one(reader.blob().map_err(generic)?)?;
    reader.finish().map_err(generic)?;
    match result {
        Ok(response) => Ok(response.encryption_key.into_vec()),
        Err(error) => {
            let mut fail = canister(error.error);
            fail.code = ERR_PREPARE;
            fail.encryption_key = error.encryption_key.map(|key| key.into_vec());
            Err(fail)
        }
    }
}

fn encode_deploy(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let built = rebuild(reader)?;
    reader.finish().map_err(generic)?;
    encode_one(built.request())
}

fn decode_deploy(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let result: teevm_core::DeployResult = decode_one(reader.blob().map_err(generic)?)?;
    reader.finish().map_err(generic)?;
    let response = result.map_err(canister)?;
    Ok(response.vk.into_vec())
}

fn encode_run(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let vk = Vk::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let nonce = teevm_core::Nonce::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let encrypted = reader.blob().map_err(generic)?;
    let schemes = read_schemes(reader)?;
    let signing_nonce = SigningNonce::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let committed = reader.optional_blob().map_err(generic)?;
    reader.finish().map_err(generic)?;
    encode_one(&RunRequest {
        vk: ByteBuf::from(vk.as_bytes().to_vec()),
        nonce: ByteBuf::from(nonce.as_bytes().to_vec()),
        encrypted_input: ByteBuf::from(encrypted.to_vec()),
        schemes,
        signing_nonce: ByteBuf::from(signing_nonce.as_bytes().to_vec()),
        committed: committed.map(|bytes| ByteBuf::from(bytes.to_vec())),
    })
}

fn decode_run(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let result: RunResult = decode_one(reader.blob().map_err(generic)?)?;
    reader.finish().map_err(generic)?;
    let response = result.map_err(canister)?;
    let mut out = Writer::new();
    out.blob(&response.committed);
    out.u32(u32::try_from(response.signatures.len()).expect("signature count"));
    for (scheme, signature) in response.signatures {
        out.string(scheme.id());
        out.blob(&signature);
    }
    Ok(out.into_bytes())
}

fn seal_input(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let encryption_key = reader.blob().map_err(generic)?;
    let vk = Vk::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let nonce = teevm_core::Nonce::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let caller = principal_bytes(reader.blob().map_err(generic)?)?;
    let plaintext = reader.blob().map_err(generic)?;
    let seed = reader.bytes32().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let mut rng = ChaCha20Rng::from_seed(seed);
    seal(encryption_key, &vk, &nonce, &caller, plaintext, &mut rng)
        .map_err(|error| Fail::new(ERR_SEAL, error.to_string()))
}

fn build_immutable(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let wasm = reader.blob().map_err(generic)?;
    let gzip = reader.u8().map_err(generic)? != 0;
    reader.finish().map_err(generic)?;
    pack_built(&immutable(wasm, gzip).map_err(argument)?)
}

fn build_updatable_first(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let wasm = reader.blob().map_err(generic)?;
    let version = reader.u32().map_err(generic)?;
    let scheme = parse_scheme(reader.string().map_err(generic)?)?;
    let public_key = reader.blob().map_err(generic)?;
    let signature = reader.blob().map_err(generic)?;
    let gzip = reader.u8().map_err(generic)? != 0;
    reader.finish().map_err(generic)?;
    pack_built(&updatable_first(wasm, version, scheme, public_key, signature, gzip).map_err(argument)?)
}

fn build_updatable_replace(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let wasm = reader.blob().map_err(generic)?;
    let version = reader.u32().map_err(generic)?;
    let scheme = parse_scheme(reader.string().map_err(generic)?)?;
    let public_key = reader.blob().map_err(generic)?;
    let signature = reader.blob().map_err(generic)?;
    let previous = reader.bytes32().map_err(generic)?;
    let gzip = reader.u8().map_err(generic)? != 0;
    reader.finish().map_err(generic)?;
    pack_built(&updatable_replace(wasm, version, scheme, public_key, signature, previous, gzip).map_err(argument)?)
}

fn pack_built(built: &teevm_core::BuiltDeploy) -> Result<Vec<u8>, Fail> {
    let mut out = Writer::new();
    out.blob(built.vk().as_bytes());
    out.blob(&encode_one(built.request())?);
    Ok(out.into_bytes())
}

fn check_stored(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let stored = match reader.u8().map_err(generic)? {
        0 => None,
        1 => Some(read_metadata(reader)?),
        _ => return Err(Fail::new(ERR_GENERIC, "stored flag must be 0 or 1")),
    };
    let built = rebuild(reader)?;
    reader.finish().map_err(generic)?;
    check_against_stored(stored.as_ref(), &built).map_err(argument)?;
    Ok(Vec::new())
}

fn rebuild(reader: &mut Reader<'_>) -> Result<teevm_core::BuiltDeploy, Fail> {
    let wasm = reader.blob().map_err(generic)?;
    let gzip = reader.u8().map_err(generic)? != 0;
    match reader.u8().map_err(generic)? {
        0 => immutable(wasm, gzip).map_err(argument),
        1 => {
            let version = reader.u32().map_err(generic)?;
            let scheme = parse_scheme(reader.string().map_err(generic)?)?;
            let public_key = reader.blob().map_err(generic)?;
            let signature = reader.blob().map_err(generic)?;
            match reader.optional_blob().map_err(generic)? {
                None => updatable_first(wasm, version, scheme, public_key, signature, gzip).map_err(argument),
                Some(previous) => {
                    let previous: [u8; 32] = previous
                        .try_into()
                        .map_err(|_| Fail::new(ERR_ARGUMENT, "previous_hash must be 32 bytes"))?;
                    updatable_replace(wasm, version, scheme, public_key, signature, previous, gzip).map_err(argument)
                }
            }
        }
        _ => Err(Fail::new(ERR_GENERIC, "signed flag must be 0 or 1")),
    }
}

fn signed_msg(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let version = reader.u32().map_err(generic)?;
    let new_hash = reader.bytes32().map_err(generic)?;
    let previous = match reader.optional_blob().map_err(generic)? {
        None => None,
        Some(bytes) => Some(
            bytes
                .try_into()
                .map_err(|_| Fail::new(ERR_ARGUMENT, "previous_hash must be 32 bytes"))?,
        ),
    };
    reader.finish().map_err(generic)?;
    Ok(signed_message(version, &new_hash, previous.as_ref()).to_vec())
}

fn verify_attestation(guest: &Guest, reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let public_key = reader.blob().map_err(generic)?;
    let certificate = reader.blob().map_err(generic)?;
    let canister = principal_bytes(reader.blob().map_err(generic)?)?;
    let root_bytes = reader.blob().map_err(generic)?;
    let now_ns = reader.u128().map_err(generic)?;
    let max_age_ns = reader.u128().map_err(generic)?;
    reader.finish().map_err(generic)?;
    let root_key = root_from_input(guest, root_bytes)?;
    let verified =
        verify_attestation_key(public_key, certificate, &canister, &root_key, now_ns, max_age_ns).map_err(client)?;
    Ok(verified.public_key().to_vec())
}

fn verify_keys(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let attestation_key = reader.blob().map_err(generic)?;
    let vk = Vk::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let signing_nonce = SigningNonce::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let canister = principal_bytes(reader.blob().map_err(generic)?)?;
    let keys = read_key_map(reader)?;
    let attestation = reader.blob().map_err(generic)?;
    reader.finish().map_err(generic)?;
    Ok(vec![u8::from(verify_public_keys(
        attestation_key,
        &vk,
        &signing_nonce,
        canister.as_slice(),
        &keys,
        attestation,
    ))])
}

fn verify_output(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let scheme = parse_scheme(reader.string().map_err(generic)?)?;
    let public_key = reader.blob().map_err(generic)?;
    let message = reader.blob().map_err(generic)?;
    let signature = reader.blob().map_err(generic)?;
    reader.finish().map_err(generic)?;
    Ok(vec![u8::from(verify_stdout(scheme, public_key, message, signature))])
}

fn read_schemes(reader: &mut Reader<'_>) -> Result<BTreeSet<SignatureScheme>, Fail> {
    let count = reader.u32().map_err(generic)?;
    let mut schemes = BTreeSet::new();
    for _ in 0..count {
        schemes.insert(parse_scheme(reader.string().map_err(generic)?)?);
    }
    Ok(schemes)
}

fn read_key_map(reader: &mut Reader<'_>) -> Result<BTreeMap<SignatureScheme, Vec<u8>>, Fail> {
    let count = reader.u32().map_err(generic)?;
    let mut keys = BTreeMap::new();
    for _ in 0..count {
        let scheme = parse_scheme(reader.string().map_err(generic)?)?;
        keys.insert(scheme, reader.blob().map_err(generic)?.to_vec());
    }
    Ok(keys)
}

fn read_metadata(reader: &mut Reader<'_>) -> Result<ModuleMetadata, Fail> {
    match reader.u8().map_err(generic)? {
        0 => Ok(ModuleMetadata::Immutable),
        1 => {
            let version = reader.u32().map_err(generic)?;
            let signature_scheme = parse_scheme(reader.string().map_err(generic)?)?;
            let public_key = ByteBuf::from(reader.blob().map_err(generic)?.to_vec());
            let previous_hash = reader
                .optional_blob()
                .map_err(generic)?
                .map(|bytes| ByteBuf::from(bytes.to_vec()));
            let signature = ByteBuf::from(reader.blob().map_err(generic)?.to_vec());
            Ok(ModuleMetadata::Updatable {
                version,
                signature_scheme,
                public_key,
                previous_hash,
                signature,
            })
        }
        _ => Err(Fail::new(ERR_GENERIC, "metadata kind must be 0 or 1")),
    }
}

fn root_from_input(guest: &Guest, bytes: &[u8]) -> Result<RootKey, Fail> {
    if bytes.is_empty() {
        Ok(guest.root_key.clone())
    } else {
        RootKey::from_der(bytes.to_vec()).map_err(argument)
    }
}

fn parse_scheme(id: &str) -> Result<SignatureScheme, Fail> {
    SignatureScheme::ALL
        .into_iter()
        .find(|scheme| scheme.id() == id)
        .ok_or_else(|| Fail::new(ERR_ARGUMENT, format!("unknown scheme {id}")))
}

fn principal_bytes(bytes: &[u8]) -> Result<Principal, Fail> {
    Principal::try_from_slice(bytes).map_err(|error| Fail::new(ERR_ARGUMENT, error.to_string()))
}

fn encode_one<T: candid::CandidType>(value: &T) -> Result<Vec<u8>, Fail> {
    encode_args((value,)).map_err(|_| decode_fail())
}

fn decode_one<T>(bytes: &[u8]) -> Result<T, Fail>
where
    T: candid::CandidType + for<'a> Deserialize<'a>,
{
    let (value,) = candid::decode_args(bytes).map_err(|_| decode_fail())?;
    Ok(value)
}

fn generic(message: impl Into<String>) -> Fail {
    Fail::new(ERR_GENERIC, message)
}

fn identity(message: impl Into<String>) -> Fail {
    Fail::new(ERR_IDENTITY, message)
}

fn argument(error: ArgumentError) -> Fail {
    Fail::new(ERR_ARGUMENT, error.to_string())
}

fn decode_fail() -> Fail {
    Fail::new(ERR_DECODE, "candid decode failed")
}

fn canister(error: CanisterError) -> Fail {
    let variant = match &error {
        CanisterError::InvalidArgument(_) => "InvalidArgument",
        CanisterError::InvalidModule(_) => "InvalidModule",
        CanisterError::ModuleNotFound => "ModuleNotFound",
        CanisterError::NotReady => "NotReady",
        CanisterError::KeyDerivationFailed(_) => "KeyDerivationFailed",
        CanisterError::DecryptionFailed => "DecryptionFailed",
        CanisterError::GuestFailed(_) => "GuestFailed",
        CanisterError::OutputTooLarge => "OutputTooLarge",
        CanisterError::InvalidOutput(_) => "InvalidOutput",
        CanisterError::Unauthorized(_) => "Unauthorized",
        CanisterError::NoCreditAccount => "NoCreditAccount",
        CanisterError::BillingFailed(_) => "BillingFailed",
    };
    let code = if matches!(error, CanisterError::ModuleNotFound) {
        ERR_MODULE_NOT_FOUND
    } else {
        ERR_CANISTER
    };
    Fail {
        code,
        message: error.to_string(),
        encryption_key: None,
        variant: variant.to_string(),
    }
}

fn ledger(error: LedgerError) -> Fail {
    let variant = match &error {
        LedgerError::Unauthorized(_) => "Unauthorized",
        LedgerError::InvalidArgument(_) => "InvalidArgument",
        LedgerError::NoAccount => "NoAccount",
        LedgerError::NotAccepted(_) => "NotAccepted",
        LedgerError::PaymentFailed(_) => "PaymentFailed",
        LedgerError::NothingToClaim => "NothingToClaim",
        LedgerError::PurchaseTooSmall(_) => "PurchaseTooSmall",
    };
    Fail {
        code: ERR_LEDGER,
        message: error.to_string(),
        encryption_key: None,
        variant: variant.to_string(),
    }
}

fn client(error: ClientError) -> Fail {
    match error {
        ClientError::Argument(error) => argument(error),
        ClientError::Decode => decode_fail(),
        ClientError::Canister(error) => canister(error),
        ClientError::Ledger(error) => ledger(error),
        ClientError::Seal(error) => Fail::new(ERR_SEAL, error.to_string()),
        ClientError::Verification(error) => Fail::new(ERR_VERIFICATION, error.to_string()),
        other => Fail::new(ERR_GENERIC, other.to_string()),
    }
}
