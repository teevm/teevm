//! wasm32-unknown-unknown guest for the Go teeVM clients.
//!
//! Input and output use one length-prefixed binary encoding: little-endian integers,
//! blobs as `u32` length plus bytes, strings as UTF-8 blobs, optional blobs as a
//! `u8` present flag. The Go host uses the same encoding.
//!
//! `call` returns `(out_ptr << 32) | out_len`. On error it returns 0 and stores a
//! structured last-error blob: `u32` code, message blob, optional encryption key,
//! canister or ledger variant blob.
//!
//! The default `prove` feature adds identity signing, the IC HTTP envelope, Candid,
//! sealing, and deploy building for `clients/go`. Without it only the offline checks
//! remain, for `clients/go/verify`. Ops outside the build fail as unknown.

#[cfg(all(target_family = "wasm", target_os = "unknown", feature = "prove"))]
use ic_dummy_getrandom_for_wasm as _;

mod codec;
#[cfg(feature = "prove")]
mod ic;
#[cfg(feature = "prove")]
mod identity;
#[cfg(feature = "prove")]
mod prove;

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use teevm_core::{
    ArgumentError, CERTIFICATE_MAX_AGE, ClientError, MAINNET_ROOT_KEY, Principal, Proof, RootKey, SignatureScheme,
    SigningNonce, Vk, ecdsa_prehash_is_zero, module_hash, signed_message, updatable_vk, verify_attestation_key,
    verify_proof, verify_public_keys, verify_stdout,
};

use crate::codec::{Reader, Writer};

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
const OP_VERIFY_PROOF: i32 = 49;

const ERR_GENERIC: u16 = 1;
const ERR_ARGUMENT: u16 = 2;
const ERR_VERIFICATION: u16 = 8;

struct Guest {
    #[cfg(feature = "prove")]
    identity: identity::Identity,
    root_key: RootKey,
    last_error: Vec<u8>,
}

impl Guest {
    fn new() -> Self {
        Self {
            #[cfg(feature = "prove")]
            identity: identity::Identity::anonymous(),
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
        OP_VERIFY_PROOF => check_proof(&mut reader)?,
        #[cfg(feature = "prove")]
        _ => return prove::dispatch(guest, op, &mut reader),
        #[cfg(not(feature = "prove"))]
        _ => return Err(unknown_op(op)),
    };
    Ok(output)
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

fn check_proof(reader: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
    let attestation_key = reader.blob().map_err(generic)?;
    let certificate = reader.blob().map_err(generic)?;
    let canister_id = principal_bytes(reader.blob().map_err(generic)?)?;
    let root_bytes = reader.blob().map_err(generic)?;
    let now_ns = reader.u128().map_err(generic)?;
    let max_age_ns = match reader.u8().map_err(generic)? {
        0 => None,
        1 => Some(reader.u128().map_err(generic)?),
        _ => return Err(Fail::new(ERR_GENERIC, "max age flag must be 0 or 1")),
    };
    let vk = Vk::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let signing_nonce = SigningNonce::parse(reader.blob().map_err(generic)?).map_err(argument)?;
    let public_keys = read_key_map(reader)?;
    let attestation = reader.blob().map_err(generic)?;
    let committed = reader.blob().map_err(generic)?;
    let signatures = read_key_map(reader)?;
    reader.finish().map_err(generic)?;
    let root_key = if root_bytes.is_empty() {
        None
    } else {
        Some(RootKey::from_der(root_bytes.to_vec()).map_err(argument)?)
    };
    verify_proof(&Proof {
        attestation_key,
        certificate,
        canister_id,
        root_key: root_key.as_ref(),
        now_ns,
        max_age_ns,
        vk,
        signing_nonce,
        public_keys: &public_keys,
        attestation,
        committed,
        signatures: &signatures,
    })
    .map_err(client)?;
    Ok(Vec::new())
}

fn read_key_map(reader: &mut Reader<'_>) -> Result<BTreeMap<SignatureScheme, Vec<u8>>, Fail> {
    let count = reader.u32().map_err(generic)?;
    let mut keys = BTreeMap::new();
    for _ in 0..count {
        let scheme = parse_scheme(reader.string().map_err(generic)?)?;
        if keys.insert(scheme, reader.blob().map_err(generic)?.to_vec()).is_some() {
            return Err(Fail::new(ERR_ARGUMENT, "duplicate scheme"));
        }
    }
    Ok(keys)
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

fn unknown_op(op: i32) -> Fail {
    Fail::new(ERR_GENERIC, format!("unknown wasm op {op}"))
}

fn generic(message: impl Into<String>) -> Fail {
    Fail::new(ERR_GENERIC, message)
}

fn argument(error: ArgumentError) -> Fail {
    Fail::new(ERR_ARGUMENT, error.to_string())
}

/// The offline checks fail only with `Argument` or `Verification`.
fn client(error: ClientError) -> Fail {
    match error {
        ClientError::Argument(error) => argument(error),
        ClientError::Verification(error) => Fail::new(ERR_VERIFICATION, error.to_string()),
        #[cfg(feature = "prove")]
        other => Fail::new(ERR_GENERIC, other.to_string()),
    }
}
