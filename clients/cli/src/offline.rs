use std::io::Write as _;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use teevm_core::{
    BuiltDeploy, FnDsaCryptoRng, FnDsaRngCore, FnDsaRngError, GuestInfo, MAX_INGRESS_ARG_BYTES, MAX_INGRESS_BYTES,
    SIGNER_MAX_IDENTIFIER_LEN, SignatureScheme, Vk, check_guest, decode_wasm_module, encoded_signed_deploy_len,
    falcon_public_key_from_secret, generate_falcon_keypair, immutable_auto, module_hash, prepare_wire_wasm,
    public_key_decodes, updatable_sign_falcon, updatable_vk,
};
use zeroize::Zeroizing;

use crate::args::{PreviousModule, SignDeployKey, SignDeploySource, SignerIdentifier, hex_bytes};

const FALCON_SCHEME_JSON: &str = "Fn_Dsa_1024_V0_4_0";

struct OsRng;

impl FnDsaRngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("OS randomness");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), FnDsaRngError> {
        getrandom::fill(dest).map_err(|error| {
            let raw = error.raw_os_error().unwrap_or(1) as u32;
            FnDsaRngError::from(NonZeroU32::new(raw).unwrap_or(NonZeroU32::MIN))
        })
    }
}

impl FnDsaCryptoRng for OsRng {}

struct SecretHex(Zeroizing<String>);

impl Serialize for SecretHex {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretHex {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}

#[derive(Serialize)]
struct GeneratedKeyFile<'a> {
    scheme: &'a str,
    public_key: String,
    secret_key: SecretHex,
    vk: String,
}

#[derive(Deserialize)]
struct DeveloperPublicKeyJson {
    scheme: String,
    public_key: String,
    vk: Option<String>,
}

#[derive(Deserialize)]
struct DeveloperKeyJson {
    scheme: String,
    public_key: String,
    secret_key: SecretHex,
    vk: Option<String>,
}

struct LoadedDeveloperKey {
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
    vk: Vk,
}

/// Output metadata from `teevm sign`.
pub struct SignDeployOutput {
    pub vk: String,
    pub out_path: PathBuf,
}

/// Locally validated inputs for a remote-signer `sign` call.
pub struct PreparedRemoteDeploy {
    pub wasm_bytes: Vec<u8>,
    pub identifier: Vec<u8>,
    pub previous_hash: Option<[u8; 32]>,
    pub out_path: PathBuf,
}

/// Decodes a CLI remote signer identifier and checks the 128-byte length cap.
pub fn identifier_bytes(identifier: &SignerIdentifier) -> Result<Vec<u8>, String> {
    let bytes = match identifier {
        SignerIdentifier::Text(text) => text.as_bytes().to_vec(),
        SignerIdentifier::Hex(text) => hex_bytes(text)?,
    };
    if bytes.len() > SIGNER_MAX_IDENTIFIER_LEN {
        return Err(format!(
            "identifier must be at most {SIGNER_MAX_IDENTIFIER_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Generates a Falcon-1024 developer key pair and writes it to `out` atomically without
/// overwriting an existing file or symlink. Returns the lowercase hex VK.
pub fn keygen(out: &Path) -> Result<String, String> {
    let pair = generate_falcon_keypair(&mut OsRng);
    let vk_hex = hex(pair.vk().as_bytes());
    let json_capacity = 256 + pair.public_key().len() * 2 + pair.secret_key().len() * 2 + vk_hex.len();
    let doc = GeneratedKeyFile {
        scheme: FALCON_SCHEME_JSON,
        public_key: hex(pair.public_key()),
        secret_key: SecretHex(secret_hex(pair.secret_key())),
        vk: vk_hex.clone(),
    };
    let mut json = Zeroizing::new(Vec::with_capacity(json_capacity));
    serde_json::to_writer_pretty(&mut *json, &doc).map_err(|error| format!("serialize key JSON: {error}"))?;
    json.push(b'\n');
    write_secret_file(out, &json)?;
    Ok(vk_hex)
}

/// Computes the lowercase hex VK from a developer-key JSON file or raw hex public key file.
pub fn vk_from_pubkey_file(path: &Path) -> Result<String, String> {
    let raw = Zeroizing::new(std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?);
    let text = std::str::from_utf8(&raw).map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let parsed: DeveloperPublicKeyJson =
            serde_json::from_str(trimmed).map_err(|error| format!("parse {}: {error}", path.display()))?;
        let scheme = parse_json_scheme(&parsed.scheme)?;
        let public_key = hex_bytes(parsed.public_key.trim())
            .map_err(|_| format!("{}: public_key is not valid hex", path.display()))?;
        if !public_key_decodes(scheme, &public_key) {
            return Err(format!(
                "{}: {} public key does not decode",
                path.display(),
                scheme.id()
            ));
        }
        let computed = Vk::new(updatable_vk(scheme, &public_key));
        if let Some(expected_vk) = parsed.vk.as_deref() {
            let expected = Vk::parse_id(expected_vk.trim())
                .map_err(|error| format!("{}: invalid vk field: {error}", path.display()))?;
            if expected != computed {
                return Err(format!("{}: vk field does not match public_key", path.display()));
            }
        }
        Ok(hex(computed.as_bytes()))
    } else {
        let scheme = SignatureScheme::Fn_Dsa_1024_V0_4_0;
        let public_key = hex_bytes(trimmed).map_err(|_| format!("{}: public key is not valid hex", path.display()))?;
        if !public_key_decodes(scheme, &public_key) {
            return Err(format!(
                "{}: {} public key does not decode",
                path.display(),
                scheme.id()
            ));
        }
        Ok(hex(&updatable_vk(scheme, &public_key)))
    }
}

/// Computes the lowercase hex VK of a raw or gzip-compressed Wasm module.
pub fn vk_from_wasm_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let decompressed = decode_wasm_module(&bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(hex(&module_hash(&decompressed)))
}

/// Validates and transforms a raw or gzip-compressed guest Wasm module offline.
pub fn check_wasm_file(path: &Path) -> Result<GuestInfo, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    check_guest(&bytes).map_err(|error| format!("{}: {error}", path.display()))
}

/// Builds a Candid-encoded `DeployRequest` offline and writes it to `out` or `<wasm>.deploy.bin`.
pub fn sign_deploy(
    wasm: &Path,
    signed: Option<&SignDeployKey>,
    out: Option<&Path>,
    allow_oversized: bool,
) -> Result<SignDeployOutput, String> {
    let out_path = deploy_output_path(wasm, out);
    reject_unsafe_deploy_output(&out_path, wasm, signed, &[])?;

    let wasm_bytes = std::fs::read(wasm).map_err(|error| format!("read {}: {error}", wasm.display()))?;
    let built = match signed {
        None => immutable_auto(&wasm_bytes).map_err(|error| format!("{}: {error}", wasm.display()))?,
        Some(spec) => {
            let SignDeploySource::KeyFile(key_path) = &spec.source else {
                return Err("remote signer deploys require network signing".to_string());
            };
            let key = load_developer_key(Path::new(key_path))?;
            let previous_hash = resolve_previous_hash(spec.previous.as_ref())?;
            let built = updatable_sign_falcon(&wasm_bytes, spec.version, &key.secret_key, previous_hash, &mut OsRng)
                .map_err(|error| format!("{}: {error}", wasm.display()))?;
            if built.vk() != key.vk {
                return Err("signed deploy VK does not match developer key".to_string());
            }
            if built.request().signed.as_ref().map(|s| s.public_key.as_slice()) != Some(key.public_key.as_slice()) {
                return Err("signed deploy public key does not match developer key".to_string());
            }
            built
        }
    };

    write_built_deploy(&built, &out_path, allow_oversized)
}

/// Validates output safety, Wasm, version, identifier, previous hash, and full encoded deploy size
/// before paying the remote signer.
pub fn prepare_remote_sign_deploy(
    wasm: &Path,
    identifier: &SignerIdentifier,
    version: u32,
    previous: Option<&PreviousModule>,
    out: Option<&Path>,
    allow_oversized: bool,
    protected_inputs: &[(&str, &Path)],
) -> Result<PreparedRemoteDeploy, String> {
    if version < 1 {
        return Err(format!("version must be at least 1, got {version}"));
    }
    let identifier_raw = identifier_bytes(identifier)?;
    let out_path = deploy_output_path(wasm, out);
    let spec = SignDeployKey {
        source: SignDeploySource::RemoteSigner(identifier.clone()),
        version,
        previous: previous.cloned(),
    };
    reject_unsafe_deploy_output(&out_path, wasm, Some(&spec), protected_inputs)?;
    let wasm_bytes = std::fs::read(wasm).map_err(|error| format!("read {}: {error}", wasm.display()))?;
    let (_decompressed, wire) =
        prepare_wire_wasm(&wasm_bytes).map_err(|error| format!("{}: {error}", wasm.display()))?;
    let previous_hash = resolve_previous_hash(previous)?;
    let encoded_len = encoded_signed_deploy_len(&wire, version, SignatureScheme::Fn_Dsa_1024_V0_4_0, previous_hash)
        .map_err(|error| format!("encode DeployRequest: {error}"))?;
    if encoded_len > MAX_INGRESS_ARG_BYTES && !allow_oversized {
        return Err(format!(
            "Candid deploy request is {} bytes, exceeding the {} byte ICP ingress argument budget ({} byte ICP ingress limit with 4 KiB reserved for the call envelope); pass --allow-oversized to sign and write it anyway",
            encoded_len, MAX_INGRESS_ARG_BYTES, MAX_INGRESS_BYTES,
        ));
    }
    Ok(PreparedRemoteDeploy {
        wasm_bytes,
        identifier: identifier_raw,
        previous_hash,
        out_path,
    })
}

/// Candid-encodes `built`, enforces the ICP ingress size limit unless `allow_oversized`, and writes `out_path`.
pub fn write_built_deploy(
    built: &BuiltDeploy,
    out_path: &Path,
    allow_oversized: bool,
) -> Result<SignDeployOutput, String> {
    let candid_bytes = built
        .encode_candid()
        .map_err(|error| format!("encode DeployRequest: {error}"))?;
    if candid_bytes.len() > MAX_INGRESS_ARG_BYTES && !allow_oversized {
        return Err(format!(
            "Candid deploy request is {} bytes, exceeding the {} byte ICP ingress argument budget ({} byte ICP ingress limit with 4 KiB reserved for the call envelope); pass --allow-oversized to write it anyway",
            candid_bytes.len(),
            MAX_INGRESS_ARG_BYTES,
            MAX_INGRESS_BYTES,
        ));
    }

    write_deploy_file(out_path, &candid_bytes)?;
    Ok(SignDeployOutput {
        vk: hex(built.vk().as_bytes()),
        out_path: out_path.to_path_buf(),
    })
}

fn deploy_output_path(wasm: &Path, out: Option<&Path>) -> PathBuf {
    match out {
        Some(path) => path.to_path_buf(),
        None => {
            let mut default = wasm.as_os_str().to_os_string();
            default.push(".deploy.bin");
            PathBuf::from(default)
        }
    }
}

fn resolve_previous_hash(previous: Option<&PreviousModule>) -> Result<Option<[u8; 32]>, String> {
    match previous {
        None => Ok(None),
        Some(PreviousModule::Wasm(prev_path)) => {
            let prev_path = Path::new(prev_path);
            let prev_bytes =
                std::fs::read(prev_path).map_err(|error| format!("read {}: {error}", prev_path.display()))?;
            let prev_decompressed =
                decode_wasm_module(&prev_bytes).map_err(|error| format!("{}: {error}", prev_path.display()))?;
            Ok(Some(module_hash(&prev_decompressed)))
        }
        Some(PreviousModule::Hash(prev_hex)) => {
            let parsed =
                Vk::parse_id(prev_hex.as_str()).map_err(|error| format!("invalid --previous-hash: {error}"))?;
            Ok(Some(*parsed.as_bytes()))
        }
    }
}

fn load_developer_key(path: &Path) -> Result<LoadedDeveloperKey, String> {
    let raw = Zeroizing::new(std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?);
    let parsed: DeveloperKeyJson =
        serde_json::from_slice(&raw).map_err(|error| format!("parse {}: {error}", path.display()))?;
    let scheme = parse_json_scheme(&parsed.scheme)?;
    if scheme != SignatureScheme::Fn_Dsa_1024_V0_4_0 {
        return Err(format!(
            "{}: unsupported signing scheme {}; expected {FALCON_SCHEME_JSON}",
            path.display(),
            parsed.scheme
        ));
    }
    let public_key =
        hex_bytes(parsed.public_key.trim()).map_err(|_| format!("{}: public_key is not valid hex", path.display()))?;
    if !public_key_decodes(scheme, &public_key) {
        return Err(format!(
            "{}: {} public key does not decode",
            path.display(),
            scheme.id()
        ));
    }
    let secret_key = Zeroizing::new(
        hex_bytes(parsed.secret_key.0.trim())
            .map_err(|_| format!("{}: secret_key is not valid hex", path.display()))?,
    );
    let derived_public =
        falcon_public_key_from_secret(&secret_key).map_err(|error| format!("{}: {error}", path.display()))?;
    if derived_public != public_key {
        return Err(format!("{}: secret_key does not match public_key", path.display()));
    }
    let vk = Vk::new(updatable_vk(scheme, &public_key));
    if let Some(expected_vk) = parsed.vk.as_deref() {
        let expected = Vk::parse_id(expected_vk.trim())
            .map_err(|error| format!("{}: invalid vk field: {error}", path.display()))?;
        if expected != vk {
            return Err(format!("{}: vk field does not match public_key", path.display()));
        }
    }
    Ok(LoadedDeveloperKey {
        public_key,
        secret_key,
        vk,
    })
}

fn parse_json_scheme(value: &str) -> Result<SignatureScheme, String> {
    match value {
        "Fn_Dsa_1024_V0_4_0" | "fn-dsa-1024-v0-4-0" => Ok(SignatureScheme::Fn_Dsa_1024_V0_4_0),
        "Ed25519" | "ed25519" => Ok(SignatureScheme::Ed25519),
        "Ecdsa_Secp256k1" | "ecdsa-secp256k1" => Ok(SignatureScheme::Ecdsa_Secp256k1),
        "Schnorr_Secp256k1" | "schnorr-secp256k1" => Ok(SignatureScheme::Schnorr_Secp256k1),
        other => Err(format!("unknown signature scheme {other}")),
    }
}

fn reject_unsafe_deploy_output(
    out_path: &Path,
    wasm: &Path,
    signed: Option<&SignDeployKey>,
    protected_inputs: &[(&str, &Path)],
) -> Result<(), String> {
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to write through symlink {}", out_path.display()));
            }
            if meta.is_dir() {
                return Err(format!("refusing to overwrite directory {}", out_path.display()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("stat {}: {error}", out_path.display())),
    }

    let mut inputs: Vec<(&str, &Path)> = vec![("--wasm", wasm)];
    if let Some(spec) = signed {
        if let SignDeploySource::KeyFile(key_path) = &spec.source {
            inputs.push(("--key", Path::new(key_path)));
        }
        if let Some(PreviousModule::Wasm(prev_path)) = spec.previous.as_ref() {
            inputs.push(("--previous-wasm", Path::new(prev_path)));
        }
    }
    inputs.extend_from_slice(protected_inputs);
    for (flag, input) in inputs {
        if same_file_path(out_path, input) {
            return Err(format!(
                "refusing to overwrite {flag} input file {}",
                out_path.display()
            ));
        }
    }
    Ok(())
}

fn same_file_path(a: &Path, b: &Path) -> bool {
    if a == b || normalize_lexical(a) == normalize_lexical(b) {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b))
        && ca == cb
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    false
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => parts.push(component),
            },
            other => parts.push(other),
        }
    }
    parts.into_iter().collect()
}

fn write_deploy_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut nonce = [0u8; 8];
    OsRng.fill_bytes(&mut nonce);
    let tmp_path = parent.join(format!(".teevm-deploy-{}.tmp", hex(&nonce)));

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|error| format!("create {}: {error}", tmp_path.display()))?;
    if let Err(error) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("write {}: {error}", path.display()));
    }
    drop(file);
    if let Err(error) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("write {}: {error}", path.display()));
    }
    Ok(())
}

fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(format!(
                "refusing to overwrite existing file or symlink {}",
                path.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("stat {}: {error}", path.display())),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            format!("refusing to overwrite existing file or symlink {}", path.display())
        } else {
            format!("create {}: {error}", path.display())
        }
    })?;
    if let Err(error) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(format!("write {}: {error}", path.display()));
    }
    Ok(())
}

fn secret_hex(bytes: &[u8]) -> Zeroizing<String> {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &byte in bytes {
        out.push(LUT[(byte >> 4) as usize] as char);
        out.push(LUT[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use lzma_rust2::{DICT_SIZE_MIN, XzOptions, XzWriter};
    use teevm_core::{DeployRequest, FALCON_SECRET_KEY_LEN, MAX_WASM_BYTES, signed_message, verify_deploy};
    use wasm_encoder::{
        BlockType, CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection, HeapType,
        ImportSection, Instruction, MemorySection, MemoryType, Module, RawSection, RefType, TableSection, TableType,
        TypeSection, ValType,
    };

    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("teevm-cli-offline-{label}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn xz(bytes: &[u8]) -> Vec<u8> {
        let mut options = XzOptions::with_preset(6);
        options.lzma_options.dict_size = u32::try_from(bytes.len())
            .unwrap_or(u32::MAX)
            .clamp(DICT_SIZE_MIN, options.lzma_options.dict_size);
        let mut encoder = XzWriter::new(Vec::new(), options).unwrap();
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn incompressible_wasm(total_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(b"\0asm\x01\0\0\0");
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        while out.len() < total_len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let mixed = state ^ (state >> 33);
            let chunk = mixed.to_le_bytes();
            let take = (total_len - out.len()).min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
        out
    }

    #[test]
    fn keygen_writes_valid_json_with_0600_and_refuses_overwrite_and_symlinks() {
        let dir = temp_dir("keygen");
        let key_path = dir.join("dev.json");

        let vk_hex = keygen(&key_path).unwrap();
        assert_eq!(vk_hex.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::symlink_metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 permissions, got {mode:o}");
        }

        let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&key_path).unwrap()).unwrap();
        assert_eq!(json["scheme"], "Fn_Dsa_1024_V0_4_0");
        let pk_hex = json["public_key"].as_str().unwrap();
        let sk_hex = json["secret_key"].as_str().unwrap();
        let vk_field = json["vk"].as_str().unwrap();
        assert_eq!(pk_hex, pk_hex.to_ascii_lowercase());
        assert_eq!(sk_hex, sk_hex.to_ascii_lowercase());
        assert_eq!(vk_field, vk_field.to_ascii_lowercase());
        assert_eq!(vk_field, vk_hex);
        assert_eq!(hex_bytes(pk_hex).unwrap().len(), 1793);
        assert_eq!(hex_bytes(sk_hex).unwrap().len(), FALCON_SECRET_KEY_LEN);

        let original = std::fs::read(&key_path).unwrap();
        let overwrite_err = keygen(&key_path).unwrap_err();
        assert!(overwrite_err.contains("refusing to overwrite"), "{overwrite_err}");
        assert_eq!(std::fs::read(&key_path).unwrap(), original);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let live_link = dir.join("live-link.json");
            symlink(&key_path, &live_link).unwrap();
            let err = keygen(&live_link).unwrap_err();
            assert!(err.contains("refusing to overwrite"), "{err}");
            assert_eq!(std::fs::read(&key_path).unwrap(), original);

            let dangling_target = dir.join("never-created.json");
            let dangling_link = dir.join("dangling-link.json");
            symlink(&dangling_target, &dangling_link).unwrap();
            let err = keygen(&dangling_link).unwrap_err();
            assert!(err.contains("refusing to overwrite"), "{err}");
            assert!(!dangling_target.exists(), "dangling symlink target must not be created");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vk_computes_pubkey_json_raw_hex_raw_wasm_and_gzipped_wasm() {
        let dir = temp_dir("vk");
        let key_path = dir.join("dev.json");
        let expected_key_vk = keygen(&key_path).unwrap();
        assert_eq!(vk_from_pubkey_file(&key_path).unwrap(), expected_key_vk);

        let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&key_path).unwrap()).unwrap();
        let raw_pk_path = dir.join("pk.hex");
        std::fs::write(&raw_pk_path, format!("{}\n", json["public_key"].as_str().unwrap())).unwrap();
        assert_eq!(vk_from_pubkey_file(&raw_pk_path).unwrap(), expected_key_vk);

        let bad_vk_json = dir.join("bad-vk.json");
        std::fs::write(
            &bad_vk_json,
            serde_json::json!({
                "scheme": "Fn_Dsa_1024_V0_4_0",
                "public_key": json["public_key"],
                "vk": "00".repeat(32),
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            vk_from_pubkey_file(&bad_vk_json)
                .unwrap_err()
                .contains("does not match")
        );

        let wasm = b"\0asm\x01\0\0\0payload-bytes";
        let raw_wasm_path = dir.join("mod.wasm");
        let gz_wasm_path = dir.join("mod.wasm.gz");
        std::fs::write(&raw_wasm_path, wasm).unwrap();
        std::fs::write(&gz_wasm_path, gzip(wasm)).unwrap();
        let expected_wasm_vk = hex(&module_hash(wasm));
        assert_eq!(vk_from_wasm_file(&raw_wasm_path).unwrap(), expected_wasm_vk);
        assert_eq!(vk_from_wasm_file(&gz_wasm_path).unwrap(), expected_wasm_vk);

        let invalid_magic = dir.join("bad.wasm");
        std::fs::write(&invalid_magic, b"not-a-wasm").unwrap();
        assert!(
            vk_from_wasm_file(&invalid_magic)
                .unwrap_err()
                .contains("invalid Wasm magic")
        );

        let invalid_gz_magic = dir.join("bad.wasm.gz");
        std::fs::write(&invalid_gz_magic, gzip(b"not-a-wasm")).unwrap();
        assert!(
            vk_from_wasm_file(&invalid_gz_magic)
                .unwrap_err()
                .contains("invalid Wasm magic")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_deploy_immutable_and_updatable_round_trip_and_verify() {
        let dir = temp_dir("sign-deploy");
        let key_path = dir.join("dev.json");
        let dev_vk = keygen(&key_path).unwrap();
        let key_json: serde_json::Value = serde_json::from_slice(&std::fs::read(&key_path).unwrap()).unwrap();
        let dev_pk = hex_bytes(key_json["public_key"].as_str().unwrap()).unwrap();

        let tiny_wasm = b"\0asm\x01\0\0\0";
        let tiny_path = dir.join("tiny.wasm");
        std::fs::write(&tiny_path, tiny_wasm).unwrap();

        let imm = sign_deploy(&tiny_path, None, None, false).unwrap();
        assert_eq!(imm.out_path, dir.join("tiny.wasm.deploy.bin"));
        assert_eq!(imm.vk, hex(&module_hash(tiny_wasm)));
        let (imm_req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&imm.out_path).unwrap()).unwrap();
        assert_eq!(imm_req.vk.as_slice(), &module_hash(tiny_wasm));
        assert!(imm_req.signed.is_none());
        assert_eq!(imm_req.wasm_module.as_slice(), tiny_wasm);

        let mut compressible_v2 = b"\0asm\x01\0\0\0".to_vec();
        compressible_v2.resize(8192, 0x55);
        let v2_gz_path = dir.join("v2.wasm.gz");
        std::fs::write(&v2_gz_path, gzip(&compressible_v2)).unwrap();

        let v1_out = dir.join("v1.deploy.bin");
        let v1 = sign_deploy(
            &tiny_path,
            Some(&SignDeployKey {
                source: SignDeploySource::KeyFile(key_path.to_str().unwrap().to_string()),
                version: 1,
                previous: None,
            }),
            Some(&v1_out),
            false,
        )
        .unwrap();
        assert_eq!(v1.vk, dev_vk);
        let (v1_req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&v1_out).unwrap()).unwrap();
        let v1_signed = v1_req.signed.as_ref().unwrap();
        assert_eq!(v1_signed.version, 1);
        assert_eq!(v1_signed.signature_scheme, SignatureScheme::Fn_Dsa_1024_V0_4_0);
        assert_eq!(v1_signed.public_key.as_slice(), dev_pk.as_slice());
        assert!(v1_signed.previous_hash.is_none());
        assert!(verify_deploy(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &dev_pk,
            &signed_message(1, &module_hash(tiny_wasm), None),
            &v1_signed.signature
        ));

        let v2_wasm_out = dir.join("v2-from-wasm.deploy.bin");
        let v2_from_wasm = sign_deploy(
            &v2_gz_path,
            Some(&SignDeployKey {
                source: SignDeploySource::KeyFile(key_path.to_str().unwrap().to_string()),
                version: 2,
                previous: Some(PreviousModule::Wasm(tiny_path.to_str().unwrap().to_string())),
            }),
            Some(&v2_wasm_out),
            false,
        )
        .unwrap();
        assert_eq!(v2_from_wasm.vk, dev_vk);
        let (v2_req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&v2_wasm_out).unwrap()).unwrap();
        assert_eq!(&v2_req.wasm_module[..2], &[0x1f, 0x8b]);
        assert!(v2_req.wasm_module.len() < compressible_v2.len());
        let v2_signed = v2_req.signed.as_ref().unwrap();
        assert_eq!(v2_signed.version, 2);
        let prev_hash = module_hash(tiny_wasm);
        assert_eq!(
            v2_signed.previous_hash.as_ref().map(|b| b.as_slice()),
            Some(prev_hash.as_slice())
        );
        assert!(verify_deploy(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &dev_pk,
            &signed_message(2, &module_hash(&compressible_v2), Some(&prev_hash)),
            &v2_signed.signature
        ));

        let v2_hash_out = dir.join("v2-from-hash.deploy.bin");
        let v2_from_hash = sign_deploy(
            &v2_gz_path,
            Some(&SignDeployKey {
                source: SignDeploySource::KeyFile(key_path.to_str().unwrap().to_string()),
                version: 2,
                previous: Some(PreviousModule::Hash(hex(&prev_hash))),
            }),
            Some(&v2_hash_out),
            false,
        )
        .unwrap();
        assert_eq!(v2_from_hash.vk, dev_vk);
        let (v2_hash_req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&v2_hash_out).unwrap()).unwrap();
        let v2_hash_signed = v2_hash_req.signed.as_ref().unwrap();
        assert_eq!(
            v2_hash_signed.previous_hash.as_ref().map(|b| b.as_slice()),
            Some(prev_hash.as_slice())
        );
        assert!(verify_deploy(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &dev_pk,
            &signed_message(2, &module_hash(&compressible_v2), Some(&prev_hash)),
            &v2_hash_signed.signature
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_deploy_enforces_ingress_and_decompressed_wasm_limits() {
        let dir = temp_dir("limits");

        // Just under MAX_INGRESS_ARG_BYTES passes without --allow-oversized.
        let just_below = incompressible_wasm(MAX_INGRESS_ARG_BYTES - 256);
        let below_path = dir.join("below.wasm");
        std::fs::write(&below_path, &just_below).unwrap();
        let below_out = dir.join("below.deploy.bin");
        let below_res = sign_deploy(&below_path, None, Some(&below_out), false).unwrap();
        assert!(std::fs::read(&below_res.out_path).unwrap().len() <= MAX_INGRESS_ARG_BYTES);

        // Inside the 4 KiB IC call-envelope reserve (under 2 MiB raw, over MAX_INGRESS_ARG_BYTES)
        // is rejected without --allow-oversized and allowed with it.
        let in_reserve = incompressible_wasm(MAX_INGRESS_BYTES - 2048);
        let reserve_path = dir.join("reserve.wasm");
        std::fs::write(&reserve_path, &in_reserve).unwrap();
        let reserve_out = dir.join("reserve.deploy.bin");
        let err = sign_deploy(&reserve_path, None, Some(&reserve_out), false)
            .err()
            .unwrap();
        assert!(err.contains("ICP ingress"), "{err}");
        assert!(
            !reserve_out.exists(),
            "refused deploy in envelope reserve must not write output"
        );
        let allowed_reserve = sign_deploy(&reserve_path, None, Some(&reserve_out), true).unwrap();
        assert_eq!(allowed_reserve.out_path, reserve_out);
        assert!(reserve_out.exists());

        let big_incompressible = incompressible_wasm(MAX_INGRESS_BYTES + 1024);
        let big_path = dir.join("big.wasm");
        std::fs::write(&big_path, &big_incompressible).unwrap();
        let blocked_out = dir.join("blocked.deploy.bin");
        let err = sign_deploy(&big_path, None, Some(&blocked_out), false).err().unwrap();
        assert!(err.contains("ICP ingress"), "{err}");
        assert!(!blocked_out.exists(), "refused oversized deploy must not write output");

        let allowed = sign_deploy(&big_path, None, Some(&blocked_out), true).unwrap();
        assert_eq!(allowed.out_path, blocked_out);
        assert!(blocked_out.exists());

        let mut over_10mib = b"\0asm\x01\0\0\0".to_vec();
        over_10mib.resize(MAX_WASM_BYTES + 1, 0u8);
        let over_gz_path = dir.join("over.wasm.gz");
        std::fs::write(&over_gz_path, gzip(&over_10mib)).unwrap();
        let over_out = dir.join("over.deploy.bin");
        let err = sign_deploy(&over_gz_path, None, Some(&over_out), true).err().unwrap();
        assert!(err.contains("decompressed Wasm exceeds"), "{err}");
        assert!(!over_out.exists());

        let bad_magic = dir.join("bad.wasm");
        std::fs::write(&bad_magic, b"nope").unwrap();
        let bad_out = dir.join("bad.deploy.bin");
        assert!(
            sign_deploy(&bad_magic, None, Some(&bad_out), false)
                .err()
                .unwrap()
                .contains("invalid Wasm magic")
        );
        assert!(!bad_out.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_deploy_refuses_symlinks_and_input_file_clobber() {
        let dir = temp_dir("safe-out");
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        let key_path = dir.join("dev.json");
        keygen(&key_path).unwrap();
        let original_key = std::fs::read(&key_path).unwrap();

        let wasm_path = dir.join("app.wasm");
        let prev_path = dir.join("prev.wasm");
        std::fs::write(&wasm_path, b"\0asm\x01\0\0\0").unwrap();
        std::fs::write(&prev_path, b"\0asm\x01\0\0\0").unwrap();

        let spec = SignDeployKey {
            source: SignDeploySource::KeyFile(key_path.to_str().unwrap().to_string()),
            version: 2,
            previous: Some(PreviousModule::Wasm(prev_path.to_str().unwrap().to_string())),
        };

        // Direct and relative-alias clobbers against --key, --wasm, and --previous-wasm.
        for bad_out in [
            key_path.clone(),
            sub.join("../dev.json"),
            wasm_path.clone(),
            prev_path.clone(),
        ] {
            let err = sign_deploy(&wasm_path, Some(&spec), Some(&bad_out), false)
                .err()
                .unwrap();
            assert!(err.contains("refusing to overwrite"), "{err}");
        }
        assert_eq!(std::fs::read(&key_path).unwrap(), original_key);
        assert_eq!(std::fs::read(&wasm_path).unwrap(), b"\0asm\x01\0\0\0");
        assert_eq!(std::fs::read(&prev_path).unwrap(), b"\0asm\x01\0\0\0");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Hard link to --key is also caught via (dev, ino).
            let key_hardlink = dir.join("dev-hardlink.json");
            std::fs::hard_link(&key_path, &key_hardlink).unwrap();
            let err = sign_deploy(&wasm_path, Some(&spec), Some(&key_hardlink), false)
                .err()
                .unwrap();
            assert!(err.contains("refusing to overwrite"), "{err}");
            assert_eq!(std::fs::read(&key_path).unwrap(), original_key);

            // Live symlink and dangling symlink at --out are both refused.
            let target = dir.join("victim.txt");
            std::fs::write(&target, b"keep-me").unwrap();
            let live_link = dir.join("live.deploy.bin");
            symlink(&target, &live_link).unwrap();
            let err = sign_deploy(&wasm_path, None, Some(&live_link), false).err().unwrap();
            assert!(err.contains("symlink"), "{err}");
            assert_eq!(std::fs::read(&target).unwrap(), b"keep-me");

            let missing_target = dir.join("never-created.bin");
            let dangling_link = dir.join("dangling.deploy.bin");
            symlink(&missing_target, &dangling_link).unwrap();
            let err = sign_deploy(&wasm_path, None, Some(&dangling_link), false)
                .err()
                .unwrap();
            assert!(err.contains("symlink"), "{err}");
            assert!(!missing_target.exists());
        }

        let out = dir.join("app.deploy.bin");
        sign_deploy(&wasm_path, None, Some(&out), false).unwrap();
        let updated = sign_deploy(&wasm_path, Some(&spec), Some(&out), false).unwrap();
        let (req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&updated.out_path).unwrap()).unwrap();
        assert!(req.signed.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct GuestFixture<'a> {
        import: Option<(&'a str, &'a str, EntityType)>,
        extra_types: &'a [(&'a [ValType], &'a [ValType])],
        start_params: &'a [ValType],
        export_start: bool,
        export_memory: bool,
        memory_pages: u64,
        tables: u32,
        instructions: &'a [Instruction<'a>],
    }

    impl Default for GuestFixture<'_> {
        fn default() -> Self {
            Self {
                import: None,
                extra_types: &[],
                start_params: &[],
                export_start: true,
                export_memory: true,
                memory_pages: 1,
                tables: 0,
                instructions: &[],
            }
        }
    }

    fn build_guest(spec: GuestFixture<'_>) -> Vec<u8> {
        let mut types = TypeSection::new();
        types.ty().function(spec.start_params.iter().copied(), []);
        for &(params, results) in spec.extra_types {
            types.ty().function(params.iter().copied(), results.iter().copied());
        }

        let mut module = Module::new();
        module.section(&types);

        let mut func_offset = 0u32;
        if let Some((module_name, field_name, entity)) = spec.import {
            let mut imports = ImportSection::new();
            imports.import(module_name, field_name, entity);
            module.section(&imports);
            if matches!(entity, EntityType::Function(_)) {
                func_offset = 1;
            }
        }

        let mut functions = FunctionSection::new();
        functions.function(0);
        module.section(&functions);

        if spec.tables > 0 {
            let mut table_section = TableSection::new();
            for _ in 0..spec.tables {
                table_section.table(TableType {
                    element_type: RefType::FUNCREF,
                    table64: false,
                    minimum: 1,
                    maximum: Some(1),
                    shared: false,
                });
            }
            module.section(&table_section);
        }

        if spec.export_memory {
            let mut memories = MemorySection::new();
            memories.memory(MemoryType {
                minimum: spec.memory_pages,
                maximum: None,
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            module.section(&memories);
        }

        let mut exports = ExportSection::new();
        if spec.export_memory {
            exports.export("memory", ExportKind::Memory, 0);
        }
        if spec.export_start {
            exports.export("_start", ExportKind::Func, func_offset);
        }
        module.section(&exports);

        let mut code = CodeSection::new();
        let mut func = Function::new([]);
        for insn in spec.instructions {
            func.instruction(insn);
        }
        func.instruction(&Instruction::End);
        code.function(&func);
        module.section(&code);
        module.finish()
    }

    fn compact_import_guest(discriminator: u8, module_name: &str, items: &[(&str, u32)]) -> Vec<u8> {
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I32]);
        types.ty().function([ValType::I32, ValType::I32], [ValType::I32]);
        types.ty().function([], []);

        let mut import_bytes = vec![1u8];
        let push_str = |buf: &mut Vec<u8>, s: &str| {
            buf.push(s.len() as u8);
            buf.extend_from_slice(s.as_bytes());
        };
        push_str(&mut import_bytes, module_name);
        import_bytes.push(0x00);
        import_bytes.push(discriminator);
        match discriminator {
            0x7F => {
                import_bytes.push(items.len() as u8);
                for &(name, ty) in items {
                    push_str(&mut import_bytes, name);
                    import_bytes.extend_from_slice(&[0x00, ty as u8]);
                }
            }
            0x7E => {
                let shared_ty = items[0].1;
                import_bytes.extend_from_slice(&[0x00, shared_ty as u8]);
                import_bytes.push(items.len() as u8);
                for &(name, ty) in items {
                    assert_eq!(ty, shared_ty);
                    push_str(&mut import_bytes, name);
                }
            }
            _ => unreachable!(),
        }

        let mut functions = FunctionSection::new();
        functions.function(2);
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
        exports.export("_start", ExportKind::Func, items.len() as u32);
        let mut code = CodeSection::new();
        let mut func = Function::new([]);
        func.instruction(&Instruction::End);
        code.function(&func);

        let mut module = Module::new();
        module.section(&types);
        module.section(&RawSection {
            id: 2,
            data: &import_bytes,
        });
        module.section(&functions);
        module.section(&memories);
        module.section(&exports);
        module.section(&code);
        module.finish()
    }

    #[test]
    fn check_accepts_valid_raw_gzipped_and_compact_import_guests() {
        let dir = temp_dir("check-ok");
        let valid = build_guest(GuestFixture {
            import: Some(("wasi_snapshot_preview1", "sched_yield", EntityType::Function(1))),
            extra_types: &[(&[], &[ValType::I32])],
            memory_pages: 2,
            instructions: &[Instruction::Call(0), Instruction::Drop],
            ..GuestFixture::default()
        });
        let raw_path = dir.join("guest.wasm");
        let gz_path = dir.join("guest.wasm.gz");
        std::fs::write(&raw_path, &valid).unwrap();
        std::fs::write(&gz_path, gzip(&valid)).unwrap();

        let raw_info = check_wasm_file(&raw_path).unwrap();
        let gz_info = check_wasm_file(&gz_path).unwrap();
        assert_eq!(raw_info, gz_info);
        assert_eq!(raw_info.vk, Vk::new(module_hash(&valid)));
        assert_eq!(raw_info.decompressed_bytes, valid.len());
        assert!(raw_info.transformed_bytes > valid.len());
        assert_eq!(raw_info.initial_pages, 2);

        for (name, wasm) in [
            (
                "compact-7f.wasm",
                compact_import_guest(
                    0x7F,
                    "wasi_snapshot_preview1",
                    &[("sched_yield", 0), ("args_sizes_get", 1)],
                ),
            ),
            (
                "compact-7e.wasm",
                compact_import_guest(
                    0x7E,
                    "wasi_snapshot_preview1",
                    &[("args_sizes_get", 1), ("environ_sizes_get", 1)],
                ),
            ),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, &wasm).unwrap();
            let info = check_wasm_file(&path).unwrap();
            assert_eq!(info.vk, Vk::new(module_hash(&wasm)));
            assert_eq!(info.initial_pages, 1);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_rejects_disallowed_features_imports_signatures_shape_limits_and_transform_errors() {
        let dir = temp_dir("check-err");
        let run_err = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            check_wasm_file(&path).unwrap_err()
        };

        // Rejected feature: WIDE_ARITHMETIC (i64.add128).
        let wide_arith = build_guest(GuestFixture {
            instructions: &[
                Instruction::I64Const(0),
                Instruction::I64Const(0),
                Instruction::I64Const(0),
                Instruction::I64Const(0),
                Instruction::I64Add128,
                Instruction::Drop,
                Instruction::Drop,
            ],
            ..GuestFixture::default()
        });
        assert!(run_err("wide.wasm", &wide_arith).contains("invalid Wasm"));

        // Rejected feature: SIMD (v128.const).
        let simd = build_guest(GuestFixture {
            instructions: &[Instruction::V128Const(0), Instruction::Drop],
            ..GuestFixture::default()
        });
        assert!(run_err("simd.wasm", &simd).contains("invalid Wasm"));

        // Disallowed import namespace.
        let bad_ns = build_guest(GuestFixture {
            import: Some(("env", "f", EntityType::Function(0))),
            ..GuestFixture::default()
        });
        assert!(run_err("bad-ns.wasm", &bad_ns).contains("not from"));

        // Unknown WASI preview 1 function.
        let unknown_wasi = build_guest(GuestFixture {
            import: Some(("wasi_snapshot_preview1", "nope", EntityType::Function(0))),
            ..GuestFixture::default()
        });
        assert!(run_err("unknown-wasi.wasm", &unknown_wasi).contains("not a WASI preview 1 function"));

        // Non-function import.
        let non_fn_import = build_guest(GuestFixture {
            import: Some((
                "wasi_snapshot_preview1",
                "memory",
                EntityType::Memory(MemoryType {
                    minimum: 1,
                    maximum: None,
                    memory64: false,
                    shared: false,
                    page_size_log2: None,
                }),
            )),
            export_memory: false,
            memory_pages: 0,
            ..GuestFixture::default()
        });
        assert!(run_err("non-fn.wasm", &non_fn_import).contains("not a function"));

        // Wrong signature on a known WASI function.
        let wrong_sig = build_guest(GuestFixture {
            import: Some(("wasi_snapshot_preview1", "fd_write", EntityType::Function(1))),
            extra_types: &[(&[ValType::I32], &[])],
            ..GuestFixture::default()
        });
        assert!(run_err("wrong-sig.wasm", &wrong_sig).contains("wrong signature"));

        // Missing _start and wrong _start signature.
        let missing_start = build_guest(GuestFixture {
            export_start: false,
            ..GuestFixture::default()
        });
        assert!(run_err("no-start.wasm", &missing_start).contains("_start"));
        let bad_start = build_guest(GuestFixture {
            start_params: &[ValType::I32],
            ..GuestFixture::default()
        });
        assert!(run_err("bad-start.wasm", &bad_start).contains("_start"));

        // Missing exported memory.
        let missing_memory = build_guest(GuestFixture {
            export_memory: false,
            memory_pages: 0,
            ..GuestFixture::default()
        });
        assert!(run_err("no-memory.wasm", &missing_memory).contains("memory"));

        // Oversized raw and gzipped modules (> 10 MiB).
        let mut oversized = build_guest(GuestFixture::default());
        oversized.resize(MAX_WASM_BYTES + 1, 0);
        assert!(run_err("over.wasm", &oversized).contains("decompressed Wasm exceeds"));
        assert!(run_err("over.wasm.gz", &gzip(&oversized)).contains("decompressed Wasm exceeds"));

        // Transform-stage failures caught offline: table.grow, > 4 tables, and > 64 MiB memory.
        let table_grow = build_guest(GuestFixture {
            tables: 1,
            instructions: &[
                Instruction::RefNull(HeapType::FUNC),
                Instruction::I32Const(0),
                Instruction::TableGrow(0),
                Instruction::Drop,
            ],
            ..GuestFixture::default()
        });
        assert!(run_err("table-grow.wasm", &table_grow).contains("table instructions"));

        let too_many_tables = build_guest(GuestFixture {
            tables: 5,
            ..GuestFixture::default()
        });
        assert!(run_err("five-tables.wasm", &too_many_tables).contains("above the cap of 4"));

        let huge_memory = build_guest(GuestFixture {
            memory_pages: 1025,
            ..GuestFixture::default()
        });
        assert!(run_err("huge-mem.wasm", &huge_memory).contains("64 MiB guest limit"));

        let target = 1_000_001u64;
        let pairs = ((target - 1) / 51) as usize;
        let nops = ((target - 1) % 51) as usize;
        let mut complex_insns = Vec::with_capacity(pairs * 2 + nops);
        for _ in 0..pairs {
            complex_insns.push(Instruction::Block(BlockType::Empty));
            complex_insns.push(Instruction::End);
        }
        complex_insns.resize_with(complex_insns.len() + nops, || Instruction::Nop);
        let over_complex = build_guest(GuestFixture {
            instructions: &complex_insns,
            ..GuestFixture::default()
        });
        let complexity_err = run_err("over-complex.wasm", &over_complex);
        assert!(complexity_err.contains("function 14"), "{complexity_err}");
        assert!(complexity_err.contains("1000001"), "{complexity_err}");
        assert!(complexity_err.contains("1000000"), "{complexity_err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_sign_deploy_preparation_validates_before_network() {
        let dir = temp_dir("remote-prep");
        let wasm_path = dir.join("app.wasm");
        let prev_path = dir.join("prev.wasm");
        std::fs::write(&wasm_path, b"\0asm\x01\0\0\0").unwrap();
        std::fs::write(&prev_path, b"\0asm\x01\0\0\0\x00").unwrap();

        let prepared = prepare_remote_sign_deploy(
            &wasm_path,
            &SignerIdentifier::Text("my-app".to_string()),
            2,
            Some(&PreviousModule::Wasm(prev_path.to_str().unwrap().to_string())),
            None,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(prepared.wasm_bytes, b"\0asm\x01\0\0\0");
        assert_eq!(prepared.identifier, b"my-app");
        assert_eq!(prepared.out_path, dir.join("app.wasm.deploy.bin"));
        assert_eq!(prepared.previous_hash, Some(module_hash(b"\0asm\x01\0\0\0\x00")));

        assert_eq!(
            identifier_bytes(&SignerIdentifier::Hex("0a0b".to_string())).unwrap(),
            vec![0x0a, 0x0b]
        );
        assert!(identifier_bytes(&SignerIdentifier::Hex("zz".to_string())).is_err());
        assert!(
            identifier_bytes(&SignerIdentifier::Text("x".repeat(SIGNER_MAX_IDENTIFIER_LEN + 1)))
                .unwrap_err()
                .contains("at most 128 bytes")
        );

        assert!(
            prepare_remote_sign_deploy(
                &wasm_path,
                &SignerIdentifier::Text("my-app".to_string()),
                1,
                None,
                Some(&wasm_path),
                false,
                &[],
            )
            .err()
            .unwrap()
            .contains("refusing to overwrite")
        );

        let identity_path = dir.join("identity.pem");
        let password_path = dir.join("pw.txt");
        std::fs::write(&identity_path, b"pem").unwrap();
        std::fs::write(&password_path, b"pw").unwrap();
        let protected = [
            ("--identity", identity_path.as_path()),
            ("--identity-password-file", password_path.as_path()),
        ];
        assert!(
            prepare_remote_sign_deploy(
                &wasm_path,
                &SignerIdentifier::Text("my-app".to_string()),
                1,
                None,
                Some(&identity_path),
                false,
                &protected,
            )
            .err()
            .unwrap()
            .contains("refusing to overwrite --identity")
        );
        assert!(
            prepare_remote_sign_deploy(
                &wasm_path,
                &SignerIdentifier::Text("my-app".to_string()),
                1,
                None,
                Some(&password_path),
                false,
                &protected,
            )
            .err()
            .unwrap()
            .contains("refusing to overwrite --identity-password-file")
        );

        let mut near_limit = Vec::with_capacity(MAX_INGRESS_ARG_BYTES - 1024);
        near_limit.extend_from_slice(b"\0asm\x01\0\0\0");
        let mut state = 0x1234_5678_9abc_def0u64;
        while near_limit.len() < MAX_INGRESS_ARG_BYTES - 1024 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            near_limit.extend_from_slice(&state.to_le_bytes());
        }
        near_limit.truncate(MAX_INGRESS_ARG_BYTES - 1024);
        let near_limit_path = dir.join("near-limit.wasm");
        std::fs::write(&near_limit_path, &near_limit).unwrap();
        let (_raw, wire) = prepare_wire_wasm(&near_limit).unwrap();
        assert!(wire.len() <= MAX_INGRESS_ARG_BYTES);
        assert!(
            prepare_remote_sign_deploy(
                &near_limit_path,
                &SignerIdentifier::Text("my-app".to_string()),
                1,
                None,
                None,
                false,
                &[],
            )
            .err()
            .unwrap()
            .contains("Candid deploy request")
        );
        assert!(
            prepare_remote_sign_deploy(
                &near_limit_path,
                &SignerIdentifier::Text("my-app".to_string()),
                1,
                None,
                None,
                true,
                &[],
            )
            .is_ok()
        );

        assert!(
            prepare_remote_sign_deploy(
                &wasm_path,
                &SignerIdentifier::Text("my-app".to_string()),
                0,
                None,
                None,
                false,
                &[],
            )
            .err()
            .unwrap()
            .contains("at least 1")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_vk_check_and_sign_handle_raw_gzip_and_xz_inputs() {
        let dir = temp_dir("xz-offline");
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
        let mut func = Function::new([]);
        func.instruction(&Instruction::End);
        code.function(&func);
        let mut payload = Vec::new();
        for i in 0..4096u32 {
            payload.extend_from_slice(&i.to_le_bytes());
        }
        let mut custom = Vec::new();
        custom.push(4);
        custom.extend_from_slice(b"data");
        custom.extend_from_slice(&payload);
        let mut module = Module::new();
        module.section(&types);
        module.section(&functions);
        module.section(&memories);
        module.section(&exports);
        module.section(&code);
        module.section(&RawSection { id: 0, data: &custom });
        let raw = module.finish();
        let gz_bytes = gzip(&raw);
        let xz_bytes = xz(&raw);
        assert!(xz_bytes.len() < gz_bytes.len());

        let raw_path = dir.join("app.wasm");
        let gz_path = dir.join("app.wasm.gz");
        let xz_path = dir.join("app.wasm.xz");
        let bad_xz_path = dir.join("corrupt.wasm.xz");
        let key_path = dir.join("dev.json");
        std::fs::write(&raw_path, &raw).unwrap();
        std::fs::write(&gz_path, &gz_bytes).unwrap();
        std::fs::write(&xz_path, &xz_bytes).unwrap();
        std::fs::write(&bad_xz_path, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00]).unwrap();

        let vk_raw = vk_from_wasm_file(&raw_path).unwrap();
        assert_eq!(vk_from_wasm_file(&gz_path).unwrap(), vk_raw);
        assert_eq!(vk_from_wasm_file(&xz_path).unwrap(), vk_raw);
        assert!(vk_from_wasm_file(&bad_xz_path).unwrap_err().contains("invalid xz"));

        let info_raw = check_wasm_file(&raw_path).unwrap();
        assert_eq!(check_wasm_file(&gz_path).unwrap(), info_raw);
        assert_eq!(check_wasm_file(&xz_path).unwrap(), info_raw);
        assert!(check_wasm_file(&bad_xz_path).unwrap_err().contains("invalid xz"));

        let imm_out = dir.join("imm.deploy.bin");
        let imm = sign_deploy(&xz_path, None, Some(&imm_out), false).unwrap();
        assert_eq!(imm.vk, vk_raw);
        let (imm_req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&imm_out).unwrap()).unwrap();
        assert_eq!(imm_req.wasm_module.as_slice(), xz_bytes.as_slice());

        let dev_vk = keygen(&key_path).unwrap();
        let signed_out = dir.join("signed.deploy.bin");
        let signed_spec = SignDeployKey {
            source: SignDeploySource::KeyFile(key_path.to_string_lossy().into_owned()),
            version: 2,
            previous: Some(PreviousModule::Wasm(xz_path.to_string_lossy().into_owned())),
        };
        let signed = sign_deploy(&xz_path, Some(&signed_spec), Some(&signed_out), false).unwrap();
        assert_eq!(signed.vk, dev_vk);
        let (signed_req,): (DeployRequest,) = candid::decode_args(&std::fs::read(&signed_out).unwrap()).unwrap();
        assert_eq!(signed_req.wasm_module.as_slice(), xz_bytes.as_slice());
        let meta = signed_req.signed.as_ref().unwrap();
        assert_eq!(meta.previous_hash.as_ref().unwrap().as_slice(), &module_hash(&raw));
        assert!(verify_deploy(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            meta.public_key.as_slice(),
            &signed_message(2, &module_hash(&raw), Some(&module_hash(&raw))),
            meta.signature.as_slice(),
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
