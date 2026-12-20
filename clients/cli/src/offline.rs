use std::io::Write as _;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use teevm_core::{
    FnDsaCryptoRng, FnDsaRngCore, FnDsaRngError, MAX_INGRESS_BYTES, SignatureScheme, Vk, decode_wasm_module,
    falcon_public_key_from_secret, generate_falcon_keypair, immutable_auto, module_hash, public_key_decodes,
    updatable_sign_falcon, updatable_vk,
};
use zeroize::Zeroizing;

use crate::args::{PreviousModule, SignDeployKey, hex_bytes};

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

/// Output metadata from `teevm sign-deploy`.
pub struct SignDeployOutput {
    pub vk: String,
    pub out_path: PathBuf,
}

/// Generates a Falcon-1024 developer key pair and writes it to `out` atomically without
/// overwriting an existing file or symlink. Returns the lowercase hex VK.
pub fn keygen(out: &Path) -> Result<String, String> {
    let pair = generate_falcon_keypair(&mut OsRng);
    let vk_hex = hex(pair.vk().as_bytes());
    let doc = GeneratedKeyFile {
        scheme: FALCON_SCHEME_JSON,
        public_key: hex(pair.public_key()),
        secret_key: SecretHex(Zeroizing::new(hex(pair.secret_key()))),
        vk: vk_hex.clone(),
    };
    let mut json = Zeroizing::new(Vec::new());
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

/// Builds a Candid-encoded `DeployRequest` offline and writes it to `out` or `<wasm>.deploy.bin`.
pub fn sign_deploy(
    wasm: &Path,
    signed: Option<&SignDeployKey>,
    out: Option<&Path>,
    allow_oversized: bool,
) -> Result<SignDeployOutput, String> {
    let wasm_bytes = std::fs::read(wasm).map_err(|error| format!("read {}: {error}", wasm.display()))?;
    let built = match signed {
        None => immutable_auto(&wasm_bytes).map_err(|error| format!("{}: {error}", wasm.display()))?,
        Some(spec) => {
            let key = load_developer_key(Path::new(&spec.key))?;
            let previous_hash = match spec.previous.as_ref() {
                None => None,
                Some(PreviousModule::Wasm(prev_path)) => {
                    let prev_path = Path::new(prev_path);
                    let prev_bytes =
                        std::fs::read(prev_path).map_err(|error| format!("read {}: {error}", prev_path.display()))?;
                    let prev_decompressed =
                        decode_wasm_module(&prev_bytes).map_err(|error| format!("{}: {error}", prev_path.display()))?;
                    Some(module_hash(&prev_decompressed))
                }
                Some(PreviousModule::Hash(prev_hex)) => {
                    let parsed =
                        Vk::parse_id(prev_hex.as_str()).map_err(|error| format!("invalid --previous-hash: {error}"))?;
                    Some(*parsed.as_bytes())
                }
            };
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

    let candid_bytes = built
        .encode_candid()
        .map_err(|error| format!("encode DeployRequest: {error}"))?;
    if candid_bytes.len() > MAX_INGRESS_BYTES && !allow_oversized {
        return Err(format!(
            "Candid deploy request is {} bytes, exceeding the {} byte ICP ingress limit; pass --allow-oversized to write it anyway",
            candid_bytes.len(),
            MAX_INGRESS_BYTES,
        ));
    }

    let out_path = match out {
        Some(path) => path.to_path_buf(),
        None => {
            let mut default = wasm.as_os_str().to_os_string();
            default.push(".deploy.bin");
            PathBuf::from(default)
        }
    };
    std::fs::write(&out_path, &candid_bytes).map_err(|error| format!("write {}: {error}", out_path.display()))?;
    Ok(SignDeployOutput {
        vk: hex(built.vk().as_bytes()),
        out_path,
    })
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

fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing file or symlink {}",
            path.display()
        ));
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use teevm_core::{DeployRequest, FALCON_SECRET_KEY_LEN, MAX_WASM_BYTES, signed_message, verify_deploy};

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
                key: key_path.to_str().unwrap().to_string(),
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
                key: key_path.to_str().unwrap().to_string(),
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
                key: key_path.to_str().unwrap().to_string(),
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

        let big_incompressible = incompressible_wasm(MAX_INGRESS_BYTES + 1024);
        let big_path = dir.join("big.wasm");
        std::fs::write(&big_path, &big_incompressible).unwrap();
        let blocked_out = dir.join("blocked.deploy.bin");
        let err = sign_deploy(&big_path, None, Some(&blocked_out), false).err().unwrap();
        assert!(err.contains("ICP ingress limit"), "{err}");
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
}
