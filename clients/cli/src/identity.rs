use std::path::{Path, PathBuf};

use serde::Deserialize;
use teevm_wasi_p3::Identity;
use zeroize::Zeroize;

#[derive(Deserialize)]
struct IdentityDefaults {
    default: String,
}

#[derive(Deserialize)]
struct IdentityList {
    identities: std::collections::BTreeMap<String, IdentityEntry>,
}

#[derive(Deserialize)]
struct IdentityEntry {
    kind: String,
    format: Option<String>,
}

/// Loads an identity from a name, a PEM path, or an identity directory.
pub fn load(name_or_path: Option<&str>, password_file: Option<&str>) -> Result<Identity, String> {
    match name_or_path {
        Some("anonymous") => Ok(Identity::anonymous()),
        Some(value) if looks_like_path(value) => load_path(Path::new(value), password_file),
        Some(name) => load_named(&identity_dir()?, name, password_file),
        None => {
            let dir = identity_dir()?;
            let name = default_name(&dir)?;
            if name == "anonymous" {
                Ok(Identity::anonymous())
            } else {
                load_named(&dir, &name, password_file)
            }
        }
    }
}

fn looks_like_path(value: &str) -> bool {
    value.contains('/') || value.contains('\\') || Path::new(value).exists()
}

fn load_path(path: &Path, password_file: Option<&str>) -> Result<Identity, String> {
    if path.is_dir() {
        let name = default_name(path)?;
        return load_named(path, &name, password_file);
    }
    identity_from_pem_file(path, password_file)
}

fn load_named(dir: &Path, name: &str, password_file: Option<&str>) -> Result<Identity, String> {
    if name == "anonymous" {
        return Ok(Identity::anonymous());
    }
    let list_path = dir.join("identity_list.json");
    if list_path.exists() {
        let list: IdentityList = read_json(&list_path)?;
        if let Some(entry) = list.identities.get(name) {
            if entry.kind == "anonymous" {
                return Ok(Identity::anonymous());
            }
            if entry.kind != "pem" {
                return Err(format!(
                    "identity {name} has no PEM on disk; export it with icp or pass a PEM path"
                ));
            }
            if entry.format.as_deref() == Some("pbes2") && password_file.is_none() {
                return Err(format!(
                    "identity {name} is password-protected; pass --identity-password-file or a PEM path"
                ));
            }
        }
    }
    identity_from_pem_file(&dir.join("keys").join(format!("{name}.pem")), password_file)
}

fn identity_from_pem_file(path: &Path, password_file: Option<&str>) -> Result<Identity, String> {
    let mut pem = std::fs::read(path).map_err(|error| format!("read identity {}: {error}", path.display()))?;
    if pem_is_encrypted(&pem) {
        pem.zeroize();
        let _ = password_file;
        return Err(format!(
            "identity {} is encrypted; export a plaintext PEM with icp identity export",
            path.display()
        ));
    }
    let identity = identity_from_pem(&pem);
    pem.zeroize();
    identity
}

fn identity_from_pem(pem: &[u8]) -> Result<Identity, String> {
    let der = pem_der(pem)?;
    if contains(&der, &[0x06, 0x03, 0x2b, 0x65, 0x70]) {
        let mut seed = ed25519_seed(&der)?;
        let identity = Identity::ed25519(seed);
        seed.zeroize();
        return Ok(identity);
    }
    if contains(&der, &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a]) {
        let mut secret = secp256k1_secret(&der)?;
        let identity = Identity::secp256k1(secret).map_err(|error| error.to_string());
        secret.zeroize();
        return identity;
    }
    Err("PEM is not an Ed25519 or secp256k1 private key".to_string())
}

fn pem_is_encrypted(pem: &[u8]) -> bool {
    pem.windows(b"BEGIN ENCRYPTED PRIVATE KEY".len())
        .any(|window| window == b"BEGIN ENCRYPTED PRIVATE KEY")
}

fn pem_der(pem: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "identity PEM is not UTF-8".to_string())?;
    let mut body = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("-----BEGIN ") {
            inside = true;
            continue;
        }
        if line.starts_with("-----END ") {
            break;
        }
        if inside {
            body.push_str(line.trim());
        }
    }
    if body.is_empty() {
        return Err("identity file is not a PEM private key".to_string());
    }
    decode_base64(&body)
}

fn ed25519_seed(der: &[u8]) -> Result<[u8; 32], String> {
    if der.len() < 32 {
        return Err("Ed25519 PEM is truncated".to_string());
    }
    der[der.len() - 32..]
        .try_into()
        .map_err(|_| "Ed25519 PEM is truncated".to_string())
}

fn secp256k1_secret(der: &[u8]) -> Result<[u8; 32], String> {
    // PKCS#8 wraps a SEC1 ECPrivateKey whose privateKey OCTET STRING is 32 bytes.
    for window in der.windows(34) {
        if window[0] == 0x04 && window[1] == 0x20 {
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&window[2..]);
            return Ok(secret);
        }
    }
    Err("secp256k1 PEM does not contain a 32-byte secret".to_string())
}

fn identity_dir() -> Result<PathBuf, String> {
    if let Ok(home) = std::env::var("ICP_HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join("identity"));
    }
    let mac = PathBuf::from(
        std::env::var("HOME").unwrap_or_default() + "/Library/Application Support/org.dfinity.icp-cli/identity",
    );
    if mac.is_dir() {
        return Ok(mac);
    }
    let home = std::env::var("HOME").map_err(|_| "HOME is not set".to_string())?;
    Ok(PathBuf::from(home).join(".local/share/icp-cli/identity"))
}

fn default_name(dir: &Path) -> Result<String, String> {
    let path = dir.join("identity_defaults.json");
    if !path.exists() {
        return Ok("anonymous".to_string());
    }
    let defaults: IdentityDefaults = read_json(&path)?;
    Ok(defaults.default)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("parse {}: {error}", path.display()))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    fn val(byte: u8) -> Result<u8, String> {
        match byte {
            b'A'..=b'Z' => Ok(byte - b'A'),
            b'a'..=b'z' => Ok(byte - b'a' + 26),
            b'0'..=b'9' => Ok(byte - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("identity PEM base64 is invalid".to_string()),
        }
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let a = val(bytes[index])?;
        let b = val(*bytes.get(index + 1).ok_or("identity PEM base64 is invalid")?)?;
        out.push((a << 2) | (b >> 4));
        if bytes.get(index + 2) == Some(&b'=') {
            break;
        }
        let c = val(*bytes.get(index + 2).ok_or("identity PEM base64 is invalid")?)?;
        out.push((b << 4) | (c >> 2));
        if bytes.get(index + 3) == Some(&b'=') {
            break;
        }
        let d = val(*bytes.get(index + 3).ok_or("identity PEM base64 is invalid")?)?;
        out.push((c << 6) | d);
        index += 4;
    }
    Ok(out)
}
