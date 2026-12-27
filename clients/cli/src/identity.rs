use std::path::{Path, PathBuf};

use pkcs8::der::{Decode as _, asn1::OctetStringRef};
use pkcs8::{EncryptedPrivateKeyInfoRef, ObjectIdentifier, PrivateKeyInfoRef, SecretDocument};
use sec1::{EcParameters, EcPrivateKey};
use serde::Deserialize;
use teevm_wasi_p3::Identity;
use zeroize::Zeroizing;

const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const EC_PUBLIC_KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256K1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.10");

const IDENTITY_SETUP_HELP: &str = "\
Create and select a PEM-backed identity (`icp identity new` defaults to `--storage keyring`, which has no PEM on disk):
  icp identity new <name> --storage plaintext && icp identity default <name>
Or use a password-protected PEM with `--identity-password-file`:
  icp identity new <name> --storage password && icp identity default <name>
Or export an existing keyring identity and pass `--identity <path>`:
  icp identity export <name>";

fn missing_identity_error() -> String {
    format!(
        "this command requires a non-anonymous icp identity, but no default identity is configured (missing identity_defaults.json).\n{IDENTITY_SETUP_HELP}"
    )
}

fn anonymous_identity_error() -> String {
    format!(
        "this command requires a non-anonymous icp identity, but the active identity is anonymous.\n{IDENTITY_SETUP_HELP}"
    )
}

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

/// Loaded identity together with any on-disk secret files read to construct it.
pub struct LoadedIdentity {
    /// Loaded IC identity.
    pub identity: Identity,
    /// Resolved PEM file path when loaded from a PEM file.
    pub pem_path: Option<PathBuf>,
    /// Password file path when `--identity-password-file` was supplied.
    pub password_path: Option<PathBuf>,
}

/// Loads an identity from a name, a PEM path, or an identity directory.
pub fn load(
    name_or_path: Option<&str>,
    password_file: Option<&str>,
    require_authenticated: bool,
) -> Result<Identity, String> {
    load_detailed(name_or_path, password_file, require_authenticated).map(|loaded| loaded.identity)
}

/// Loads an identity and records the resolved PEM and password file paths used.
pub fn load_detailed(
    name_or_path: Option<&str>,
    password_file: Option<&str>,
    require_authenticated: bool,
) -> Result<LoadedIdentity, String> {
    load_detailed_in(None, name_or_path, password_file, require_authenticated)
}

fn load_detailed_in(
    default_dir: Option<&Path>,
    name_or_path: Option<&str>,
    password_file: Option<&str>,
    require_authenticated: bool,
) -> Result<LoadedIdentity, String> {
    let password_path = password_file.map(PathBuf::from);
    let (identity, pem_path) = match name_or_path {
        Some("anonymous") => {
            if require_authenticated {
                return Err(anonymous_identity_error());
            }
            (Identity::anonymous(), None)
        }
        Some(value) if looks_like_path(value) => load_path(Path::new(value), password_file, require_authenticated)?,
        Some(name) => load_named(
            &resolve_identity_dir(default_dir)?,
            name,
            password_file,
            require_authenticated,
        )?,
        None => {
            let dir = resolve_identity_dir(default_dir)?;
            match default_name(&dir)? {
                None if require_authenticated => return Err(missing_identity_error()),
                None => (Identity::anonymous(), None),
                Some(name) => load_named(&dir, &name, password_file, require_authenticated)?,
            }
        }
    };
    Ok(LoadedIdentity {
        identity,
        pem_path,
        password_path,
    })
}

fn resolve_identity_dir(default_dir: Option<&Path>) -> Result<PathBuf, String> {
    match default_dir {
        Some(dir) => Ok(dir.to_path_buf()),
        None => identity_dir(),
    }
}

fn looks_like_path(value: &str) -> bool {
    value.contains('/') || value.contains('\\') || Path::new(value).exists()
}

fn load_path(
    path: &Path,
    password_file: Option<&str>,
    require_authenticated: bool,
) -> Result<(Identity, Option<PathBuf>), String> {
    if path.is_dir() {
        return match default_name(path)? {
            None if require_authenticated => Err(missing_identity_error()),
            None => Ok((Identity::anonymous(), None)),
            Some(name) => load_named(path, &name, password_file, require_authenticated),
        };
    }
    Ok((identity_from_pem_file(path, password_file)?, Some(path.to_path_buf())))
}

fn load_named(
    dir: &Path,
    name: &str,
    password_file: Option<&str>,
    require_authenticated: bool,
) -> Result<(Identity, Option<PathBuf>), String> {
    if name == "anonymous" {
        if require_authenticated {
            return Err(anonymous_identity_error());
        }
        return Ok((Identity::anonymous(), None));
    }
    let list_path = dir.join("identity_list.json");
    if list_path.exists() {
        let list: IdentityList = read_json(&list_path)?;
        if let Some(entry) = list.identities.get(name) {
            if entry.kind == "anonymous" {
                if require_authenticated {
                    return Err(anonymous_identity_error());
                }
                return Ok((Identity::anonymous(), None));
            }
            if entry.kind != "pem" {
                return Err(format!(
                    "identity {name} has no PEM on disk; export it with `icp identity export {name}` or pass a PEM path"
                ));
            }
            if entry.format.as_deref() == Some("pbes2") && password_file.is_none() {
                return Err(format!(
                    "identity {name} is password-protected; pass --identity-password-file or a PEM path"
                ));
            }
        }
    }
    let pem_path = dir.join("keys").join(format!("{name}.pem"));
    Ok((identity_from_pem_file(&pem_path, password_file)?, Some(pem_path)))
}

fn identity_from_pem_file(path: &Path, password_file: Option<&str>) -> Result<Identity, String> {
    let pem =
        Zeroizing::new(std::fs::read(path).map_err(|error| format!("read identity {}: {error}", path.display()))?);
    let password = password_file.map(read_password).transpose()?;
    identity_from_pem(&pem, password.as_deref().map(String::as_bytes))
        .map_err(|error| format!("identity {}: {error}", path.display()))
}

fn read_password(path: &str) -> Result<Zeroizing<String>, String> {
    let mut text = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|error| format!("read identity password {path}: {error}"))?,
    );
    while text.ends_with('\n') || text.ends_with('\r') {
        text.pop();
    }
    Ok(text)
}

fn identity_from_pem(pem: &[u8], password: Option<&[u8]>) -> Result<Identity, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "identity PEM is not UTF-8".to_string())?;
    let (label, doc) = SecretDocument::from_pem(text).map_err(|_| "identity file is not a valid PEM".to_string())?;
    match label {
        "PRIVATE KEY" => parse_pkcs8_der(doc.as_bytes()),
        "ENCRYPTED PRIVATE KEY" => {
            let password = password.ok_or_else(|| {
                "identity is encrypted; pass --identity-password-file or export a plaintext PEM with icp identity export"
                    .to_string()
            })?;
            let encrypted = EncryptedPrivateKeyInfoRef::try_from(doc.as_bytes())
                .map_err(|_| "invalid encrypted PKCS#8 private key".to_string())?;
            let decrypted = encrypted
                .decrypt(password)
                .map_err(|_| "failed to decrypt identity PEM; check --identity-password-file".to_string())?;
            parse_pkcs8_der(decrypted.as_bytes())
        }
        "EC PRIVATE KEY" => parse_sec1_der(doc.as_bytes(), true),
        other => Err(format!("unsupported PEM label {other}; expected a private key")),
    }
}

fn parse_pkcs8_der(der: &[u8]) -> Result<Identity, String> {
    let info = PrivateKeyInfoRef::try_from(der).map_err(|_| "invalid PKCS#8 private key".to_string())?;
    if info.algorithm.oid == ED25519_OID {
        if info.algorithm.parameters.is_some() {
            return Err("Ed25519 PKCS#8 private key must not have algorithm parameters".to_string());
        }
        let octet = <&OctetStringRef>::from_der(info.private_key.as_bytes())
            .map_err(|_| "invalid Ed25519 PKCS#8 private key".to_string())?;
        if octet.as_bytes().len() != 32 {
            return Err("Ed25519 private key must be 32 bytes".to_string());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(octet.as_bytes());
        let identity = Identity::ed25519(*seed);
        if let Some(public_key) = info.public_key {
            let expected_der = identity.public_key_der().expect("ed25519");
            let expected = &expected_der[expected_der.len() - 32..];
            if public_key.raw_bytes() != expected {
                return Err("Ed25519 PKCS#8 public key does not match private key".to_string());
            }
        }
        return Ok(identity);
    }
    if info.algorithm.oid == EC_PUBLIC_KEY_OID {
        if info.algorithm.parameters_oid() != Ok(SECP256K1_OID) {
            return Err("EC private key curve must be secp256k1".to_string());
        }
        return parse_sec1_der(info.private_key.as_bytes(), false);
    }
    Err("PEM is not an Ed25519 or secp256k1 private key".to_string())
}

fn parse_sec1_der(der: &[u8], require_curve: bool) -> Result<Identity, String> {
    let ec = EcPrivateKey::from_der(der).map_err(|_| "invalid secp256k1 private key".to_string())?;
    match ec.parameters {
        Some(EcParameters::NamedCurve(oid)) if oid == SECP256K1_OID => {}
        None if !require_curve => {}
        _ => return Err("EC private key curve must be secp256k1".to_string()),
    }
    if ec.private_key.is_empty() || ec.private_key.len() > 32 {
        return Err("secp256k1 private key must be at most 32 bytes".to_string());
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    let offset = 32 - ec.private_key.len();
    secret[offset..].copy_from_slice(ec.private_key);
    Identity::secp256k1(*secret).map_err(|error| error.to_string())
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

fn default_name(dir: &Path) -> Result<Option<String>, String> {
    let path = dir.join("identity_defaults.json");
    if !path.exists() {
        return Ok(None);
    }
    let defaults: IdentityDefaults = read_json(&path)?;
    Ok(Some(defaults.default))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("parse {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkcs8::der::Encode as _;
    use pkcs8::der::asn1::{BitStringRef, OctetString};
    use pkcs8::{AlgorithmIdentifierRef, LineEnding, PrivateKeyInfo};

    #[test]
    fn ed25519_pkcs8_v2_with_public_key_loads_seed_not_public_key() {
        let seed = [0x42u8; 32];
        let expected = Identity::ed25519(seed);
        let pub_der = expected.public_key_der().unwrap();
        let pub_bytes = &pub_der[pub_der.len() - 32..];
        assert_ne!(pub_bytes, &seed);

        let key_octet = OctetString::new(seed).unwrap();
        let key_der = key_octet.to_der().unwrap();
        let info = PrivateKeyInfo {
            algorithm: AlgorithmIdentifierRef {
                oid: ED25519_OID,
                parameters: None,
            },
            private_key: OctetStringRef::new(&key_der).unwrap(),
            public_key: Some(BitStringRef::from_bytes(pub_bytes).unwrap()),
        };
        let doc = SecretDocument::encode_msg(&info).unwrap();
        let pem = doc.to_pem("PRIVATE KEY", LineEnding::LF).unwrap();

        let loaded = identity_from_pem(pem.as_bytes(), None).unwrap();
        assert_eq!(loaded.sender(), expected.sender());
    }

    #[test]
    fn public_key_pem_is_rejected() {
        let seed = [0x11u8; 32];
        let pub_der = Identity::ed25519(seed).public_key_der().unwrap();
        let doc = SecretDocument::try_from(pub_der.as_slice()).unwrap();
        let pem = doc.to_pem("PUBLIC KEY", LineEnding::LF).unwrap();

        let error = identity_from_pem(pem.as_bytes(), None).err().unwrap();
        assert!(error.contains("unsupported PEM label PUBLIC KEY"), "{error}");
    }

    #[test]
    fn secp256k1_sec1_pem_loads_and_non_secp256k1_is_rejected() {
        let secret = [0x22u8; 32];
        let expected = Identity::secp256k1(secret).unwrap();

        let ec = EcPrivateKey {
            private_key: &secret,
            parameters: Some(EcParameters::NamedCurve(SECP256K1_OID)),
            public_key: None,
        };
        let doc = SecretDocument::encode_msg(&ec).unwrap();
        let pem = doc.to_pem("EC PRIVATE KEY", LineEnding::LF).unwrap();
        let loaded = identity_from_pem(pem.as_bytes(), None).unwrap();
        assert_eq!(loaded.sender(), expected.sender());

        let p256_oid = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
        let p256 = EcPrivateKey {
            private_key: &secret,
            parameters: Some(EcParameters::NamedCurve(p256_oid)),
            public_key: None,
        };
        let p256_doc = SecretDocument::encode_msg(&p256).unwrap();
        let p256_pem = p256_doc.to_pem("EC PRIVATE KEY", LineEnding::LF).unwrap();
        let error = identity_from_pem(p256_pem.as_bytes(), None).err().unwrap();
        assert!(error.contains("secp256k1"), "{error}");

        let ec_inner = EcPrivateKey {
            private_key: &secret,
            parameters: None,
            public_key: None,
        };
        let ec_inner_der = ec_inner.to_der().unwrap();
        let params_der = SECP256K1_OID.to_der().unwrap();
        let pkcs8_info = PrivateKeyInfo {
            algorithm: AlgorithmIdentifierRef {
                oid: EC_PUBLIC_KEY_OID,
                parameters: Some(pkcs8::der::AnyRef::try_from(params_der.as_slice()).unwrap()),
            },
            private_key: OctetStringRef::new(&ec_inner_der).unwrap(),
            public_key: None::<BitStringRef<'_>>,
        };
        let pkcs8_doc = SecretDocument::encode_msg(&pkcs8_info).unwrap();
        let pkcs8_pem = pkcs8_doc.to_pem("PRIVATE KEY", LineEnding::LF).unwrap();
        let pkcs8_loaded = identity_from_pem(pkcs8_pem.as_bytes(), None).unwrap();
        assert_eq!(pkcs8_loaded.sender(), expected.sender());
    }

    #[test]
    fn encrypted_pkcs8_pem_decrypts_with_password_file() {
        let seed = [0x33u8; 32];
        let expected = Identity::ed25519(seed);
        let key_octet = OctetString::new(seed).unwrap();
        let key_der = key_octet.to_der().unwrap();
        let info = PrivateKeyInfo {
            algorithm: AlgorithmIdentifierRef {
                oid: ED25519_OID,
                parameters: None,
            },
            private_key: OctetStringRef::new(&key_der).unwrap(),
            public_key: None::<BitStringRef<'_>>,
        };
        let plain_doc = SecretDocument::encode_msg(&info).unwrap();
        let params = pkcs8::pkcs5::pbes2::Parameters::generate_scrypt_aes256cbc(
            pkcs8::pkcs5::scrypt::Params::new(4, 8, 1).unwrap(),
            &[0xaa; 16],
            [0xbb; 16],
        )
        .unwrap();
        let encrypted_bytes = params.encrypt(b"s3cr3t", plain_doc.as_bytes()).unwrap();
        let encrypted = pkcs8::EncryptedPrivateKeyInfo {
            encryption_algorithm: params.into(),
            encrypted_data: OctetStringRef::new(&encrypted_bytes).unwrap(),
        };
        let enc_doc = SecretDocument::encode_msg(&encrypted).unwrap();
        let enc_pem = enc_doc.to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF).unwrap();

        let dir = std::env::temp_dir().join(format!("teevm-cli-id-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pem_path = dir.join("enc.pem");
        let pw_path = dir.join("pw.txt");
        let bad_pw_path = dir.join("bad_pw.txt");
        std::fs::write(&pem_path, enc_pem.as_bytes()).unwrap();
        std::fs::write(&pw_path, "s3cr3t\n").unwrap();
        std::fs::write(&bad_pw_path, "wrong\n").unwrap();

        assert!(load(Some(pem_path.to_str().unwrap()), None, true).is_err());
        assert!(
            load(
                Some(pem_path.to_str().unwrap()),
                Some(bad_pw_path.to_str().unwrap()),
                true
            )
            .is_err()
        );
        let loaded = load_detailed(Some(pem_path.to_str().unwrap()), Some(pw_path.to_str().unwrap()), true).unwrap();
        assert_eq!(loaded.identity.sender(), expected.sender());
        assert_eq!(loaded.pem_path.as_deref(), Some(pem_path.as_path()));
        assert_eq!(loaded.password_path.as_deref(), Some(pw_path.as_path()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn assert_setup_guidance(error: &str) {
        assert!(
            error.contains("icp identity new <name> --storage plaintext && icp identity default <name>"),
            "{error}"
        );
        assert!(error.contains("--storage password"), "{error}");
        assert!(error.contains("--identity-password-file"), "{error}");
        assert!(error.contains("icp identity export <name>"), "{error}");
        assert!(error.contains("--storage keyring"), "{error}");
    }

    #[test]
    fn missing_and_anonymous_identities_return_actionable_errors_when_authenticated() {
        let base = std::env::temp_dir().join(format!("teevm-cli-auth-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        let missing_dir = base.join("missing");
        let missing_err = load_detailed_in(Some(&missing_dir), None, None, true).err().unwrap();
        assert!(missing_err.contains("identity_defaults.json"), "{missing_err}");
        assert_setup_guidance(&missing_err);
        let missing_anon = load_detailed_in(Some(&missing_dir), None, None, false).unwrap();
        assert_eq!(missing_anon.identity.sender(), Identity::anonymous().sender());

        let empty_dir = base.join("empty");
        std::fs::create_dir_all(&empty_dir).unwrap();
        let empty_dir_err = load_detailed_in(None, Some(empty_dir.to_str().unwrap()), None, true)
            .err()
            .unwrap();
        assert!(empty_dir_err.contains("identity_defaults.json"), "{empty_dir_err}");
        assert_setup_guidance(&empty_dir_err);
        assert_eq!(
            load_detailed_in(None, Some(empty_dir.to_str().unwrap()), None, false)
                .unwrap()
                .identity
                .sender(),
            Identity::anonymous().sender()
        );

        let default_anon_dir = base.join("default-anon");
        std::fs::create_dir_all(&default_anon_dir).unwrap();
        std::fs::write(
            default_anon_dir.join("identity_defaults.json"),
            r#"{"v":1,"default":"anonymous"}"#,
        )
        .unwrap();
        let default_anon_err = load_detailed_in(Some(&default_anon_dir), None, None, true)
            .err()
            .unwrap();
        assert!(default_anon_err.contains("anonymous"), "{default_anon_err}");
        assert_setup_guidance(&default_anon_err);
        assert_eq!(
            load_detailed_in(Some(&default_anon_dir), None, None, false)
                .unwrap()
                .identity
                .sender(),
            Identity::anonymous().sender()
        );

        let kind_anon_dir = base.join("kind-anon");
        std::fs::create_dir_all(&kind_anon_dir).unwrap();
        std::fs::write(
            kind_anon_dir.join("identity_defaults.json"),
            r#"{"v":1,"default":"guest"}"#,
        )
        .unwrap();
        std::fs::write(
            kind_anon_dir.join("identity_list.json"),
            r#"{"v":1,"identities":{"guest":{"kind":"anonymous"}}}"#,
        )
        .unwrap();
        let kind_anon_err = load_detailed_in(Some(&kind_anon_dir), None, None, true).err().unwrap();
        assert!(kind_anon_err.contains("anonymous"), "{kind_anon_err}");
        assert_setup_guidance(&kind_anon_err);

        let explicit_anon_err = load_detailed_in(Some(&default_anon_dir), Some("anonymous"), None, true)
            .err()
            .unwrap();
        assert!(explicit_anon_err.contains("anonymous"), "{explicit_anon_err}");
        assert_setup_guidance(&explicit_anon_err);
        assert_eq!(
            load_detailed_in(Some(&default_anon_dir), Some("anonymous"), None, false)
                .unwrap()
                .identity
                .sender(),
            Identity::anonymous().sender()
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
