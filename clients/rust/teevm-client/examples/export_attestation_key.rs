use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use candid::{Decode, Encode, Principal};
use ic_agent::Agent;
use ic_agent::identity::AnonymousIdentity;
use sha2::{Digest as _, Sha256};
use teevm_client::{ATTESTATION_KEY_LEN, MAINNET_TEEVM, MAINNET_URL, RootKey, attestation_key_hash};
use teevm_core::{AttestationKeyResult, CERTIFICATE_MAX_AGE, verify_attestation_key};

const DEFAULT_PIN_PATH: &str = "clients/rust/teevm-core/src/mainnet_attestation_key.hex";
const DEFAULT_CERT_FIXTURE_PATH: &str = "clients/rust/teevm-core/tests/mainnet_attestation_cert.txt";
const PRODUCTION_IDS_PATH: &str = ".icp/data/mappings/production.ids.json";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."))
}

const HELP: &str = "\
export-attestation-key — fetch, verify, and export teeVM's pinned Falcon-1024 attestation key

Usage:
  scripts/export-attestation-key.sh [OPTIONS]
  just export-attestation-key [OPTIONS]

Online mode (default):
  Queries `attestation_key` from the deployed canister and verifies its IC
  state-tree certificate against the IC root key and canister id.

Offline verification mode:
  Verifies a captured `(public_key, certificate)` pair without any network call.

Options:
  --url URL                IC HTTP boundary URL (default: https://ic0.app)
  --canister-id ID         teeVM canister principal (default: teevm in
                           .icp/data/mappings/production.ids.json, else tacke-5iaaa-aaaay-aae4q-cai)
  --root-key HEX_OR_PATH   133-byte DER IC root key as hex or file path (default: mainnet root key)
  --max-age-ns N           Certificate freshness window in nanoseconds (default: 300000000000)
  --from-capture PATH      Verify a captured attestation_key text file offline (no network)
  --public-key HEX         Verify this 1793-byte Falcon public key hex offline (with --certificate)
  --certificate HEX        Verify this CBOR IC certificate hex offline (with --public-key)
  --now-ns N               Verification Unix timestamp in nanoseconds (for offline mode)
  --write [PATH]           Write verified key hex to PATH (default: clients/rust/teevm-core/src/mainnet_attestation_key.hex
                           and update clients/rust/teevm-core/tests/mainnet_attestation_cert.txt)
  --raw-hex                Print only the verified 3586-character lowercase hex key
  -h, --help               Show this help
";

#[derive(Default)]
struct Args {
    url: Option<String>,
    canister_id: Option<String>,
    root_key: Option<String>,
    max_age_ns: Option<u128>,
    from_capture: Option<PathBuf>,
    public_key_hex: Option<String>,
    certificate_hex: Option<String>,
    now_ns: Option<u128>,
    write_path: Option<PathBuf>,
    raw_hex: bool,
    help: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args = parse_args(env::args().skip(1).collect())?;
    if args.help {
        print!("{HELP}");
        return Ok(());
    }

    let canister_text = match args.canister_id {
        Some(id) => id,
        None => read_production_teevm_id().unwrap_or_else(|| MAINNET_TEEVM.to_string()),
    };
    let canister_id = Principal::from_text(&canister_text)
        .map_err(|error| format!("invalid canister id {canister_text:?}: {error}"))?;
    let root_key = match args.root_key.as_deref() {
        Some(value) => RootKey::from_der(load_root_key(value)?).map_err(|error| error.to_string())?,
        None => RootKey::mainnet(),
    };
    let max_age_ns = args.max_age_ns.unwrap_or(CERTIFICATE_MAX_AGE);

    let (public_key, certificate, now_ns) = if let Some(path) = args.from_capture.as_deref() {
        if args.public_key_hex.is_some() || args.certificate_hex.is_some() {
            return Err("--from-capture cannot be combined with --public-key or --certificate".to_string());
        }
        let (pk, cert, captured_now) = parse_capture_file(path)?;
        (pk, cert, args.now_ns.unwrap_or(captured_now))
    } else if args.public_key_hex.is_some() || args.certificate_hex.is_some() {
        let pk_hex = args
            .public_key_hex
            .as_deref()
            .ok_or("--public-key is required with --certificate")?;
        let cert_hex = args
            .certificate_hex
            .as_deref()
            .ok_or("--certificate is required with --public-key")?;
        let pk = decode_hex(pk_hex)?;
        let cert = decode_hex(cert_hex)?;
        let now = match args.now_ns {
            Some(ns) => ns,
            None => current_unix_time_ns()?,
        };
        (pk, cert, now)
    } else {
        let url = args.url.as_deref().unwrap_or(MAINNET_URL);
        let (pk, cert) = fetch_attestation_key(url, canister_id, &root_key).await?;
        let now = match args.now_ns {
            Some(ns) => ns,
            None => current_unix_time_ns()?,
        };
        (pk, cert, now)
    };

    let verified = verify_attestation_key(&public_key, &certificate, &canister_id, &root_key, now_ns, max_age_ns)
        .map_err(|error| format!("IC certificate verification failed: {error}"))?;
    let verified_key = verified.public_key();
    if verified_key.len() != ATTESTATION_KEY_LEN {
        return Err(format!(
            "unexpected attestation key length {}, expected {ATTESTATION_KEY_LEN}",
            verified_key.len()
        ));
    }

    let key_hex = encode_hex(verified_key);
    let cert_hex = encode_hex(verified.certificate());
    let sha256_hex = encode_hex(&Sha256::digest(verified_key));
    let certified_data_hex = encode_hex(&attestation_key_hash(verified_key));

    let default_pin = repo_root().join(DEFAULT_PIN_PATH);
    let mut wrote_cert_fixture = None;
    if let Some(write_path) = args.write_path.as_deref() {
        write_atomic(write_path, &format!("{key_hex}\n"))?;
        if write_path == default_pin.as_path() {
            let cert_fixture = repo_root().join(DEFAULT_CERT_FIXTURE_PATH);
            let fixture_body = format!(
                "canister_id: {canister_text}\n\
                 public_key_sha256: {sha256_hex}\n\
                 certified_data: {certified_data_hex}\n\
                 verified_at_ns: {now_ns}\n\
                 certificate_hex:\n\
                 {cert_hex}\n"
            );
            write_atomic(&cert_fixture, &fixture_body)?;
            wrote_cert_fixture = Some(cert_fixture);
        }
    }

    if args.raw_hex {
        println!("{key_hex}");
    } else {
        println!("canister_id: {canister_text}");
        println!("public_key_len: {}", verified_key.len());
        println!("public_key_sha256: {sha256_hex}");
        println!("certified_data: {certified_data_hex}");
        println!("verified_at_ns: {now_ns}");
        if let Some(write_path) = args.write_path.as_deref() {
            println!("wrote_pin: {}", write_path.display());
        }
        if let Some(cert_path) = wrote_cert_fixture.as_deref() {
            println!("wrote_cert_fixture: {}", cert_path.display());
        }
        println!("public_key_hex:\n{key_hex}");
    }

    if canister_text != MAINNET_TEEVM {
        eprintln!(
            "note: verified canister {canister_text} differs from hardcoded MAINNET_TEEVM ({MAINNET_TEEVM}); \
             update MAINNET_TEEVM and MAINNET_TEEVM_PRINCIPAL if the production canister id changed"
        );
    }
    Ok(())
}

async fn fetch_attestation_key(
    url: &str,
    canister_id: Principal,
    root_key: &RootKey,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let agent = Agent::builder()
        .with_url(url)
        .with_identity(AnonymousIdentity)
        .build()
        .map_err(|error| format!("agent build failed: {error}"))?;
    agent.set_root_key(root_key.as_bytes().to_vec());
    let arg = Encode!().map_err(|error| format!("candid encode failed: {error}"))?;
    let reply = agent
        .query(&canister_id, "attestation_key")
        .with_arg(arg)
        .call()
        .await
        .map_err(|error| format!("attestation_key query failed: {error}"))?;
    let result = Decode!(&reply, AttestationKeyResult).map_err(|error| format!("candid decode failed: {error}"))?;
    let response = result.map_err(|error| format!("canister returned error: {error}"))?;
    Ok((response.public_key.into_vec(), response.certificate.into_vec()))
}

fn parse_args(raw: Vec<String>) -> Result<Args, String> {
    let mut args = Args::default();
    let mut index = 0;
    while index < raw.len() {
        match raw[index].as_str() {
            "-h" | "--help" => {
                args.help = true;
                return Ok(args);
            }
            "--url" => args.url = Some(next_value(&raw, &mut index, "--url")?),
            "--canister-id" => args.canister_id = Some(next_value(&raw, &mut index, "--canister-id")?),
            "--root-key" => args.root_key = Some(next_value(&raw, &mut index, "--root-key")?),
            "--max-age-ns" => {
                let value = next_value(&raw, &mut index, "--max-age-ns")?;
                args.max_age_ns = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--max-age-ns must be a non-negative integer, got {value:?}"))?,
                );
            }
            "--from-capture" => {
                args.from_capture = Some(PathBuf::from(next_value(&raw, &mut index, "--from-capture")?));
            }
            "--public-key" => args.public_key_hex = Some(next_value(&raw, &mut index, "--public-key")?),
            "--certificate" => args.certificate_hex = Some(next_value(&raw, &mut index, "--certificate")?),
            "--now-ns" => {
                let value = next_value(&raw, &mut index, "--now-ns")?;
                args.now_ns = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--now-ns must be a non-negative integer, got {value:?}"))?,
                );
            }
            "--write" => {
                if let Some(next) = raw.get(index + 1)
                    && !next.starts_with('-')
                {
                    index += 1;
                    args.write_path = Some(PathBuf::from(next));
                } else {
                    args.write_path = Some(repo_root().join(DEFAULT_PIN_PATH));
                }
            }
            "--raw-hex" => args.raw_hex = true,
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
        index += 1;
    }
    Ok(args)
}

fn next_value(raw: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    let value = raw.get(*index + 1).ok_or_else(|| format!("{flag} requires a value"))?;
    *index += 1;
    Ok(value.clone())
}

fn read_production_teevm_id() -> Option<String> {
    let text = fs::read_to_string(repo_root().join(PRODUCTION_IDS_PATH)).ok()?;
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("\"teevm\"") else {
            continue;
        };
        let rest = rest.trim_start().strip_prefix(':')?.trim_start();
        let value = rest.strip_prefix('"')?.split('"').next()?.trim();
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

fn load_root_key(value: &str) -> Result<Vec<u8>, String> {
    let stripped = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if stripped.len() == 266 && stripped.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return decode_hex(stripped);
    }
    let content = fs::read(value).map_err(|error| format!("read root key {value:?}: {error}"))?;
    if content.len() == 133 {
        return Ok(content);
    }
    if let Ok(text) = std::str::from_utf8(&content) {
        let trimmed = text.trim();
        if let Ok(bytes) = decode_hex(trimmed) {
            return Ok(bytes);
        }
    }
    Ok(content)
}

fn parse_capture_file(path: &Path) -> Result<(Vec<u8>, Vec<u8>, u128), String> {
    let text = fs::read_to_string(path).map_err(|error| format!("read capture {}: {error}", path.display()))?;
    let pk_hex = extract_section(&text, "public_key hex:")
        .or_else(|| extract_section(&text, "public_key_hex:"))
        .ok_or("capture file is missing `public_key hex:` section")?;
    let cert_hex = extract_section(&text, "certificate hex:")
        .or_else(|| extract_section(&text, "certificate_hex:"))
        .ok_or("capture file is missing `certificate hex:` section")?;
    let pk = decode_hex(&pk_hex)?;
    let cert = decode_hex(&cert_hex)?;
    let cert_time = extract_outer_cert_time_ns(&cert)
        .ok_or("could not locate outer certificate timestamp; pass --now-ns explicitly")?;
    Ok((pk, cert, cert_time))
}

fn extract_section(text: &str, heading: &str) -> Option<String> {
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim() == heading {
            let mut hex = String::new();
            for next in lines.by_ref() {
                let trimmed = next.trim();
                if trimmed.is_empty() || trimmed.contains(':') {
                    break;
                }
                hex.push_str(trimmed);
            }
            if !hex.is_empty() {
                return Some(hex);
            }
        }
    }
    None
}

/// Reads the first CBOR hash-tree `time` leaf (`44 "time" 82 03 <bstr(LEB128)>`) from a
/// captured IC certificate so offline verification can default `--now-ns` to the capture time.
fn extract_outer_cert_time_ns(cert: &[u8]) -> Option<u128> {
    const MARKER: &[u8] = b"\x44time\x82\x03";
    let start = cert.windows(MARKER.len()).position(|window| window == MARKER)? + MARKER.len();
    let hdr = *cert.get(start)?;
    let len = usize::from(hdr.checked_sub(0x40)?);
    if len == 0 || len > 16 {
        return None;
    }
    let leb = cert.get(start + 1..start + 1 + len)?;
    let mut value = 0u128;
    for (shift_index, byte) in leb.iter().enumerate() {
        value |= u128::from(byte & 0x7f) << (7 * shift_index);
    }
    Some(value)
}

fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|error| format!("create dir {}: {error}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).map_err(|error| format!("write {}: {error}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|error| format!("rename {} -> {}: {error}", tmp.display(), path.display()))
}

fn current_unix_time_ns() -> Result<u128, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .map_err(|error| format!("system clock before Unix epoch: {error}"))
}

fn decode_hex(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let clean: Vec<u8> = stripped.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_chunks::<2>().0 {
        let hi = nibble(chunk[0]).ok_or("invalid hex character")?;
        let lo = nibble(chunk[1]).ok_or("invalid hex character")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
