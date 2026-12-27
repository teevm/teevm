use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

const ATTESTATION_KEY_LEN: usize = 1793;
const MAINNET_KEY_FILE: &str = "src/mainnet_attestation_key.hex";
const OVERRIDE_ENV: &str = "TEEVM_ATTESTATION_KEY";
const MAINNET_WATCHER_URL: &str = "https://teevm-deposit-watcher.teevm.workers.dev";
const WATCHER_OVERRIDE_ENV: &str = "TEEVM_DEPOSIT_WATCHER_URL";

fn main() {
    println!("cargo:rerun-if-changed={MAINNET_KEY_FILE}");

    let mainnet_hex = fs::read_to_string(MAINNET_KEY_FILE)
        .unwrap_or_else(|error| panic!("failed to read {MAINNET_KEY_FILE}: {error}"));
    let mainnet_bytes = decode_key_hex(&mainnet_hex, MAINNET_KEY_FILE);

    let test_overrides = env::var_os("CARGO_FEATURE_TEST_OVERRIDES").is_some();
    let pinned_bytes = if test_overrides {
        println!("cargo:rerun-if-env-changed={OVERRIDE_ENV}");
        match env::var(OVERRIDE_ENV) {
            Ok(value) if !value.trim().is_empty() => decode_key_hex(&value, OVERRIDE_ENV),
            Ok(_) | Err(env::VarError::NotPresent) => mainnet_bytes.clone(),
            Err(env::VarError::NotUnicode(_)) => {
                panic!("{OVERRIDE_ENV} must be valid UTF-8 hex")
            }
        }
    } else {
        mainnet_bytes.clone()
    };

    let (pinned_watcher_url, custom_watcher_url) = if test_overrides {
        println!("cargo:rerun-if-env-changed={WATCHER_OVERRIDE_ENV}");
        match env::var(WATCHER_OVERRIDE_ENV) {
            Ok(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    (String::new(), None)
                } else {
                    validate_watcher_url(trimmed);
                    let normalized = trimmed.trim_end_matches('/').to_string();
                    (normalized.clone(), Some(normalized))
                }
            }
            Err(env::VarError::NotPresent) => (MAINNET_WATCHER_URL.to_string(), None),
            Err(env::VarError::NotUnicode(_)) => {
                panic!("{WATCHER_OVERRIDE_ENV} must be valid UTF-8")
            }
        }
    } else {
        (MAINNET_WATCHER_URL.to_string(), None)
    };

    let mut generated = String::with_capacity(32 * 1024);
    write_const(&mut generated, "MAINNET_ATTESTATION_KEY", &mainnet_bytes);
    write_const(&mut generated, "PINNED_ATTESTATION_KEY", &pinned_bytes);
    writeln!(
        generated,
        "pub const MAINNET_DEPOSIT_WATCHER_URL: &str = {MAINNET_WATCHER_URL:?};"
    )
    .unwrap();
    writeln!(
        generated,
        "pub const PINNED_DEPOSIT_WATCHER_URL: &str = {pinned_watcher_url:?};"
    )
    .unwrap();
    match custom_watcher_url {
        Some(url) => writeln!(
            generated,
            "pub const CUSTOM_DEPOSIT_WATCHER_URL: Option<&str> = Some({url:?});"
        )
        .unwrap(),
        None => writeln!(generated, "pub const CUSTOM_DEPOSIT_WATCHER_URL: Option<&str> = None;").unwrap(),
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    fs::write(out_dir.join("mainnet_attestation_key.rs"), generated)
        .expect("failed to write generated attestation key file");
}

fn validate_watcher_url(url: &str) {
    assert!(
        url.starts_with("http://") || url.starts_with("https://"),
        "{WATCHER_OVERRIDE_ENV} must start with http:// or https://, got {url:?}"
    );
}

fn decode_key_hex(raw: &str, source: &str) -> Vec<u8> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let clean: Vec<u8> = stripped.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    assert!(
        clean.len() == ATTESTATION_KEY_LEN * 2,
        "{source} must encode exactly {ATTESTATION_KEY_LEN} bytes ({} hex chars), got {} hex chars",
        ATTESTATION_KEY_LEN * 2,
        clean.len()
    );
    let mut bytes = Vec::with_capacity(ATTESTATION_KEY_LEN);
    for chunk in clean.as_chunks::<2>().0 {
        let hi = nibble(chunk[0]).unwrap_or_else(|| panic!("{source} contains non-hex byte"));
        let lo = nibble(chunk[1]).unwrap_or_else(|| panic!("{source} contains non-hex byte"));
        bytes.push((hi << 4) | lo);
    }
    bytes
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn write_const(out: &mut String, name: &str, bytes: &[u8]) {
    writeln!(out, "pub const {name}: [u8; {ATTESTATION_KEY_LEN}] = [").unwrap();
    for chunk in bytes.chunks(16) {
        out.push_str("    ");
        for byte in chunk {
            write!(out, "0x{byte:02x}, ").unwrap();
        }
        out.push('\n');
    }
    out.push_str("];\n");
}
