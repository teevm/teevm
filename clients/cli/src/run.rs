use std::collections::BTreeMap;
use std::io::Read;

use teevm_core::SignatureScheme;
use teevm_wasi_p3::{Config, Identity, Session, parse_scheme, verify_attestation, verify_keys, verify_output};

use crate::args::{Command, Flags, VerifyCommand, help, parse};

pub async fn main() -> Result<(), String> {
    let args = wasip3::cli::environment::get_arguments();
    let invocation = parse(&args)?;
    match invocation.command {
        Command::Help { topic } => {
            print!("{}", help(topic.as_deref()));
            Ok(())
        }
        Command::Verify(command) => verify(command),
        command => network(invocation.flags, command).await,
    }
}

async fn network(flags: Flags, command: Command) -> Result<(), String> {
    let mut session = Session::open(config(&flags)?)?;
    match command {
        Command::AttestationKey => {
            let key = session.attestation_key().await.map_err(|error| error.to_string())?;
            println!("public-key {}", hex(&key.public_key));
            println!("certificate {}", hex(&key.certificate));
        }
        Command::PublicKey {
            vk,
            signing_nonce,
            schemes,
        } => {
            let keys = session
                .public_keys(&hex_bytes(&vk)?, &hex_bytes(&signing_nonce)?, &schemes_of(&schemes)?)
                .await
                .map_err(|error| error.to_string())?;
            for (scheme, key) in keys.keys {
                println!("{} {}", scheme.id(), hex(&key));
            }
            println!("attestation {}", hex(&keys.attestation));
        }
        Command::Prices => {
            let prices = session.prices().await.map_err(|error| error.to_string())?;
            println!("deploy-base {}", prices.deploy_base);
            println!("deploy-per-byte {}", prices.deploy_per_byte);
            println!("prepare {}", prices.prepare);
            println!("public-key {}", prices.public_key);
            println!("run-base {}", prices.run_base);
            println!("run-instruction-numerator {}", prices.run_instruction_numerator);
            println!("run-instruction-denominator {}", prices.run_instruction_denominator);
        }
        Command::Deploy { wasm, gzip } => {
            let bytes = std::fs::read(&wasm).map_err(|error| format!("read {wasm}: {error}"))?;
            session
                .deploy_begin(u32::try_from(bytes.len()).map_err(|_| "wasm is too large")?, gzip)
                .map_err(|error| error.to_string())?;
            for chunk in bytes.chunks(teevm_wasi_p3::DEPLOY_CHUNK) {
                session.deploy_chunk(chunk).map_err(|error| error.to_string())?;
            }
            let vk = session.deploy_finish().await.map_err(|error| error.to_string())?;
            println!("vk {}", hex(&vk));
        }
        Command::Prepare { vk, nonce } => {
            let key = session
                .prepare(&hex_bytes(&vk)?, &hex_bytes(&nonce)?)
                .await
                .map_err(|error| error.to_string())?;
            println!("encryption-key {}", hex(&key));
        }
        Command::Run {
            vk,
            nonce,
            signing_nonce,
            schemes,
            input,
            expected_stdout,
        } => {
            let plaintext = read_input(input.as_deref())?;
            let expected = expected_stdout.as_deref().map(hex_bytes).transpose()?;
            let output = session
                .run(
                    &hex_bytes(&vk)?,
                    &hex_bytes(&nonce)?,
                    &hex_bytes(&signing_nonce)?,
                    &plaintext,
                    &schemes_of(&schemes)?,
                    expected.as_deref(),
                )
                .await
                .map_err(|error| error.to_string())?;
            println!("committed {}", hex(&output.committed));
            for (scheme, signature) in output.signatures {
                println!("signature {} {}", scheme.id(), hex(&signature));
            }
            for (scheme, key) in output.public_keys {
                println!("public-key {} {}", scheme.id(), hex(&key));
            }
            println!("attestation {}", hex(&output.attestation));
        }
        Command::Help { .. } | Command::Verify(_) => unreachable!(),
    }
    Ok(())
}

fn verify(command: VerifyCommand) -> Result<(), String> {
    match command {
        VerifyCommand::AttestationKey {
            public_key,
            certificate,
            canister_id,
            root_key,
            now_ns,
        } => {
            let key = verify_attestation(
                &hex_bytes(&public_key)?,
                &hex_bytes(&certificate)?,
                &canister_id,
                &root_key_bytes(&root_key)?,
                now_ns,
            )
            .map_err(|error| error.to_string())?;
            println!("public-key {}", hex(&key));
        }
        VerifyCommand::PublicKeys {
            attestation_key,
            vk,
            signing_nonce,
            canister_id,
            keys,
            attestation,
        } => {
            verify_keys(
                &hex_bytes(&attestation_key)?,
                &hex_bytes(&vk)?,
                &hex_bytes(&signing_nonce)?,
                &canister_id,
                &scheme_map(&keys)?,
                &hex_bytes(&attestation)?,
            )
            .map_err(|error| error.to_string())?;
            println!("ok");
        }
        VerifyCommand::Run {
            committed,
            signatures,
            public_keys,
        } => {
            verify_output(
                &hex_bytes(&committed)?,
                &scheme_map(&signatures)?,
                &scheme_map(&public_keys)?,
            )
            .map_err(|error| error.to_string())?;
            println!("ok");
        }
    }
    Ok(())
}

fn config(flags: &Flags) -> Result<Config, String> {
    let url = flags.url.clone().ok_or("--url is required")?;
    let canister_id = flags.canister_id.clone().ok_or("--canister-id is required")?;
    let identity = parse_identity(flags.identity.as_deref().ok_or("--identity is required")?)?;
    let root_key = match flags.root_key.as_deref() {
        Some(value) => root_key_bytes(value)?,
        None => Vec::new(),
    };
    Ok(Config {
        url,
        canister_id,
        identity,
        root_key,
    })
}

fn parse_identity(text: &str) -> Result<Identity, String> {
    if text == "anonymous" {
        return Ok(Identity::anonymous());
    }
    if let Some(path) = text.strip_prefix("ed25519:") {
        return Ok(Identity::ed25519(seed_file(path)?));
    }
    if let Some(path) = text.strip_prefix("secp256k1:") {
        return Identity::secp256k1(seed_file(path)?).map_err(|error| error.to_string());
    }
    Err("identity must be anonymous, ed25519:<path>, or secp256k1:<path>".to_string())
}

fn seed_file(path: &str) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path).map_err(|error| format!("read identity {path}: {error}"))?;
    let bytes = if bytes.len() == 32 {
        bytes
    } else {
        let text = std::str::from_utf8(bytes.trim_ascii())
            .map_err(|_| format!("identity file {path} is not 32 bytes or hex"))?;
        hex_bytes(text)?
    };
    bytes
        .try_into()
        .map_err(|_| format!("identity file {path} must be 32 bytes"))
}

fn schemes_of(text: &str) -> Result<Vec<SignatureScheme>, String> {
    if text == "all" {
        return Ok(SignatureScheme::ALL.to_vec());
    }
    text.split(',')
        .map(parse_scheme)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())
}

fn scheme_map(items: &[String]) -> Result<BTreeMap<SignatureScheme, Vec<u8>>, String> {
    let mut map = BTreeMap::new();
    for item in items {
        let (scheme, bytes) = item
            .split_once(':')
            .ok_or_else(|| format!("expected scheme:hex, got {item}"))?;
        map.insert(
            parse_scheme(scheme).map_err(|error| error.to_string())?,
            hex_bytes(bytes)?,
        );
    }
    Ok(map)
}

fn read_input(path: Option<&str>) -> Result<Vec<u8>, String> {
    match path {
        Some(path) => std::fs::read(path).map_err(|error| format!("read {path}: {error}")),
        None => {
            let mut bytes = Vec::new();
            std::io::stdin()
                .read_to_end(&mut bytes)
                .map_err(|error| error.to_string())?;
            Ok(bytes)
        }
    }
}

fn root_key_bytes(value: &str) -> Result<Vec<u8>, String> {
    if value.len() == 266 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hex_bytes(value)
    } else {
        std::fs::read(value).map_err(|error| format!("read root key {value}: {error}"))
    }
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("hex length must be even".to_string());
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).map_err(|_| "invalid hex".to_string()))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
