use std::collections::BTreeMap;
use std::io::Read;

use teevm_core::{ATTESTATION_KEY_LEN, AttestationKey, RunOptions, SignatureScheme};
use teevm_wasi_p3::{
    Session, parse_scheme, pinned_attestation_key, verify_attestation, verify_keys_any, verify_output,
};
use zeroize::Zeroizing;

use crate::args::{Command, Flags, VerifyCommand, help, hex_bytes, parse};
use crate::identity::load;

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
    let session = open_session(&flags)?;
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
            let nonce = match signing_nonce {
                Some(text) => hex_bytes(&text)?,
                None => vec![0; 32],
            };
            let keys = session
                .public_keys(&hex_bytes(&vk)?, &nonce, &schemes_of(&schemes)?)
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
        Command::LedgerBalance => {
            let balance = session.ledger_balance().await.map_err(|error| error.to_string())?;
            println!("ledger-balance {balance}");
        }
        Command::Deploy { wasm, gzip } => {
            let bytes = std::fs::read(&wasm).map_err(|error| format!("read {wasm}: {error}"))?;
            let vk = session.deploy(&bytes, gzip).await.map_err(|error| error.to_string())?;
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
            let plaintext = Zeroizing::new(read_input(input.as_deref())?);
            let expected = expected_stdout.as_deref().map(hex_bytes).transpose()?;
            let options = RunOptions {
                nonce: nonce
                    .as_deref()
                    .map(|text| teevm_core::Nonce::parse(&hex_bytes(text)?).map_err(|error| error.to_string()))
                    .transpose()?,
                signing_nonce: signing_nonce
                    .as_deref()
                    .map(|text| teevm_core::SigningNonce::parse(&hex_bytes(text)?).map_err(|error| error.to_string()))
                    .transpose()?,
                schemes: Some(schemes_of(&schemes)?.into_iter().collect()),
                expected_stdout: expected,
            };
            let output = session
                .run(&hex_bytes(&vk)?, &plaintext, options)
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

fn open_session(flags: &Flags) -> Result<Session, String> {
    let identity = load(flags.identity.as_deref(), flags.identity_password_file.as_deref())?;
    #[cfg(feature = "test-overrides")]
    let mut session = {
        let url = flags.url.clone().ok_or("--url is required")?;
        let canister_id = flags.canister_id.clone().ok_or("--canister-id is required")?;
        let ledger_id = flags.ledger_id.clone().ok_or("--ledger-id is required")?;
        let root_key = match flags.root_key.as_deref() {
            Some(value) => root_key_bytes(value)?,
            None => Vec::new(),
        };
        let first_key = flags.attestation_keys.first().ok_or("--attestation-key is required")?;
        let attestation_key = attestation_key_bytes(first_key)?;
        Session::open(teevm_wasi_p3::Config {
            url,
            canister_id,
            ledger_id,
            identity,
            root_key,
            attestation_key,
        })
        .map_err(|error| error.to_string())?
    };
    #[cfg(not(feature = "test-overrides"))]
    let mut session = Session::mainnet(identity).map_err(|error| error.to_string())?;

    if !flags.attestation_keys.is_empty() {
        let keys = flags
            .attestation_keys
            .iter()
            .map(|value| {
                let bytes = attestation_key_bytes(value)?;
                AttestationKey::from_bytes(bytes).map_err(|error| error.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        session.set_pinned_attestation_keys(keys);
    } else if !cfg!(feature = "test-overrides") && flags.ic_cert {
        session.use_ic_certificate_attestation();
    }
    Ok(session)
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
            attestation_keys,
            vk,
            signing_nonce,
            canister_id,
            keys,
            attestation,
        } => {
            let parsed_keys: Vec<Vec<u8>> = if attestation_keys.is_empty() {
                vec![pinned_attestation_key().to_vec()]
            } else {
                attestation_keys
                    .iter()
                    .map(|value| attestation_key_bytes(value))
                    .collect::<Result<Vec<_>, _>>()?
            };
            let key_slices: Vec<&[u8]> = parsed_keys.iter().map(Vec::as_slice).collect();
            verify_keys_any(
                &key_slices,
                &hex_bytes(&vk)?,
                &hex_bytes(&signing_nonce)?,
                canister_id.as_deref().unwrap_or(""),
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

fn attestation_key_bytes(value: &str) -> Result<Vec<u8>, String> {
    let stripped = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if stripped.len() == ATTESTATION_KEY_LEN * 2 && stripped.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hex_bytes(stripped)
    } else {
        let content = std::fs::read(value).map_err(|error| format!("read attestation key {value}: {error}"))?;
        if content.len() == ATTESTATION_KEY_LEN {
            return Ok(content);
        }
        if let Ok(text) = std::str::from_utf8(&content) {
            let trimmed = text.trim();
            let trimmed = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if trimmed.len() == ATTESTATION_KEY_LEN * 2 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return hex_bytes(trimmed);
            }
        }
        Ok(content)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
