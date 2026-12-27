use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use teevm_core::{RunOptions, SignatureScheme, updatable_vk};
use teevm_wasi_p3::{Identity, Session, SignerSession, parse_scheme, verify_keys, verify_output};
use zeroize::Zeroizing;

use crate::args::{
    Command, Flags, PreviousModule, SignDeployKey, SignDeploySource, SignerCommand, SignerIdentifier, VerifyCommand,
    VkSource, help, hex_bytes, parse,
};
use crate::identity::{load, load_detailed};
use crate::offline::{
    check_wasm_file, identifier_bytes, keygen, prepare_remote_sign_deploy, sign_deploy, vk_from_pubkey_file,
    vk_from_wasm_file, write_built_deploy,
};

pub async fn main() -> Result<(), String> {
    let args = wasip3::cli::environment::get_arguments();
    let invocation = parse(&args)?;
    match invocation.command {
        Command::Help { topic } => {
            print!("{}", help(topic.as_deref()));
            Ok(())
        }
        Command::Version => {
            println!("teevm {}", crate::VERSION);
            Ok(())
        }
        Command::Verify(command) => verify(command),
        Command::Keygen { out } => {
            let vk = keygen(Path::new(&out))?;
            println!("vk {vk}");
            Ok(())
        }
        Command::Vk { source } => {
            let vk = match source {
                VkSource::Pubkey(path) => vk_from_pubkey_file(Path::new(&path))?,
                VkSource::Wasm(path) => vk_from_wasm_file(Path::new(&path))?,
            };
            println!("{vk}");
            Ok(())
        }
        Command::SignDeploy {
            wasm,
            signed,
            out,
            allow_oversized,
        } => match signed {
            Some(SignDeployKey {
                source: SignDeploySource::RemoteSigner(identifier),
                version,
                previous,
            }) => {
                let result = sign_deploy_remote(
                    &invocation.flags,
                    Path::new(&wasm),
                    &identifier,
                    version,
                    previous.as_ref(),
                    out.as_deref().map(Path::new),
                    allow_oversized,
                )
                .await?;
                println!("vk {}", result.vk);
                println!("out {}", result.out_path.display());
                Ok(())
            }
            signed => {
                let result = sign_deploy(
                    Path::new(&wasm),
                    signed.as_ref(),
                    out.as_deref().map(Path::new),
                    allow_oversized,
                )?;
                println!("vk {}", result.vk);
                println!("out {}", result.out_path.display());
                Ok(())
            }
        },
        Command::Signer(command) => signer_network(&invocation.flags, command).await,
        Command::Check { wasm } => {
            let info = check_wasm_file(Path::new(&wasm))?;
            println!("ok");
            println!("vk {}", hex(info.vk.as_bytes()));
            println!("decompressed-bytes {}", info.decompressed_bytes);
            println!("transformed-bytes {}", info.transformed_bytes);
            println!("initial-pages {}", info.initial_pages);
            Ok(())
        }
        command => network(invocation.flags, command).await,
    }
}

async fn network(flags: Flags, command: Command) -> Result<(), String> {
    let require_authenticated = !matches!(command, Command::Prices);
    let session = open_session(&flags, require_authenticated)?;
    match command {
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
            println!("run-included-instructions {}", prices.run_included_instructions);
            println!("run-instruction-numerator {}", prices.run_instruction_numerator);
            println!("run-instruction-denominator {}", prices.run_instruction_denominator);
            println!("run-reservation {}", prices.run_reservation);
        }
        Command::LedgerBalance => {
            let balance = session.ledger_balance().await.map_err(|error| error.to_string())?;
            println!("balance {balance}");
        }
        Command::DepositAddress => {
            let address = session.deposit_address().await.map_err(|error| error.to_string())?;
            println!("deposit-address {address}");
        }
        Command::Claim { tx_hashes } => {
            let purchase = session
                .claim_deposits(&tx_hashes)
                .await
                .map_err(|error| error.to_string())?;
            println!("credited {}", purchase.credited);
            println!("balance {}", purchase.balance);
        }
        Command::Deploy { wasm, gzip, xz } => {
            let bytes = std::fs::read(&wasm).map_err(|error| format!("read {wasm}: {error}"))?;
            let vk = if xz {
                session.deploy_xz(&bytes).await.map_err(|error| error.to_string())?
            } else {
                session.deploy(&bytes, gzip).await.map_err(|error| error.to_string())?
            };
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
        Command::Help { .. }
        | Command::Version
        | Command::Verify(_)
        | Command::Keygen { .. }
        | Command::Vk { .. }
        | Command::SignDeploy { .. }
        | Command::Signer(_)
        | Command::Check { .. } => unreachable!(),
    }
    Ok(())
}

async fn sign_deploy_remote(
    flags: &Flags,
    wasm: &Path,
    identifier: &SignerIdentifier,
    version: u32,
    previous: Option<&PreviousModule>,
    out: Option<&Path>,
    allow_oversized: bool,
) -> Result<crate::offline::SignDeployOutput, String> {
    let loaded = load_detailed(flags.identity.as_deref(), flags.identity_password_file.as_deref(), true)?;
    let mut protected_inputs: Vec<(&str, &Path)> = Vec::new();
    if let Some(pem_path) = loaded.pem_path.as_deref() {
        protected_inputs.push(("--identity", pem_path));
    }
    if let Some(password_path) = loaded.password_path.as_deref() {
        protected_inputs.push(("--identity-password-file", password_path));
    }
    let prepared = prepare_remote_sign_deploy(
        wasm,
        identifier,
        version,
        previous,
        out,
        allow_oversized,
        &protected_inputs,
    )?;
    let session = open_signer_session_with_identity(flags, loaded.identity)?;
    let built = session
        .sign_program(
            &prepared.wasm_bytes,
            &prepared.identifier,
            version,
            prepared.previous_hash,
        )
        .await
        .map_err(|error| error.to_string())?;
    write_built_deploy(&built, &prepared.out_path, allow_oversized)
}

async fn signer_network(flags: &Flags, command: SignerCommand) -> Result<(), String> {
    match command {
        SignerCommand::PublicKey { identifier } => {
            let id = identifier_bytes(&identifier)?;
            let session = open_signer_session(flags)?;
            let public_key = session
                .fn_dsa_public_key(&id)
                .await
                .map_err(|error| error.to_string())?;
            let vk = updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &public_key);
            println!("public-key {}", hex(&public_key));
            println!("vk {}", hex(&vk));
        }
        SignerCommand::Sign { identifier, digest } => {
            let id = identifier_bytes(&identifier)?;
            let digest_bytes = hex_bytes(&digest)?;
            let digest: [u8; 32] = digest_bytes
                .try_into()
                .map_err(|_| "digest must be 32 bytes (64 hex characters)".to_string())?;
            let session = open_signer_session(flags)?;
            let signed = session
                .sign_fn_dsa(&id, &digest)
                .await
                .map_err(|error| error.to_string())?;
            println!("public-key {}", hex(&signed.public_key));
            println!("signature {}", hex(&signed.signature));
            println!("vk {}", hex(signed.vk().as_bytes()));
        }
    }
    Ok(())
}

fn open_signer_session(flags: &Flags) -> Result<SignerSession, String> {
    let identity = load(flags.identity.as_deref(), flags.identity_password_file.as_deref(), true)?;
    open_signer_session_with_identity(flags, identity)
}

fn open_signer_session_with_identity(flags: &Flags, identity: Identity) -> Result<SignerSession, String> {
    #[cfg(feature = "test-overrides")]
    {
        let url = flags.url.clone().ok_or("--url is required")?;
        let signer_id = flags.signer_id.clone().ok_or("--signer-id is required")?;
        let root_key = match flags.root_key.as_deref() {
            Some(value) => root_key_bytes(value)?,
            None => Vec::new(),
        };
        SignerSession::open(teevm_wasi_p3::SignerConfig {
            url,
            signer_id,
            identity,
            root_key,
        })
        .map_err(|error| error.to_string())
    }
    #[cfg(not(feature = "test-overrides"))]
    {
        let _ = flags;
        SignerSession::mainnet(identity).map_err(|error| error.to_string())
    }
}

fn open_session(flags: &Flags, require_authenticated: bool) -> Result<Session, String> {
    let identity = load(
        flags.identity.as_deref(),
        flags.identity_password_file.as_deref(),
        require_authenticated,
    )?;
    #[cfg(feature = "test-overrides")]
    {
        let url = flags.url.clone().ok_or("--url is required")?;
        let canister_id = flags.canister_id.clone().ok_or("--canister-id is required")?;
        let ledger_id = flags.ledger_id.clone().ok_or("--ledger-id is required")?;
        let root_key = match flags.root_key.as_deref() {
            Some(value) => root_key_bytes(value)?,
            None => Vec::new(),
        };
        Session::open(teevm_wasi_p3::Config {
            url,
            canister_id,
            ledger_id,
            identity,
            root_key,
        })
        .map_err(|error| error.to_string())
    }
    #[cfg(not(feature = "test-overrides"))]
    {
        let _ = flags;
        Session::mainnet(identity).map_err(|error| error.to_string())
    }
}

fn verify(command: VerifyCommand) -> Result<(), String> {
    match command {
        VerifyCommand::PublicKeys {
            vk,
            signing_nonce,
            canister_id,
            keys,
            attestation,
        } => {
            verify_keys(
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

#[cfg(feature = "test-overrides")]
fn root_key_bytes(value: &str) -> Result<Vec<u8>, String> {
    if value.len() == 266 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hex_bytes(value)
    } else {
        std::fs::read(value).map_err(|error| format!("read root key {value}: {error}"))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
