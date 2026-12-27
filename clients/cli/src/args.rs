/// Parsed CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// Shared flags.
    pub flags: Flags,
    /// Subcommand.
    pub command: Command,
}

/// Flags shared by every network command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Flags {
    /// IC HTTP URL. Test builds only.
    pub url: Option<String>,
    /// teeVM canister id. Test builds only.
    pub canister_id: Option<String>,
    /// Ledger canister id. Test builds only.
    pub ledger_id: Option<String>,
    /// Remote signer canister id. Test builds only.
    pub signer_id: Option<String>,
    /// Identity name or path.
    pub identity: Option<String>,
    /// Password file for an encrypted identity PEM.
    pub identity_password_file: Option<String>,
    /// Root key hex or path. Test builds only.
    pub root_key: Option<String>,
}

/// CLI subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print help.
    Help {
        /// Optional subcommand whose help was requested.
        topic: Option<String>,
    },
    /// Print CLI version.
    Version,
    /// Fetch scheme public keys.
    PublicKey {
        /// VK hex.
        vk: String,
        /// Signing nonce hex. Empty selects 32 zero bytes.
        signing_nonce: Option<String>,
        /// Scheme ids, `falcon`, or `all`.
        schemes: String,
    },
    /// Read prices.
    Prices,
    /// Read the caller's ledger balance.
    LedgerBalance,
    /// Read the caller's Ethereum deposit address.
    DepositAddress,
    /// Claim finalized Ethereum stablecoin deposits.
    Claim {
        /// Validated, deduplicated `0x`-prefixed 32-byte transaction hashes.
        tx_hashes: Vec<String>,
    },
    /// Deploy an immutable module.
    Deploy {
        /// Wasm path (raw, gzipped, or xz-compressed).
        wasm: String,
        /// Gzip the module before deploy.
        gzip: bool,
        /// XZ-compress the module before deploy.
        xz: bool,
    },
    /// Prepare a run.
    Prepare {
        /// VK hex.
        vk: String,
        /// Prepare nonce hex.
        nonce: String,
    },
    /// Seal input, run, and verify.
    Run {
        /// VK hex.
        vk: String,
        /// Prepare nonce hex. Absent draws a fresh nonce.
        nonce: Option<String>,
        /// Signing nonce hex. Absent is 32 zero bytes.
        signing_nonce: Option<String>,
        /// Scheme ids, `falcon`, or `all`.
        schemes: String,
        /// Input file. `None` reads stdin.
        input: Option<String>,
        /// Expected stdout hex.
        expected_stdout: Option<String>,
    },
    /// Offline verification.
    Verify(VerifyCommand),
    /// Generate a Falcon-1024 developer key pair offline.
    Keygen {
        /// Output JSON file path.
        out: String,
    },
    /// Compute a module VK offline.
    Vk {
        /// Input source (`--pubkey` or `--wasm`).
        source: VkSource,
    },
    /// Build a Candid-encoded `DeployRequest` offline or via the remote signer.
    SignDeploy {
        /// Wasm module path (raw, gzipped, or xz-compressed).
        wasm: String,
        /// Developer signing options. `None` builds an immutable deploy.
        signed: Option<SignDeployKey>,
        /// Output path. `None` defaults to `<wasm>.deploy.bin`.
        out: Option<String>,
        /// Allow Candid output larger than the 2 MiB ICP ingress limit.
        allow_oversized: bool,
    },
    /// Query or sign with the remote signer canister.
    Signer(SignerCommand),
    /// Validate and transform a guest Wasm module offline.
    Check {
        /// Wasm module path (raw, gzipped, or xz-compressed).
        wasm: String,
    },
}

/// Input source for `teevm vk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VkSource {
    /// Developer-key JSON file or raw hex public key file.
    Pubkey(String),
    /// Raw, gzipped, or xz-compressed Wasm module.
    Wasm(String),
}

/// Previous module reference for an updatable `sign` replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviousModule {
    /// Path to the previous raw, gzipped, or xz-compressed Wasm module.
    Wasm(String),
    /// 64-character hex BLAKE3 hash of the previous decompressed Wasm module.
    Hash(String),
}

/// Key derivation identifier for the remote signer canister.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerIdentifier {
    /// UTF-8 identifier bytes.
    Text(String),
    /// Hex-encoded identifier bytes.
    Hex(String),
}

/// Developer signing key source for an updatable `sign`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignDeploySource {
    /// Local developer-key JSON file path.
    KeyFile(String),
    /// Remote signer canister key identifier.
    RemoteSigner(SignerIdentifier),
}

/// Signing parameters for an updatable `sign`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignDeployKey {
    /// Developer signing key source (local key file or remote signer).
    pub source: SignDeploySource,
    /// Deploy version (at least 1).
    pub version: u32,
    /// Previous Wasm module or hash for a replacement deploy.
    pub previous: Option<PreviousModule>,
}

/// Remote signer subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerCommand {
    /// Fetch the Falcon-1024 verifying key for an identifier.
    PublicKey {
        /// Key derivation identifier.
        identifier: SignerIdentifier,
    },
    /// Sign a 32-byte digest with Falcon-1024 for an identifier.
    Sign {
        /// Key derivation identifier.
        identifier: SignerIdentifier,
        /// 32-byte digest hex.
        digest: String,
    },
}

/// Offline verify subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyCommand {
    /// Check a public-keys attestation against this build's pinned attestation key.
    PublicKeys {
        /// VK hex.
        vk: String,
        /// Signing nonce hex.
        signing_nonce: String,
        /// Canister id. Absent selects mainnet.
        canister_id: Option<String>,
        /// `scheme:hex` pairs.
        keys: Vec<String>,
        /// Attestation hex.
        attestation: String,
    },
    /// Check stdout signatures.
    Run {
        /// Committed stdout hex.
        committed: String,
        /// `scheme:hex` signatures.
        signatures: Vec<String>,
        /// `scheme:hex` public keys.
        public_keys: Vec<String>,
    },
}

/// Parses argv. `args[0]` is the program name.
pub fn parse(args: &[String]) -> Result<Invocation, String> {
    let mut flags = Flags::default();
    let mut rest = Vec::new();
    let mut index = 1;
    while index < args.len() {
        if args[index] == "--" {
            index += 1;
            continue;
        }
        let arg = &args[index];
        if arg == "--help" || arg == "-h" {
            let topic = args.get(index + 1).filter(|value| !value.starts_with('-')).cloned();
            return Ok(Invocation {
                flags,
                command: Command::Help { topic },
            });
        }
        if arg == "--version" || arg == "-V" {
            if let Some(extra) = args.get(index + 1) {
                return Err(format!("unexpected argument {extra}"));
            }
            return Ok(Invocation {
                flags,
                command: Command::Version,
            });
        }
        if cfg!(feature = "test-overrides")
            && let Some(value) = flag_value(args, &mut index, "--url")?
        {
            flags.url = Some(value);
        } else if cfg!(feature = "test-overrides")
            && let Some(value) = flag_value(args, &mut index, "--canister-id")?
        {
            flags.canister_id = Some(value);
        } else if cfg!(feature = "test-overrides")
            && let Some(value) = flag_value(args, &mut index, "--ledger-id")?
        {
            flags.ledger_id = Some(value);
        } else if cfg!(feature = "test-overrides")
            && let Some(value) = flag_value(args, &mut index, "--signer-id")?
        {
            flags.signer_id = Some(value);
        } else if cfg!(feature = "test-overrides")
            && let Some(value) = flag_value(args, &mut index, "--root-key")?
        {
            flags.root_key = Some(value);
        } else if let Some(value) = flag_value(args, &mut index, "--identity")? {
            flags.identity = Some(value);
        } else if let Some(value) = flag_value(args, &mut index, "--identity-password-file")? {
            flags.identity_password_file = Some(value);
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag {arg}"));
        } else {
            rest.push(arg.clone());
            index += 1;
            rest.extend(args[index..].iter().cloned());
            break;
        }
        index += 1;
    }
    if rest.is_empty() {
        return Ok(Invocation {
            flags,
            command: Command::Help { topic: None },
        });
    }
    let command = parse_command(&rest)?;
    Ok(Invocation { flags, command })
}

fn parse_command(args: &[String]) -> Result<Command, String> {
    match args[0].as_str() {
        "help" => {
            if args.len() > 2 {
                return Err(format!("unexpected argument {}", args[2]));
            }
            if let Some(topic) = args.get(1)
                && topic.starts_with('-')
            {
                return Err(format!("unknown flag {topic}"));
            }
            Ok(Command::Help {
                topic: args.get(1).cloned(),
            })
        }
        "prices" => {
            expect_flags(&args[1..], &[], &[])?;
            Ok(Command::Prices)
        }
        "balance" => {
            expect_flags(&args[1..], &[], &[])?;
            Ok(Command::LedgerBalance)
        }
        "deposit-address" => {
            expect_flags(&args[1..], &[], &[])?;
            Ok(Command::DepositAddress)
        }
        "claim" => parse_claim(&args[1..]),
        "public-key" => {
            expect_flags(&args[1..], &["--vk", "--signing-nonce", "--scheme"], &[])?;
            Ok(Command::PublicKey {
                vk: required(args, "--vk")?,
                signing_nonce: optional(args, "--signing-nonce"),
                schemes: optional(args, "--scheme").unwrap_or_else(|| "falcon".to_string()),
            })
        }
        "deploy" => {
            expect_flags(&args[1..], &["--wasm"], &["--gzip", "--xz"])?;
            let gzip = args.iter().any(|arg| arg == "--gzip");
            let xz = args.iter().any(|arg| arg == "--xz");
            if gzip && xz {
                return Err("--gzip and --xz cannot both be set".to_string());
            }
            Ok(Command::Deploy {
                wasm: required(args, "--wasm")?,
                gzip,
                xz,
            })
        }
        "prepare" => {
            expect_flags(&args[1..], &["--vk", "--nonce"], &[])?;
            Ok(Command::Prepare {
                vk: required(args, "--vk")?,
                nonce: required(args, "--nonce")?,
            })
        }
        "run" => {
            expect_flags(
                &args[1..],
                &[
                    "--vk",
                    "--nonce",
                    "--signing-nonce",
                    "--scheme",
                    "--input",
                    "--expected-stdout",
                ],
                &[],
            )?;
            Ok(Command::Run {
                vk: required(args, "--vk")?,
                nonce: optional(args, "--nonce"),
                signing_nonce: optional(args, "--signing-nonce"),
                schemes: optional(args, "--scheme").unwrap_or_else(|| "falcon".to_string()),
                input: optional(args, "--input"),
                expected_stdout: optional(args, "--expected-stdout"),
            })
        }
        "verify" => parse_verify(&args[1..]),
        "keygen" => parse_keygen(&args[1..]),
        "vk" => parse_vk(&args[1..]),
        "sign" => parse_sign_deploy(&args[1..]),
        "signer" => parse_signer(&args[1..]),
        "check" => parse_check(&args[1..]),
        other => Err(format!("unknown command {other}")),
    }
}

fn parse_check(args: &[String]) -> Result<Command, String> {
    expect_flags(args, &["--wasm"], &[])?;
    let wasm = single_required(args, "--wasm")?;
    Ok(Command::Check { wasm })
}

fn parse_claim(args: &[String]) -> Result<Command, String> {
    const MAX_CLAIM_TRANSACTIONS: usize = 20;
    if args.is_empty() {
        return Err("claim requires at least one transaction hash".to_string());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut tx_hashes = Vec::new();
    for arg in args {
        if arg.starts_with('-') {
            return Err(format!("unknown flag {arg}"));
        }
        let Some(hex) = arg.strip_prefix("0x") else {
            return Err(format!(
                "invalid transaction hash {arg}: expected 0x followed by 64 hex characters"
            ));
        };
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid transaction hash {arg}: expected 0x followed by 64 hex characters"
            ));
        }
        let normalized = format!("0x{}", hex.to_ascii_lowercase());
        if seen.insert(normalized.clone()) {
            tx_hashes.push(normalized);
        }
    }
    if tx_hashes.len() > MAX_CLAIM_TRANSACTIONS {
        return Err(format!(
            "claim accepts at most {MAX_CLAIM_TRANSACTIONS} distinct transaction hashes, got {}",
            tx_hashes.len()
        ));
    }
    Ok(Command::Claim { tx_hashes })
}

fn parse_keygen(args: &[String]) -> Result<Command, String> {
    expect_flags(args, &["--out"], &[])?;
    let out = single_required(args, "--out")?;
    Ok(Command::Keygen { out })
}

fn parse_vk(args: &[String]) -> Result<Command, String> {
    expect_flags(args, &["--pubkey", "--wasm"], &[])?;
    let pubkey = single_optional(args, "--pubkey")?;
    let wasm = single_optional(args, "--wasm")?;
    match (pubkey, wasm) {
        (Some(path), None) => Ok(Command::Vk {
            source: VkSource::Pubkey(path),
        }),
        (None, Some(path)) => Ok(Command::Vk {
            source: VkSource::Wasm(path),
        }),
        (Some(_), Some(_)) => Err("--pubkey and --wasm cannot both be set".to_string()),
        (None, None) => Err("vk requires --pubkey or --wasm".to_string()),
    }
}

fn parse_sign_deploy(args: &[String]) -> Result<Command, String> {
    expect_flags(
        args,
        &[
            "--wasm",
            "--key",
            "--remote-signer",
            "--remote-signer-hex",
            "--version",
            "--previous-wasm",
            "--previous-hash",
            "--out",
        ],
        &["--allow-oversized"],
    )?;
    let wasm = single_required(args, "--wasm")?;
    let key = single_optional(args, "--key")?;
    let remote_signer = single_optional(args, "--remote-signer")?;
    let remote_signer_hex = single_optional(args, "--remote-signer-hex")?;
    let version = single_optional(args, "--version")?;
    let previous_wasm = single_optional(args, "--previous-wasm")?;
    let previous_hash = single_optional(args, "--previous-hash")?;
    let out = single_optional(args, "--out")?;
    let allow_oversized = args.iter().any(|arg| arg == "--allow-oversized");

    let source = match (key, remote_signer, remote_signer_hex) {
        (None, None, None) => None,
        (Some(path), None, None) => Some(SignDeploySource::KeyFile(path)),
        (None, Some(id), None) => Some(SignDeploySource::RemoteSigner(SignerIdentifier::Text(id))),
        (None, None, Some(id_hex)) => Some(SignDeploySource::RemoteSigner(SignerIdentifier::Hex(id_hex))),
        _ => {
            return Err("--key, --remote-signer, and --remote-signer-hex cannot be combined".to_string());
        }
    };

    let signed = match source {
        None => {
            if version.is_some() {
                return Err("--version requires --key or --remote-signer".to_string());
            }
            if previous_wasm.is_some() {
                return Err("--previous-wasm requires --key or --remote-signer".to_string());
            }
            if previous_hash.is_some() {
                return Err("--previous-hash requires --key or --remote-signer".to_string());
            }
            None
        }
        Some(source) => {
            let version_text =
                version.ok_or_else(|| "--version is required when --key or --remote-signer is set".to_string())?;
            let version = version_text
                .parse::<u32>()
                .map_err(|_| format!("invalid --version {version_text}"))?;
            if version < 1 {
                return Err(format!("version must be at least 1, got {version}"));
            }
            let previous = match (previous_wasm, previous_hash) {
                (Some(_), Some(_)) => return Err("--previous-wasm and --previous-hash cannot both be set".to_string()),
                (Some(path), None) => Some(PreviousModule::Wasm(path)),
                (None, Some(hash)) => Some(PreviousModule::Hash(hash)),
                (None, None) => None,
            };
            Some(SignDeployKey {
                source,
                version,
                previous,
            })
        }
    };

    Ok(Command::SignDeploy {
        wasm,
        signed,
        out,
        allow_oversized,
    })
}

fn parse_signer(args: &[String]) -> Result<Command, String> {
    let Some(kind) = args.first() else {
        return Err("signer needs public-key or sign".to_string());
    };
    match kind.as_str() {
        "public-key" => {
            expect_flags(&args[1..], &["--identifier", "--identifier-hex"], &[])?;
            let identifier = parse_signer_identifier(&args[1..])?;
            Ok(Command::Signer(SignerCommand::PublicKey { identifier }))
        }
        "sign" => {
            expect_flags(&args[1..], &["--identifier", "--identifier-hex", "--digest"], &[])?;
            let identifier = parse_signer_identifier(&args[1..])?;
            let digest = single_required(&args[1..], "--digest")?;
            Ok(Command::Signer(SignerCommand::Sign { identifier, digest }))
        }
        other => Err(format!("unknown signer command {other}")),
    }
}

fn parse_signer_identifier(args: &[String]) -> Result<SignerIdentifier, String> {
    let text = single_optional(args, "--identifier")?;
    let hex = single_optional(args, "--identifier-hex")?;
    match (text, hex) {
        (Some(value), None) => Ok(SignerIdentifier::Text(value)),
        (None, Some(value)) => Ok(SignerIdentifier::Hex(value)),
        (Some(_), Some(_)) => Err("--identifier and --identifier-hex cannot both be set".to_string()),
        (None, None) => Err("signer requires --identifier or --identifier-hex".to_string()),
    }
}

fn expect_flags(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<(), String> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if value_flags.contains(&arg.as_str()) {
            let Some(value) = args.get(index + 1) else {
                return Err(format!("{arg} needs a value"));
            };
            if value.starts_with('-') {
                return Err(format!("{arg} needs a value"));
            }
            index += 2;
            continue;
        }
        if bool_flags.contains(&arg.as_str()) {
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown flag {arg}"));
        }
        return Err(format!("unexpected argument {arg}"));
    }
    Ok(())
}

fn parse_verify(args: &[String]) -> Result<Command, String> {
    let Some(kind) = args.first() else {
        return Err("verify needs public-keys or run".to_string());
    };
    match kind.as_str() {
        "public-keys" => {
            expect_flags(
                &args[1..],
                &["--vk", "--signing-nonce", "--canister-id", "--key", "--attestation"],
                &[],
            )?;
            Ok(Command::Verify(VerifyCommand::PublicKeys {
                vk: required(args, "--vk")?,
                signing_nonce: required(args, "--signing-nonce")?,
                canister_id: optional(args, "--canister-id"),
                keys: many(args, "--key"),
                attestation: required(args, "--attestation")?,
            }))
        }
        "run" => {
            expect_flags(&args[1..], &["--committed", "--signature", "--public-key"], &[])?;
            Ok(Command::Verify(VerifyCommand::Run {
                committed: required(args, "--committed")?,
                signatures: many(args, "--signature"),
                public_keys: many(args, "--public-key"),
            }))
        }
        other => Err(format!("unknown verify command {other}")),
    }
}

fn flag_value(args: &[String], index: &mut usize, name: &str) -> Result<Option<String>, String> {
    if args[*index] != name {
        return Ok(None);
    }
    let value = args.get(*index + 1).ok_or_else(|| format!("{name} needs a value"))?;
    *index += 1;
    Ok(Some(value.clone()))
}

fn required(args: &[String], name: &str) -> Result<String, String> {
    optional(args, name).ok_or_else(|| format!("{name} is required"))
}

fn optional(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|pair| pair[0] == name).map(|pair| pair[1].clone())
}

fn single_optional(args: &[String], name: &str) -> Result<Option<String>, String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == name
            && let Some(value) = args.get(index + 1)
        {
            values.push(value.clone());
            index += 2;
            continue;
        }
        index += 1;
    }
    match values.len() {
        0 => Ok(None),
        1 => Ok(values.into_iter().next()),
        _ => Err(format!("{name} cannot be set more than once")),
    }
}

fn single_required(args: &[String], name: &str) -> Result<String, String> {
    single_optional(args, name)?.ok_or_else(|| format!("{name} is required"))
}

fn many(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
        .collect()
}

#[cfg(any(test, all(target_os = "wasi", target_env = "p3")))]
pub(crate) fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return Err("invalid hex".to_string());
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).map_err(|_| "invalid hex".to_string()))
        .collect()
}

/// Help text for the program or one subcommand.
pub fn help(topic: Option<&str>) -> &'static str {
    match topic {
        None | Some("help") => HELP,
        Some("public-key") => HELP_PUBLIC_KEY,
        Some("prices") => HELP_PRICES,
        Some("balance") => HELP_LEDGER,
        Some("deposit-address") => HELP_DEPOSIT_ADDRESS,
        Some("claim") => HELP_CLAIM,
        Some("deploy") => HELP_DEPLOY,
        Some("prepare") => HELP_PREPARE,
        Some("run") => HELP_RUN,
        Some("verify") => HELP_VERIFY,
        Some("keygen") => HELP_KEYGEN,
        Some("vk") => HELP_VK,
        Some("sign") => HELP_SIGN_DEPLOY,
        Some("signer") => HELP_SIGNER,
        Some("check") => HELP_CHECK,
        Some(_) => HELP,
    }
}

#[cfg(not(feature = "test-overrides"))]
const HELP: &str = "\
teevm — call a teeVM canister from a WASI 0.3 component

Usage:
  teevm [--identity NAME-OR-PATH] <command>

Flags:
  --identity ID                 icp identity name, PEM path, or identity directory.
                                Default is the active icp identity.
  --identity-password-file PATH Password file for an encrypted identity PEM.
  -V, --version                 Show the CLI version.
  --help                        Show this help. `teevm --help run` shows one command.

Commands:
  public-key           Fetch and verify scheme public keys.
  prices               Read the prices query.
  balance              Read the caller's ledger balance.
  deposit-address      Read the caller's Ethereum deposit address.
  claim                Claim finalized Ethereum USDC/USDT deposits.
  deploy               Deploy an immutable Wasm module.
  prepare              Draw the HPKE input key for a prepare nonce.
  run                  Seal stdin or a file, run the guest, and verify signatures.
  verify               Check an attestation or signatures offline.
  keygen               Generate a Falcon-1024 developer key pair offline.
  vk                   Compute a module VK from a public key or Wasm offline.
  sign                 Build a Candid-encoded deploy request (offline or remote signer).
  signer               Query or sign with the remote signer canister.
  check                Validate and transform a guest Wasm module offline.

A network result is printed only after the matching offline check passes.
";

#[cfg(feature = "test-overrides")]
const HELP: &str = "\
teevm — call a teeVM canister from a WASI 0.3 component

Usage:
  teevm [--url URL] [--canister-id ID] [--ledger-id ID] [--signer-id ID] [--identity ID] [--root-key KEY] <command>

Flags:
  --url URL            IC HTTP boundary. Required for network commands.
  --canister-id ID     teeVM canister principal. Required for teeVM network commands.
  --ledger-id ID       Credit ledger canister principal. Required for teeVM network commands.
  --signer-id ID       Remote signer canister principal. Required for remote signer commands.
  --identity ID        icp identity name, PEM path, identity directory, or anonymous.
  --identity-password-file PATH Password file for an encrypted identity PEM.
  --root-key KEY       133-byte DER root key as hex, or a path to those bytes.
  -V, --version        Show the CLI version.
  --help               Show this help. `teevm --help run` shows one command.

Commands:
  public-key           Fetch and verify scheme public keys.
  prices               Read the prices query.
  balance              Read the caller's ledger balance.
  deposit-address      Read the caller's Ethereum deposit address.
  claim                Claim finalized Ethereum USDC/USDT deposits.
  deploy               Deploy an immutable Wasm module.
  prepare              Draw the HPKE input key for a prepare nonce.
  run                  Seal stdin or a file, run the guest, and verify signatures.
  verify               Check an attestation or signatures offline.
  keygen               Generate a Falcon-1024 developer key pair offline.
  vk                   Compute a module VK from a public key or Wasm offline.
  sign                 Build a Candid-encoded deploy request (offline or remote signer).
  signer               Query or sign with the remote signer canister.
  check                Validate and transform a guest Wasm module offline.

A network result is printed only after the matching offline check passes.
";

const HELP_PUBLIC_KEY: &str = "\
teevm public-key --vk HEX [--signing-nonce HEX] [--scheme falcon|all|SCHEME]

Fetches scheme public keys and checks the Falcon attestation under this build's
pinned attestation key. `--scheme` may be a comma-separated list. `falcon` is
`fn-dsa-1024-v0-4-0`. `all` requests every scheme. The default scheme is falcon.
An omitted `--signing-nonce` is 32 zero bytes.
";

const HELP_PRICES: &str = "\
teevm prices

Prints the uncertified prices query as microcent fields.
";

const HELP_LEDGER: &str = "\
teevm balance

Prints the caller's ledger balance in microcents.
";

const HELP_DEPOSIT_ADDRESS: &str = "\
teevm deposit-address

Prints the caller's EIP-55 checksummed Ethereum deposit address for USDC and USDT credits.
Requires a non-anonymous identity.
";

const HELP_CLAIM: &str = "\
teevm claim <tx_hash>...

Claims finalized USDC and USDT transfers sent to the caller's deposit address and prints
`credited` and `balance` in microcents. Accepts 1 to 20 distinct 0x-prefixed 32-byte
transaction hashes. Requires a non-anonymous identity; a qualifying first claim opens and
funds an account self-serve (rate-limited for new or underfunded accounts).
Uncredited finalized transfers in the claim must total at least $10 (1000000000 microcents).
For an existing account, the ledger keeps a $0.25 (25000000 microcents) fee whenever a claim
adds no credit, including below-minimum transfers, already-credited or unfinalized
transactions, and failed network reads, so retrying a failing claim spends credits.
";

const HELP_DEPLOY: &str = "\
teevm deploy --wasm PATH [--gzip | --xz]

Reads a raw, gzipped, or xz-compressed WASI preview 1 module, deploys it as an
immutable program, and prints the VK. Pass `--gzip` or `--xz` to compress the
wire payload. Wasmtime must preopen the directory that contains PATH.
";

const HELP_PREPARE: &str = "\
teevm prepare --vk HEX --nonce HEX

Calls `prepare` and prints the 1665-byte HPKE public key as hex.
";

const HELP_RUN: &str = "\
teevm run --vk HEX [--nonce HEX] [--signing-nonce HEX] [--scheme falcon] [--input PATH] [--expected-stdout HEX]

Reads private input from stdin, or from PATH when `--input` is set. The component seals
that input, runs the guest, and prints stdout only after every requested signature verifies.
An omitted `--nonce` draws a fresh prepare nonce. An omitted `--signing-nonce` is 32 zero bytes.
The default scheme is falcon. `--expected-stdout` is optional. ECDSA requires it.
When the flag is set, stdout must equal those bytes.
";

const HELP_VERIFY: &str = "\
teevm verify public-keys --vk HEX --signing-nonce HEX [--canister-id ID] --attestation HEX --key SCHEME:HEX
teevm verify run --committed HEX --signature SCHEME:HEX --public-key SCHEME:HEX

Offline checks against this build's pinned attestation key. These commands do not open an IC session.
";

const HELP_KEYGEN: &str = "\
teevm keygen --out PATH

Generates a Falcon-1024 (Fn_Dsa_1024_V0_4_0) developer key pair offline and writes JSON
with scheme, public_key, secret_key, and vk. Refuses to overwrite existing files or symlinks.
The installed wrapper sets umask 077 so the key file is created with mode 0600.
";

const HELP_VK: &str = "\
teevm vk (--pubkey PATH | --wasm PATH)

Computes a 32-byte module VK offline and prints it as lowercase hex.
`--pubkey` accepts a developer-key JSON file or a raw hex public key file.
`--wasm` accepts a raw, gzipped, or xz-compressed Wasm module, checks the \\0asm magic header, and hashes the decompressed bytes.
";

const HELP_SIGN_DEPLOY: &str = "\
teevm sign --wasm PATH [(--key PATH | --remote-signer ID | --remote-signer-hex HEX) --version N [--previous-wasm PATH | --previous-hash HEX]] [--out PATH] [--allow-oversized]

Builds a Candid-encoded DeployRequest for `icp canister call ... deploy --args-file PATH --args-format bin`.
Omit `--key` and `--remote-signer` for an immutable deploy (offline). Pass `--key` and `--version` (at least 1)
for an offline Falcon-1024 updatable deploy, or `--remote-signer` / `--remote-signer-hex` to sign with the
remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) using the configured `icp` identity in a single paid `sign` call.
Optional `--previous-wasm` or `--previous-hash` sets the replaced module hash. Output defaults to `<wasm>.deploy.bin`.
Enforces the 10 MiB decompressed Wasm limit and the 2 MiB ICP ingress limit (override ingress check with `--allow-oversized`).
";

const HELP_SIGNER: &str = "\
teevm signer public-key (--identifier TEXT | --identifier-hex HEX)
teevm signer sign (--identifier TEXT | --identifier-hex HEX) --digest HEX

Calls the remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) using the configured `icp` identity.
`public-key` fetches the 1793-byte Falcon-1024 verifying key and prints `public-key <hex>` and `vk <hex>`.
`sign` signs a 32-byte (64-hex) digest with Falcon-1024 (`DOMAIN_NONE`, `HASH_ID_RAW`) and prints
`public-key <hex>`, `signature <hex>`, and `vk <hex>` in one paid call.
Identifiers are at most 128 bytes. Both commands require a non-anonymous identity with ledger credits.
";

const HELP_CHECK: &str = "\
teevm check --wasm PATH

Validates a raw, gzipped, or xz-compressed WASI preview 1 guest module and runs the deploy-time
program-canister transform offline (using dummy canister id `aaaaa-aa`).
Prints `ok` plus module metadata on success and exits non-zero on failure.
";

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_string()).collect()
    }

    #[test]
    fn run_defaults_scheme_to_falcon_and_omits_nonce() {
        let invocation = parse(&argv(&["teevm", "run", "--vk", "aa"])).unwrap();
        match invocation.command {
            Command::Run {
                nonce,
                signing_nonce,
                schemes,
                ..
            } => {
                assert_eq!(nonce, None);
                assert_eq!(signing_nonce, None);
                assert_eq!(schemes, "falcon");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unknown_run_flag_is_rejected() {
        let error = parse(&argv(&[
            "teevm",
            "run",
            "--scheme",
            "ed25519",
            "--expected-stout",
            "aa",
        ]))
        .unwrap_err();
        assert!(error.contains("unknown flag --expected-stout"), "{error}");
    }

    #[test]
    fn unexpected_prices_argument_is_rejected() {
        let error = parse(&argv(&["teevm", "prices", "extra"])).unwrap_err();
        assert!(error.contains("unexpected argument extra"), "{error}");
    }

    #[test]
    fn non_ascii_hex_is_an_error() {
        assert!(hex_bytes("aéa").is_err());
        assert!(hex_bytes("zz").is_err());
        assert_eq!(hex_bytes("0a").unwrap(), vec![0x0a]);
    }

    #[test]
    fn runtime_attestation_override_and_cert_commands_are_rejected() {
        let err = parse(&argv(&["teevm", "--attestation-key", "key.hex", "prices"])).unwrap_err();
        assert!(err.contains("unknown flag --attestation-key"), "{err}");

        let err = parse(&argv(&["teevm", "--ic-cert", "prices"])).unwrap_err();
        assert!(err.contains("unknown flag --ic-cert"), "{err}");

        let err = parse(&argv(&["teevm", "attestation-key"])).unwrap_err();
        assert!(err.contains("unknown command attestation-key"), "{err}");

        let err = parse(&argv(&["teevm", "verify", "attestation-key"])).unwrap_err();
        assert!(err.contains("unknown verify command attestation-key"), "{err}");

        let verify_default = parse(&argv(&[
            "teevm",
            "verify",
            "public-keys",
            "--vk",
            "aa",
            "--signing-nonce",
            "bb",
            "--key",
            "ed25519:cc",
            "--attestation",
            "dd",
        ]))
        .unwrap();
        match verify_default.command {
            Command::Verify(VerifyCommand::PublicKeys { canister_id, .. }) => {
                assert_eq!(canister_id, None);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn keygen_vk_and_sign_deploy_argument_parsing() {
        assert_eq!(
            parse(&argv(&["teevm", "keygen", "--out", "dev.json"])).unwrap().command,
            Command::Keygen {
                out: "dev.json".to_string()
            }
        );
        assert!(parse(&argv(&["teevm", "keygen"])).unwrap_err().contains("--out"));
        assert!(
            parse(&argv(&["teevm", "keygen", "--out", "a", "--out", "b"]))
                .unwrap_err()
                .contains("more than once")
        );

        assert_eq!(
            parse(&argv(&["teevm", "vk", "--pubkey", "dev.json"])).unwrap().command,
            Command::Vk {
                source: VkSource::Pubkey("dev.json".to_string())
            }
        );
        assert_eq!(
            parse(&argv(&["teevm", "vk", "--wasm", "app.wasm"])).unwrap().command,
            Command::Vk {
                source: VkSource::Wasm("app.wasm".to_string())
            }
        );
        assert!(
            parse(&argv(&["teevm", "vk"]))
                .unwrap_err()
                .contains("--pubkey or --wasm")
        );
        assert!(
            parse(&argv(&["teevm", "vk", "--pubkey", "a", "--wasm", "b"]))
                .unwrap_err()
                .contains("cannot both be set")
        );

        assert_eq!(
            parse(&argv(&["teevm", "sign", "--wasm", "app.wasm"])).unwrap().command,
            Command::SignDeploy {
                wasm: "app.wasm".to_string(),
                signed: None,
                out: None,
                allow_oversized: false,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "app.wasm",
                "--key",
                "dev.json",
                "--version",
                "2",
                "--previous-wasm",
                "old.wasm",
                "--out",
                "req.bin",
                "--allow-oversized",
            ]))
            .unwrap()
            .command,
            Command::SignDeploy {
                wasm: "app.wasm".to_string(),
                signed: Some(SignDeployKey {
                    source: SignDeploySource::KeyFile("dev.json".to_string()),
                    version: 2,
                    previous: Some(PreviousModule::Wasm("old.wasm".to_string())),
                }),
                out: Some("req.bin".to_string()),
                allow_oversized: true,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "app.wasm",
                "--key",
                "dev.json",
                "--version",
                "3",
                "--previous-hash",
                "ab",
            ]))
            .unwrap()
            .command,
            Command::SignDeploy {
                wasm: "app.wasm".to_string(),
                signed: Some(SignDeployKey {
                    source: SignDeploySource::KeyFile("dev.json".to_string()),
                    version: 3,
                    previous: Some(PreviousModule::Hash("ab".to_string())),
                }),
                out: None,
                allow_oversized: false,
            }
        );

        assert!(
            parse(&argv(&["teevm", "sign", "--wasm", "a.wasm", "--version", "1"]))
                .unwrap_err()
                .contains("--version requires --key")
        );
        assert!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "a.wasm",
                "--previous-wasm",
                "p.wasm"
            ]))
            .unwrap_err()
            .contains("--previous-wasm requires --key")
        );
        assert!(
            parse(&argv(&["teevm", "sign", "--wasm", "a.wasm", "--previous-hash", "aa"]))
                .unwrap_err()
                .contains("--previous-hash requires --key")
        );
        assert!(
            parse(&argv(&["teevm", "sign", "--wasm", "a.wasm", "--key", "k.json"]))
                .unwrap_err()
                .contains("--version is required")
        );
        assert!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "a.wasm",
                "--key",
                "k.json",
                "--version",
                "0"
            ]))
            .unwrap_err()
            .contains("at least 1")
        );
        assert!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "a.wasm",
                "--key",
                "k.json",
                "--version",
                "2",
                "--previous-wasm",
                "p.wasm",
                "--previous-hash",
                "aa"
            ]))
            .unwrap_err()
            .contains("cannot both be set")
        );
    }

    #[test]
    fn check_argument_parsing_and_help() {
        assert_eq!(
            parse(&argv(&["teevm", "check", "--wasm", "guest.wasm"]))
                .unwrap()
                .command,
            Command::Check {
                wasm: "guest.wasm".to_string()
            }
        );
        assert!(parse(&argv(&["teevm", "check"])).unwrap_err().contains("--wasm"));
        assert!(
            parse(&argv(&["teevm", "check", "--wasm", "a.wasm", "--wasm", "b.wasm"]))
                .unwrap_err()
                .contains("more than once")
        );
        assert!(
            parse(&argv(&["teevm", "check", "--wasm", "a.wasm", "--gzip"]))
                .unwrap_err()
                .contains("unknown flag --gzip")
        );
        assert!(help(None).contains("check"));
        assert!(help(Some("check")).contains("teevm check --wasm PATH"));
    }

    #[test]
    fn remote_signer_and_signer_subcommand_argument_parsing() {
        assert_eq!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "app.wasm",
                "--remote-signer",
                "my-app",
                "--version",
                "1",
            ]))
            .unwrap()
            .command,
            Command::SignDeploy {
                wasm: "app.wasm".to_string(),
                signed: Some(SignDeployKey {
                    source: SignDeploySource::RemoteSigner(SignerIdentifier::Text("my-app".to_string())),
                    version: 1,
                    previous: None,
                }),
                out: None,
                allow_oversized: false,
            }
        );
        assert_eq!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "app.wasm",
                "--remote-signer-hex",
                "0a0b",
                "--version",
                "2",
                "--previous-hash",
                "cd",
            ]))
            .unwrap()
            .command,
            Command::SignDeploy {
                wasm: "app.wasm".to_string(),
                signed: Some(SignDeployKey {
                    source: SignDeploySource::RemoteSigner(SignerIdentifier::Hex("0a0b".to_string())),
                    version: 2,
                    previous: Some(PreviousModule::Hash("cd".to_string())),
                }),
                out: None,
                allow_oversized: false,
            }
        );
        assert!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "app.wasm",
                "--key",
                "dev.json",
                "--remote-signer",
                "my-app",
                "--version",
                "1",
            ]))
            .unwrap_err()
            .contains("cannot be combined")
        );
        assert!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "app.wasm",
                "--remote-signer",
                "my-app",
                "--remote-signer-hex",
                "aa",
                "--version",
                "1",
            ]))
            .unwrap_err()
            .contains("cannot be combined")
        );
        assert!(
            parse(&argv(&[
                "teevm",
                "sign",
                "--wasm",
                "app.wasm",
                "--remote-signer",
                "my-app",
            ]))
            .unwrap_err()
            .contains("--version is required")
        );

        assert_eq!(
            parse(&argv(&["teevm", "signer", "public-key", "--identifier", "my-app"]))
                .unwrap()
                .command,
            Command::Signer(SignerCommand::PublicKey {
                identifier: SignerIdentifier::Text("my-app".to_string()),
            })
        );
        assert_eq!(
            parse(&argv(&["teevm", "signer", "public-key", "--identifier-hex", "0102"]))
                .unwrap()
                .command,
            Command::Signer(SignerCommand::PublicKey {
                identifier: SignerIdentifier::Hex("0102".to_string()),
            })
        );
        assert_eq!(
            parse(&argv(&[
                "teevm",
                "signer",
                "sign",
                "--identifier",
                "my-app",
                "--digest",
                "aa",
            ]))
            .unwrap()
            .command,
            Command::Signer(SignerCommand::Sign {
                identifier: SignerIdentifier::Text("my-app".to_string()),
                digest: "aa".to_string(),
            })
        );
        assert!(
            parse(&argv(&["teevm", "signer"]))
                .unwrap_err()
                .contains("public-key or sign")
        );
        assert!(
            parse(&argv(&["teevm", "signer", "public-key"]))
                .unwrap_err()
                .contains("--identifier or --identifier-hex")
        );
        assert!(
            parse(&argv(&[
                "teevm",
                "signer",
                "public-key",
                "--identifier",
                "a",
                "--identifier-hex",
                "61",
            ]))
            .unwrap_err()
            .contains("cannot both be set")
        );
        assert!(
            parse(&argv(&["teevm", "signer", "sign", "--identifier", "my-app"]))
                .unwrap_err()
                .contains("--digest")
        );
        assert!(help(None).contains("signer"));
        assert!(help(Some("signer")).contains("teevm signer public-key"));
        assert!(help(None).contains("\n  sign "));
        assert!(help(None).contains("\n  balance "));
        assert!(!help(None).contains("sign-deploy"));
        assert!(!help(None).contains("ledger-balance"));
        assert!(help(Some("sign")).contains("teevm sign --wasm PATH"));
        assert!(help(Some("balance")).contains("teevm balance"));
        assert_eq!(
            parse(&argv(&["teevm", "help", "sign"])).unwrap().command,
            Command::Help {
                topic: Some("sign".to_string()),
            }
        );
        assert_eq!(
            parse(&argv(&["teevm", "help", "balance"])).unwrap().command,
            Command::Help {
                topic: Some("balance".to_string()),
            }
        );
        assert_eq!(
            parse(&argv(&["teevm", "balance"])).unwrap().command,
            Command::LedgerBalance
        );
        assert!(
            parse(&argv(&["teevm", "balance", "extra"]))
                .unwrap_err()
                .contains("unexpected argument extra")
        );
        assert!(
            parse(&argv(&["teevm", "sign-deploy", "--wasm", "app.wasm"]))
                .unwrap_err()
                .contains("unknown command sign-deploy")
        );
        assert!(
            parse(&argv(&["teevm", "ledger-balance"]))
                .unwrap_err()
                .contains("unknown command ledger-balance")
        );
    }

    #[test]
    fn deploy_compression_flag_parsing() {
        assert_eq!(
            parse(&argv(&["teevm", "deploy", "--wasm", "app.wasm"]))
                .unwrap()
                .command,
            Command::Deploy {
                wasm: "app.wasm".to_string(),
                gzip: false,
                xz: false,
            }
        );
        assert_eq!(
            parse(&argv(&["teevm", "deploy", "--wasm", "app.wasm", "--gzip"]))
                .unwrap()
                .command,
            Command::Deploy {
                wasm: "app.wasm".to_string(),
                gzip: true,
                xz: false,
            }
        );
        assert_eq!(
            parse(&argv(&["teevm", "deploy", "--wasm", "app.wasm", "--xz"]))
                .unwrap()
                .command,
            Command::Deploy {
                wasm: "app.wasm".to_string(),
                gzip: false,
                xz: true,
            }
        );
        assert!(
            parse(&argv(&["teevm", "deploy", "--wasm", "app.wasm", "--gzip", "--xz"]))
                .unwrap_err()
                .contains("cannot both be set")
        );
        assert!(help(Some("deploy")).contains("--xz"));
    }

    #[test]
    fn deposit_address_and_claim_argument_parsing_and_help() {
        let tx_a_upper = format!("0x{}", "AB".repeat(32));
        let tx_a_lower = format!("0x{}", "ab".repeat(32));
        let tx_b = format!("0x{}", "cd".repeat(32));

        let deposit = parse(&argv(&["teevm", "--identity", "alice", "deposit-address"])).unwrap();
        assert_eq!(deposit.flags.identity.as_deref(), Some("alice"));
        assert_eq!(deposit.command, Command::DepositAddress);
        assert!(
            parse(&argv(&["teevm", "deposit-address", "extra"]))
                .unwrap_err()
                .contains("unexpected argument extra")
        );
        assert!(
            parse(&argv(&["teevm", "deposit-address", "--unknown"]))
                .unwrap_err()
                .contains("unknown flag --unknown")
        );

        let claimed = parse(&argv(&[
            "teevm",
            "--identity",
            "alice",
            "claim",
            &tx_a_upper,
            &tx_b,
            &tx_a_lower,
        ]))
        .unwrap();
        assert_eq!(claimed.flags.identity.as_deref(), Some("alice"));
        assert_eq!(
            claimed.command,
            Command::Claim {
                tx_hashes: vec![tx_a_lower.clone(), tx_b],
            }
        );

        assert!(
            parse(&argv(&["teevm", "claim"]))
                .unwrap_err()
                .contains("at least one transaction hash")
        );
        assert!(
            parse(&argv(&["teevm", "claim", "--bad"]))
                .unwrap_err()
                .contains("unknown flag --bad")
        );
        for bad in [
            "",
            "0x",
            "0x12",
            &"ab".repeat(32),
            &format!("0X{}", "ab".repeat(32)),
            &format!("0x{}", "ab".repeat(31)),
            &format!("0x{}a", "ab".repeat(32)),
            &format!("0x{}zz", "ab".repeat(31)),
            &format!("0x{}é", "a".repeat(62)),
        ] {
            let err = parse(&argv(&["teevm", "claim", bad])).unwrap_err();
            assert!(err.contains("invalid transaction hash"), "{bad}: {err}");
        }

        let mut twenty_one_with_dup: Vec<String> = vec!["teevm".to_string(), "claim".to_string()];
        for index in 0..20usize {
            twenty_one_with_dup.push(format!("0x{index:064x}"));
        }
        twenty_one_with_dup.push(format!("0x{:064X}", 0usize));
        match parse(&twenty_one_with_dup).unwrap().command {
            Command::Claim { tx_hashes } => assert_eq!(tx_hashes.len(), 20),
            other => panic!("{other:?}"),
        }

        let mut twenty_one_distinct: Vec<String> = vec!["teevm".to_string(), "claim".to_string()];
        for index in 0..21usize {
            twenty_one_distinct.push(format!("0x{index:064x}"));
        }
        assert!(
            parse(&twenty_one_distinct)
                .unwrap_err()
                .contains("at most 20 distinct transaction hashes")
        );

        assert!(help(None).contains("\n  deposit-address "));
        assert!(help(None).contains("\n  claim "));
        assert!(help(Some("deposit-address")).contains("teevm deposit-address"));
        assert!(help(Some("claim")).contains("teevm claim <tx_hash>..."));
        assert!(help(Some("claim")).contains("$10"));
        assert!(help(Some("claim")).contains("$0.25"));
        assert_eq!(
            parse(&argv(&["teevm", "help", "deposit-address"])).unwrap().command,
            Command::Help {
                topic: Some("deposit-address".to_string()),
            }
        );
        assert_eq!(
            parse(&argv(&["teevm", "help", "claim"])).unwrap().command,
            Command::Help {
                topic: Some("claim".to_string()),
            }
        );
    }

    #[test]
    fn version_flag_parsing_and_help() {
        assert_eq!(parse(&argv(&["teevm", "--version"])).unwrap().command, Command::Version);
        assert_eq!(parse(&argv(&["teevm", "-V"])).unwrap().command, Command::Version);
        assert_eq!(
            parse(&argv(&["teevm", "--", "--version"])).unwrap().command,
            Command::Version
        );
        assert!(
            parse(&argv(&["teevm", "--version", "extra"]))
                .unwrap_err()
                .contains("unexpected argument extra")
        );
        assert!(help(None).contains("--version"));
    }
}
