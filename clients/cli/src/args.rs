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
    /// Identity name or path.
    pub identity: Option<String>,
    /// Password file for an encrypted identity PEM.
    pub identity_password_file: Option<String>,
    /// Root key hex or path. Test builds only.
    pub root_key: Option<String>,
    /// Pinned Falcon-1024 attestation key(s) as hex or file path (repeatable for key rotation).
    pub attestation_keys: Vec<String>,
    /// Opt into fetching `attestation_key` and verifying its IC certificate instead of using the pin.
    pub ic_cert: bool,
}

/// CLI subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print help.
    Help {
        /// Optional subcommand whose help was requested.
        topic: Option<String>,
    },
    /// Fetch the attestation key.
    AttestationKey,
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
    /// Deploy an immutable module.
    Deploy {
        /// Wasm path.
        wasm: String,
        /// Gzip the module before deploy.
        gzip: bool,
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
}

/// Offline verify subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyCommand {
    /// Check an attestation key certificate.
    AttestationKey {
        /// Public key hex.
        public_key: String,
        /// Certificate hex.
        certificate: String,
        /// Canister id.
        canister_id: String,
        /// Root key hex or path.
        root_key: String,
        /// Unix time in nanoseconds.
        now_ns: u64,
    },
    /// Check a public-keys attestation.
    PublicKeys {
        /// Attestation key(s) as hex or path. Empty selects the pinned mainnet key.
        attestation_keys: Vec<String>,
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
            && let Some(value) = flag_value(args, &mut index, "--root-key")?
        {
            flags.root_key = Some(value);
        } else if let Some(value) = flag_value(args, &mut index, "--identity")? {
            flags.identity = Some(value);
        } else if let Some(value) = flag_value(args, &mut index, "--identity-password-file")? {
            flags.identity_password_file = Some(value);
        } else if let Some(value) = flag_value(args, &mut index, "--attestation-key")? {
            flags.attestation_keys.push(value);
        } else if !cfg!(feature = "test-overrides") && arg == "--ic-cert" {
            flags.ic_cert = true;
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
    if flags.ic_cert && !flags.attestation_keys.is_empty() {
        return Err("--attestation-key and --ic-cert cannot be combined".to_string());
    }
    if rest.is_empty() {
        return Ok(Invocation {
            flags,
            command: Command::Help { topic: None },
        });
    }
    let command = parse_command(&rest)?;
    if matches!(command, Command::Verify(_)) {
        if !flags.attestation_keys.is_empty() {
            return Err(
                "--attestation-key must follow `verify public-keys` (global --attestation-key applies only to network commands)"
                    .to_string(),
            );
        }
        if flags.ic_cert {
            return Err("--ic-cert applies only to network commands".to_string());
        }
    }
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
        "attestation-key" => {
            expect_flags(&args[1..], &[], &[])?;
            Ok(Command::AttestationKey)
        }
        "prices" => {
            expect_flags(&args[1..], &[], &[])?;
            Ok(Command::Prices)
        }
        "ledger-balance" => {
            expect_flags(&args[1..], &[], &[])?;
            Ok(Command::LedgerBalance)
        }
        "public-key" => {
            expect_flags(&args[1..], &["--vk", "--signing-nonce", "--scheme"], &[])?;
            Ok(Command::PublicKey {
                vk: required(args, "--vk")?,
                signing_nonce: optional(args, "--signing-nonce"),
                schemes: optional(args, "--scheme").unwrap_or_else(|| "falcon".to_string()),
            })
        }
        "deploy" => {
            expect_flags(&args[1..], &["--wasm"], &["--gzip"])?;
            Ok(Command::Deploy {
                wasm: required(args, "--wasm")?,
                gzip: args.iter().any(|arg| arg == "--gzip"),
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
        other => Err(format!("unknown command {other}")),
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
        return Err("verify needs attestation-key, public-keys, or run".to_string());
    };
    match kind.as_str() {
        "attestation-key" => {
            expect_flags(
                &args[1..],
                &[
                    "--public-key",
                    "--certificate",
                    "--canister-id",
                    "--root-key",
                    "--now-ns",
                ],
                &[],
            )?;
            Ok(Command::Verify(VerifyCommand::AttestationKey {
                public_key: required(args, "--public-key")?,
                certificate: required(args, "--certificate")?,
                canister_id: required(args, "--canister-id")?,
                root_key: required(args, "--root-key")?,
                now_ns: required(args, "--now-ns")?
                    .parse()
                    .map_err(|_| "--now-ns must be an integer".to_string())?,
            }))
        }
        "public-keys" => {
            expect_flags(
                &args[1..],
                &[
                    "--attestation-key",
                    "--vk",
                    "--signing-nonce",
                    "--canister-id",
                    "--key",
                    "--attestation",
                ],
                &[],
            )?;
            Ok(Command::Verify(VerifyCommand::PublicKeys {
                attestation_keys: many(args, "--attestation-key"),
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
        Some("attestation-key") => HELP_ATTESTATION,
        Some("public-key") => HELP_PUBLIC_KEY,
        Some("prices") => HELP_PRICES,
        Some("ledger-balance") => HELP_LEDGER,
        Some("deploy") => HELP_DEPLOY,
        Some("prepare") => HELP_PREPARE,
        Some("run") => HELP_RUN,
        Some("verify") => HELP_VERIFY,
        Some(_) => HELP,
    }
}

#[cfg(not(feature = "test-overrides"))]
const HELP: &str = "\
teevm — call a teeVM canister from a WASI 0.3 component

Usage:
  teevm [--identity NAME-OR-PATH] [--attestation-key KEY]... [--ic-cert] <command>

Flags:
  --identity ID                 icp identity name, PEM path, or identity directory.
                                Default is the active icp identity.
  --identity-password-file PATH Password file for an encrypted identity PEM.
  --attestation-key KEY         1793-byte Falcon-1024 attestation key as hex or file path.
                                Repeatable for key rotation. Default is the pinned mainnet key.
  --ic-cert                     Fetch attestation_key and verify its IC certificate instead of using the pin.
  --help                        Show this help. `teevm --help run` shows one command.

Commands:
  attestation-key      Fetch and verify the canister attestation key.
  public-key           Fetch and verify scheme public keys.
  prices               Read the prices query.
  ledger-balance       Read the caller's ledger balance.
  deploy               Deploy an immutable Wasm module.
  prepare              Draw the HPKE input key for a prepare nonce.
  run                  Seal stdin or a file, run the guest, and verify signatures.
  verify               Check an attestation or signatures offline.

A network result is printed only after the matching offline check passes.
";

#[cfg(feature = "test-overrides")]
const HELP: &str = "\
teevm — call a teeVM canister from a WASI 0.3 component

Usage:
  teevm [--url URL] [--canister-id ID] [--ledger-id ID] [--identity ID] [--root-key KEY] [--attestation-key KEY]... <command>

Flags:
  --url URL            IC HTTP boundary. Required for network commands.
  --canister-id ID     teeVM canister principal. Required for network commands.
  --ledger-id ID       Credit ledger canister principal. Required for network commands.
  --identity ID        icp identity name, PEM path, identity directory, or anonymous.
  --identity-password-file PATH Password file for an encrypted identity PEM.
  --root-key KEY       133-byte DER root key as hex, or a path to those bytes.
  --attestation-key KEY 1793-byte Falcon-1024 attestation key as hex or path. Required for network commands.
  --help               Show this help. `teevm --help run` shows one command.

Commands:
  attestation-key      Fetch and verify the canister attestation key.
  public-key           Fetch and verify scheme public keys.
  prices               Read the prices query.
  ledger-balance       Read the caller's ledger balance.
  deploy               Deploy an immutable Wasm module.
  prepare              Draw the HPKE input key for a prepare nonce.
  run                  Seal stdin or a file, run the guest, and verify signatures.
  verify               Check an attestation or signatures offline.

A network result is printed only after the matching offline check passes.
";

const HELP_ATTESTATION: &str = "\
teevm attestation-key

Fetches `attestation_key`, checks the IC certificate against the pinned mainnet root key,
and prints the verified public key and certificate as hex.
";

const HELP_PUBLIC_KEY: &str = "\
teevm public-key --vk HEX [--signing-nonce HEX] [--scheme falcon|all|SCHEME]

Fetches scheme public keys and checks the Falcon attestation under the verified
attestation key. `--scheme` may be a comma-separated list. `falcon` is
`fn-dsa-1024-v0-4-0`. `all` requests every scheme. The default scheme is falcon.
An omitted `--signing-nonce` is 32 zero bytes.
";

const HELP_PRICES: &str = "\
teevm prices

Prints the uncertified prices query as microcent fields.
";

const HELP_LEDGER: &str = "\
teevm ledger-balance

Prints the caller's ledger balance in microcents.
";

const HELP_DEPLOY: &str = "\
teevm deploy --wasm PATH [--gzip]

Reads a WASI preview 1 module, deploys it as an immutable program, and prints the VK.
Wasmtime must preopen the directory that contains PATH.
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
teevm verify attestation-key --public-key HEX --certificate HEX --canister-id ID --root-key KEY --now-ns N
teevm verify public-keys [--attestation-key HEX_OR_PATH]... --vk HEX --signing-nonce HEX [--canister-id ID] --attestation HEX --key SCHEME:HEX
teevm verify run --committed HEX --signature SCHEME:HEX --public-key SCHEME:HEX

Offline checks. These commands do not open an IC session.
`verify public-keys` defaults to the pinned mainnet attestation key and canister id when omitted.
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
    fn attestation_key_and_ic_cert_flags_parse_and_reject_conflicts() {
        let pinned = parse(&argv(&[
            "teevm",
            "--attestation-key",
            "key1.hex",
            "--attestation-key",
            "key2.hex",
            "prices",
        ]))
        .unwrap();
        assert_eq!(pinned.flags.attestation_keys, vec!["key1.hex", "key2.hex"]);
        assert!(!pinned.flags.ic_cert);

        #[cfg(not(feature = "test-overrides"))]
        {
            let ic_cert = parse(&argv(&["teevm", "--ic-cert", "prices"])).unwrap();
            assert!(ic_cert.flags.ic_cert);
            assert!(ic_cert.flags.attestation_keys.is_empty());

            let conflict = parse(&argv(&[
                "teevm",
                "--attestation-key",
                "key1.hex",
                "--ic-cert",
                "prices",
            ]))
            .unwrap_err();
            assert!(conflict.contains("cannot be combined"), "{conflict}");

            let misplaced_ic_cert = parse(&argv(&[
                "teevm",
                "--ic-cert",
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
            .unwrap_err();
            assert!(misplaced_ic_cert.contains("network commands"), "{misplaced_ic_cert}");
        }

        #[cfg(feature = "test-overrides")]
        {
            let err = parse(&argv(&["teevm", "--ic-cert", "prices"])).unwrap_err();
            assert!(err.contains("unknown flag --ic-cert"), "{err}");
        }

        let misplaced_key = parse(&argv(&[
            "teevm",
            "--attestation-key",
            "key1.hex",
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
        .unwrap_err();
        assert!(misplaced_key.contains("verify public-keys"), "{misplaced_key}");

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
            Command::Verify(VerifyCommand::PublicKeys {
                attestation_keys,
                canister_id,
                ..
            }) => {
                assert!(attestation_keys.is_empty());
                assert_eq!(canister_id, None);
            }
            other => panic!("{other:?}"),
        }
    }
}
