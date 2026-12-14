//! Operator helper for teeVM's hedge secret S: generates S, seals it to a canister's provisioning
//! key, and checks a backup against the canister's check value. S is read only from files and is
//! never printed.

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

use candid::Principal;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use teevm_hedge::{self as hedge, PROVISION_PUBLIC_KEY_LEN, SECRET_LEN};
use zeroize::Zeroizing;

const USAGE: &str = "\
Usage:
  hedge-provision gen <path>
  hedge-provision seal --canister <principal> --pk <hex-or-file> --secret <path> [--out <path> | --candid]
  hedge-provision verify --secret <path> --check <hex>

gen     Writes a new random 32-byte secret S to <path> with mode 0600 and prints its check value.
        It never replaces an existing file. `gen --out <path>` also works.
seal    Seals S from the --secret file to the canister's 1665-byte provisioning key. --pk is a file
        holding the key raw or as hex, or the hex itself. Prints the 1713-byte ciphertext as hex,
        prints it as the Candid argument of `provision` with --candid, or writes it raw to a new
        file with --out. Use `hedge_status` rather than re-sending `provision` to confirm S is set,
        because every `provision` call records another ingress carrying S.
verify  Prints `ok` if the check value of S matches --check, and exits 1 if it does not.
        `verify <path> <hex>` also works.

A secret file holds 32 raw bytes or 64 hex digits. S is never read from or printed to the command line.
";

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Usage(String),
    Failed(String),
    CheckMismatch { expected: [u8; 32], actual: [u8; 32] },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(message) | Error::Failed(message) => f.write_str(message),
            Error::CheckMismatch { expected, actual } => write!(
                f,
                "check value mismatch (expected {}, got {})",
                hex::encode(expected),
                hex::encode(actual)
            ),
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("hedge-provision: {error}");
            if let Error::Usage(_) = error {
                eprintln!("Run `hedge-provision --help` for usage.");
                return ExitCode::from(2);
            }
            ExitCode::FAILURE
        }
    }
}

/// Runs one command and returns what it prints to stdout.
fn run(args: &[String]) -> Result<String, Error> {
    let Some((command, args)) = args.split_first() else {
        return Err(Error::Usage("missing command".into()));
    };
    if matches!(command.as_str(), "-h" | "--help" | "help") || args.iter().any(|arg| arg == "-h" || arg == "--help") {
        return Ok(USAGE.into());
    }
    match command.as_str() {
        "gen" => generate(args),
        "seal" => seal(args),
        "verify" => verify(args),
        other => Err(Error::Usage(format!("unknown command `{other}`"))),
    }
}

fn generate(args: &[String]) -> Result<String, Error> {
    let flags = Flags::parse(args, &["--out"], &[])?;
    let path = match (flags.value("--out"), flags.positional.as_slice()) {
        (Some(path), []) | (None, &[path]) => Path::new(path),
        _ => return Err(Error::Usage("gen takes one output path".into())),
    };
    let mut secret = Zeroizing::new([0; SECRET_LEN]);
    os_random(secret.as_mut_slice())?;
    write_new_file(path, secret.as_slice())?;
    Ok(format!("{}\n", hex::encode(hedge::check_value(&secret))))
}

fn seal(args: &[String]) -> Result<String, Error> {
    let flags = Flags::parse(args, &["--canister", "--pk", "--secret", "--out"], &["--candid"])?;
    if let Some(extra) = flags.positional.first() {
        return Err(Error::Usage(format!("unexpected argument `{extra}`")));
    }
    let out = flags.value("--out");
    let candid = flags.switches.contains("--candid");
    if out.is_some() && candid {
        return Err(Error::Usage("--out and --candid cannot be combined".into()));
    }
    let canister = flags.required("--canister")?;
    let canister = Principal::from_text(canister)
        .map_err(|e| Error::Usage(format!("--canister `{canister}` is not a principal: {e}")))?;
    let provisioning_pk = read_provisioning_key(flags.required("--pk")?)?;
    let secret = read_secret(Path::new(flags.required("--secret")?))?;

    let mut seed = Zeroizing::new([0; 32]);
    os_random(seed.as_mut_slice())?;
    let sealed = seal_with_rng(
        &canister,
        provisioning_pk.as_slice(),
        &secret,
        &mut ChaCha20Rng::from_seed(*seed),
    )?;
    match out {
        Some(path) => write_new_file(Path::new(path), &sealed).map(|()| String::new()),
        None if candid => Ok(format!("{}\n", candid_argument(&sealed))),
        None => Ok(format!("{}\n", hex::encode(&sealed))),
    }
}

fn verify(args: &[String]) -> Result<String, Error> {
    let flags = Flags::parse(args, &["--secret", "--check"], &[])?;
    let (secret, check) = match (
        flags.value("--secret"),
        flags.value("--check"),
        flags.positional.as_slice(),
    ) {
        (Some(secret), Some(check), []) | (None, None, &[secret, check]) => (secret, check),
        _ => return Err(Error::Usage("verify takes --secret <path> and --check <hex>".into())),
    };
    let expected =
        parse_hex::<32>(check.as_bytes()).ok_or_else(|| Error::Usage("--check must be 64 hex digits".into()))?;
    let secret = read_secret(Path::new(secret))?;
    let actual = hedge::check_value(&secret);
    if *expected != actual {
        return Err(Error::CheckMismatch {
            expected: *expected,
            actual,
        });
    }
    Ok("ok\n".into())
}

fn seal_with_rng(
    canister: &Principal,
    provisioning_pk: &[u8],
    secret: &[u8; SECRET_LEN],
    rng: &mut ChaCha20Rng,
) -> Result<Vec<u8>, Error> {
    hedge::seal_provision(provisioning_pk, canister.as_slice(), secret, rng)
        .map_err(|e| Error::Failed(format!("cannot seal to the provisioning key: {e}")))
}

/// The argument of `icp canister call <canister> provision`: `(blob "\xx\xx...")`.
fn candid_argument(bytes: &[u8]) -> String {
    let escaped: String = bytes.iter().map(|byte| format!("\\{byte:02x}")).collect();
    format!("(blob \"{escaped}\")")
}

fn read_provisioning_key(arg: &str) -> Result<Zeroizing<[u8; PROVISION_PUBLIC_KEY_LEN]>, Error> {
    let path = Path::new(arg);
    let key = if path.is_file() {
        read_raw_or_hex(path).map_err(|e| Error::Failed(format!("cannot read {}: {e}", path.display())))?
    } else {
        parse_hex(arg.as_bytes())
    };
    key.ok_or_else(|| {
        Error::Failed(format!(
            "--pk must be a file or {} hex digits holding the {PROVISION_PUBLIC_KEY_LEN}-byte provisioning key",
            2 * PROVISION_PUBLIC_KEY_LEN
        ))
    })
}

/// Errors name the flag, not the path, so S typed in place of a path is not echoed.
fn read_secret(path: &Path) -> Result<Zeroizing<[u8; SECRET_LEN]>, Error> {
    read_raw_or_hex(path)
        .map_err(|e| Error::Failed(format!("cannot read the --secret file: {e}")))?
        .ok_or_else(|| {
            Error::Failed(format!(
                "the --secret file must hold {SECRET_LEN} raw bytes or {} hex digits",
                2 * SECRET_LEN
            ))
        })
}

/// Reads `N` bytes stored raw or as `2 * N` hex digits. `None` if the file holds neither.
fn read_raw_or_hex<const N: usize>(path: &Path) -> io::Result<Option<Zeroizing<[u8; N]>>> {
    let contents = Zeroizing::new(fs::read(path)?);
    match <[u8; N]>::try_from(contents.as_slice()) {
        Ok(raw) => Ok(Some(Zeroizing::new(raw))),
        Err(_) => Ok(parse_hex(&contents)),
    }
}

/// Decodes `2 * N` hex digits, ignoring whitespace and a leading `0x`.
fn parse_hex<const N: usize>(text: &[u8]) -> Option<Zeroizing<[u8; N]>> {
    let mut filtered = Zeroizing::new(Vec::with_capacity(text.len()));
    filtered.extend(text.iter().filter(|byte| !byte.is_ascii_whitespace()));
    let digits = filtered.strip_prefix(b"0x").unwrap_or(&filtered);
    let mut bytes = Zeroizing::new([0; N]);
    hex::decode_to_slice(digits, bytes.as_mut_slice()).ok()?;
    Some(bytes)
}

fn os_random(bytes: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(bytes).map_err(|e| Error::Failed(format!("the OS random number generator failed: {e}")))
}

/// Writes a new file that only its owner can read on Unix. It never replaces a file, so a mistyped
/// path cannot overwrite a backup of S.
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(path)
        .map_err(|e| Error::Failed(format!("cannot create {}: {e}", path.display())))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| Error::Failed(format!("cannot write {}: {e}", path.display())))
}

/// The arguments after the command: `--flag value` pairs, bare switches, and positional arguments.
struct Flags<'a> {
    values: HashMap<&'a str, &'a str>,
    switches: HashSet<&'a str>,
    positional: Vec<&'a str>,
}

impl<'a> Flags<'a> {
    fn parse(args: &'a [String], value_flags: &[&str], switches: &[&str]) -> Result<Self, Error> {
        let mut flags = Flags {
            values: HashMap::new(),
            switches: HashSet::new(),
            positional: Vec::new(),
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            let repeated = if value_flags.contains(&arg) {
                let value = args
                    .next()
                    .ok_or_else(|| Error::Usage(format!("{arg} needs a value")))?;
                flags.values.insert(arg, value).is_some()
            } else if switches.contains(&arg) {
                !flags.switches.insert(arg)
            } else if arg.starts_with('-') {
                return Err(Error::Usage(format!("unknown option `{arg}`")));
            } else {
                flags.positional.push(arg);
                false
            };
            if repeated {
                return Err(Error::Usage(format!("{arg} is given twice")));
            }
        }
        Ok(flags)
    }

    fn value(&self, flag: &str) -> Option<&'a str> {
        self.values.get(flag).copied()
    }

    fn required(&self, flag: &str) -> Result<&'a str, Error> {
        self.value(flag).ok_or_else(|| Error::Usage(format!("missing {flag}")))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use hedge::EphemeralProvisioningKey;
    use sha2::{Digest, Sha256};

    use super::*;

    const S: [u8; 32] = [0x11; 32];
    const S_CHECK_VALUE: &str = "9d5eafac1c55ca76d5e2bdf178d9d57be3e678c18dce73367b4a0cb326ee6d4e";
    const CANISTER: &str = "yui54-lyaaa-aaaaq-aaadq-cai";
    const CANISTER_ID: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(test: &str) -> Self {
            let path = std::env::temp_dir().join(format!("hedge-provision-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_owned()
        }

        fn file(&self, name: &str, contents: impl AsRef<[u8]>) -> String {
            let path = self.path(name);
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_args(args: &[&str]) -> Result<String, Error> {
        run(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
    }

    fn provisioning_key() -> EphemeralProvisioningKey {
        EphemeralProvisioningKey::from_seed(&[0x21; 32])
    }

    fn opened(key: &EphemeralProvisioningKey, sealed: &[u8]) -> [u8; 32] {
        *key.open(&CANISTER_ID, sealed).unwrap().as_bytes()
    }

    #[test]
    fn gen_writes_an_owner_only_secret_and_prints_its_check_value() {
        let dir = TempDir::new("gen");
        let positional = dir.path("positional.bin");
        let flag = dir.path("flag.bin");
        let mut secrets = Vec::new();
        for (args, path) in [
            (&["gen", positional.as_str()][..], &positional),
            (&["gen", "--out", flag.as_str()], &flag),
        ] {
            let stdout = run_args(args).unwrap();

            let secret: [u8; 32] = fs::read(path).unwrap().try_into().unwrap();
            assert_eq!(stdout, format!("{}\n", hex::encode(hedge::check_value(&secret))));
            assert!(!stdout.contains(&hex::encode(secret)));
            #[cfg(unix)]
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
            secrets.push(secret);
        }
        assert_ne!(secrets[0], secrets[1]);
    }

    #[test]
    fn gen_never_replaces_a_file() {
        let dir = TempDir::new("gen-existing");
        let path = dir.file("secret.bin", S);
        assert!(matches!(run_args(&["gen", &path]), Err(Error::Failed(_))));
        assert_eq!(fs::read(&path).unwrap(), S);
    }

    #[test]
    fn seal_matches_the_pinned_vector() {
        let key = provisioning_key();
        let canister = Principal::from_text(CANISTER).unwrap();
        assert_eq!(canister.as_slice(), CANISTER_ID);

        let sealed = seal_with_rng(&canister, key.public_key(), &S, &mut ChaCha20Rng::from_seed([0x33; 32])).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&sealed)),
            "ea1df296b7e5b689a00329c8a6312db5bcf0807a713fef2d2baa368515192923"
        );
        assert_eq!(opened(&key, &sealed), S);
    }

    #[test]
    fn sealed_output_opens_to_the_secret() {
        let dir = TempDir::new("seal");
        let key = provisioning_key();
        let pk_hex = hex::encode(key.public_key());
        let raw_secret = dir.file("secret.bin", S);
        let hex_secret = dir.file("secret.hex", format!("0x{}\n", hex::encode(S)));
        let raw_pk = dir.file("pk.bin", key.public_key());
        let hex_pk = dir.file("pk.hex", format!("{pk_hex}\n"));

        for (pk, secret) in [(&pk_hex, &raw_secret), (&raw_pk, &hex_secret), (&hex_pk, &raw_secret)] {
            let stdout = run_args(&["seal", "--canister", CANISTER, "--pk", pk, "--secret", secret]).unwrap();
            assert_eq!(opened(&key, &hex::decode(stdout.trim_end()).unwrap()), S);
        }

        let stdout = run_args(&[
            "seal",
            "--candid",
            "--canister",
            CANISTER,
            "--pk",
            &pk_hex,
            "--secret",
            &hex_secret,
        ])
        .unwrap();
        let argument = candid_parser::parse_idl_args(&stdout).unwrap().to_bytes().unwrap();
        assert_eq!(opened(&key, &candid::decode_one::<Vec<u8>>(&argument).unwrap()), S);

        let out = dir.path("sealed.bin");
        let stdout = run_args(&[
            "seal",
            "--canister",
            CANISTER,
            "--pk",
            &raw_pk,
            "--secret",
            &raw_secret,
            "--out",
            &out,
        ])
        .unwrap();
        assert_eq!(stdout, "");
        assert_eq!(opened(&key, &fs::read(&out).unwrap()), S);
    }

    #[test]
    fn seal_rejects_bad_inputs() {
        let dir = TempDir::new("seal-bad");
        let pk = hex::encode(provisioning_key().public_key());
        let short_pk = &pk[2..];
        let secret = dir.file("secret.bin", S);
        let short_secret = dir.file("short.bin", &S[..31]);
        let existing = dir.file("existing.bin", b"backup");
        let (pk, secret, existing) = (pk.as_str(), secret.as_str(), existing.as_str());

        for args in [
            &["seal", "--canister", CANISTER, "--pk", short_pk, "--secret", secret][..],
            &["seal", "--canister", CANISTER, "--pk", pk, "--secret", &short_secret],
            &[
                "seal",
                "--canister",
                CANISTER,
                "--pk",
                pk,
                "--secret",
                secret,
                "--out",
                existing,
            ],
        ] {
            assert!(matches!(run_args(args), Err(Error::Failed(_))), "{args:?}");
        }
        assert_eq!(fs::read(existing).unwrap(), b"backup");

        for args in [
            &["seal", "--canister", "not a principal", "--pk", pk, "--secret", secret][..],
            &["seal", "--pk", pk, "--secret", secret],
            &[
                "seal",
                "--canister",
                CANISTER,
                "--pk",
                pk,
                "--secret",
                secret,
                "--candid",
                "--out",
                "x",
            ],
            &[
                "seal",
                "--canister",
                CANISTER,
                "--canister",
                CANISTER,
                "--pk",
                pk,
                "--secret",
                secret,
            ],
            &["seal", "--canister", CANISTER, "--pk", pk, "--secret", secret, "extra"],
            &["seal", "--canister", CANISTER, "--pk", pk, "--secret"],
        ] {
            assert!(matches!(run_args(args), Err(Error::Usage(_))), "{args:?}");
        }
    }

    #[test]
    fn a_secret_on_the_command_line_is_refused_and_not_echoed() {
        let pk = hex::encode(provisioning_key().public_key());
        let secret_hex = hex::encode(S);
        let error = run_args(&["seal", "--canister", CANISTER, "--pk", &pk, "--secret", &secret_hex]).unwrap_err();
        assert!(matches!(error, Error::Failed(_)));
        assert!(!error.to_string().contains(&secret_hex), "{error}");

        let error = run_args(&["verify", "--secret", &secret_hex, "--check", S_CHECK_VALUE]).unwrap_err();
        assert!(matches!(error, Error::Failed(_)));
        assert!(!error.to_string().contains(&secret_hex), "{error}");
    }

    #[test]
    fn verify_accepts_the_matching_check_value() {
        let dir = TempDir::new("verify");
        let raw = dir.file("secret.bin", S);
        let hex = dir.file("secret.hex", format!("{}\n", hex::encode(S)));
        let spaced = format!(" 0x{S_CHECK_VALUE}\n");
        for args in [
            &["verify", "--secret", raw.as_str(), "--check", S_CHECK_VALUE][..],
            &["verify", "--check", &spaced, "--secret", &hex],
            &["verify", &raw, S_CHECK_VALUE],
        ] {
            assert_eq!(run_args(args).unwrap(), "ok\n", "{args:?}");
        }
    }

    #[test]
    fn verify_rejects_a_mismatch_without_revealing_the_secret() {
        let dir = TempDir::new("verify-mismatch");
        let secret = dir.file("secret.bin", S);
        let other = hex::encode(hedge::check_value(&[0x12; 32]));

        let error = run_args(&["verify", "--secret", &secret, "--check", &other]).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("check value mismatch (expected {other}, got {S_CHECK_VALUE})")
        );
        assert!(!error.to_string().contains(&hex::encode(S)), "{error}");

        let corrupt = dir.file("corrupt.hex", format!("{}zz", hex::encode(S)));
        let error = run_args(&["verify", "--secret", &corrupt, "--check", S_CHECK_VALUE]).unwrap_err();
        assert!(matches!(error, Error::Failed(_)));
        assert!(!error.to_string().contains(&hex::encode(S)), "{error}");

        for args in [
            &["verify", "--secret", secret.as_str()][..],
            &["verify", "--secret", &secret, "--check", &other[1..]],
            &["verify", &secret, "--check", &other],
        ] {
            assert!(matches!(run_args(args), Err(Error::Usage(_))), "{args:?}");
        }
    }

    #[test]
    fn help_and_unknown_commands() {
        assert_eq!(run_args(&["--help"]).unwrap(), USAGE);
        assert_eq!(run_args(&["seal", "-h"]).unwrap(), USAGE);
        for args in [
            &[][..],
            &["rotate"],
            &["gen"],
            &["gen", "a", "b"],
            &["gen", "--force", "a"],
        ] {
            assert!(matches!(run_args(args), Err(Error::Usage(_))), "{args:?}");
        }
    }
}
