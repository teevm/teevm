//! Runs teeVM's guest validator and program-canister transform on one file.
//!
//! Built with `--features spike-measure`. Not part of the canister.

use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: spike-measure <guest.wasm> <out.txt>");
        return ExitCode::from(2);
    };
    let Some(out) = args.next() else {
        eprintln!("missing output path");
        return ExitCode::from(2);
    };
    let wasm = fs::read(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let report = teevm::describe_guest_image(&wasm);
    fs::write(&out, report).unwrap_or_else(|error| panic!("write {out}: {error}"));
    print!(
        "{}",
        fs::read_to_string(&out).unwrap_or_else(|error| panic!("read {out}: {error}"))
    );
    ExitCode::SUCCESS
}
