mod extract;
mod fuel;
mod host;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use sha2::{Digest, Sha256};

use extract::{module_stats, parts};
use fuel::{GuestWasm, open_like_deploy, parse_like_transform};
use host::{Finished, run_preview1, run_preview2};

const RUNS: usize = 5;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(p1_path) = args.next() else {
        eprintln!("usage: wasi-p2-spike <preview1.wasm> <preview2.wasm> [extract-dir]");
        return ExitCode::from(2);
    };
    let Some(p2_path) = args.next() else {
        eprintln!("missing preview 2 wasm");
        return ExitCode::from(2);
    };
    let extract_dir = args.next();
    match report(&p1_path, &p2_path, extract_dir.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn report(p1_path: &str, p2_path: &str, extract_dir: Option<&str>) -> Result<(), String> {
    let p1 = fs::read(p1_path).map_err(|error| format!("read {p1_path}: {error}"))?;
    let p2 = fs::read(p2_path).map_err(|error| format!("read {p2_path}: {error}"))?;
    println!("wasmi 2.0.4");
    println!("wasmparser 0.239.0");
    println!("runs {RUNS} alternating, fresh store, one eager compile");
    println!(
        "code_section_bytes is wasmparser CodeSectionStart.size, the function bodies, excluding the function-count integer"
    );
    println!();
    print_file("preview1", p1_path, &p1)?;
    print_file("preview2-component", p2_path, &p2)?;
    println!("deploy_open preview1: {}", show(open_like_deploy(&p1)));
    println!("deploy_open preview2: {}", show(open_like_deploy(&p2)));
    println!("wasmparser_validate preview1: {}", show(parse_like_transform(&p1)));
    println!("wasmparser_validate preview2: {}", show(parse_like_transform(&p2)));

    let component = parts(&p2)?;
    println!(
        "component version 0x{:08x} core_modules {} custom_payload_bytes {}",
        component.version,
        component.modules.len(),
        component.custom_bytes
    );
    let mut guest = None;
    for (index, module) in component.modules.iter().enumerate() {
        let stats = module_stats(module)?;
        println!(
            "core_module {index} bytes {} code_section_bytes {} functions {} imports {} memory_pages {:?} custom_bytes {} exports [{}]",
            stats.bytes,
            stats.code_section_bytes,
            stats.function_count,
            stats.import_count,
            stats.memory_min_pages,
            stats.custom_bytes,
            stats.exports.join(", ")
        );
        if stats.exports.iter().any(|name| name == "wasi:cli/run@0.2.12#run") {
            guest = Some(module.clone());
            for import in &stats.imports {
                println!("  import {import}");
            }
        }
        if let Some(dir) = extract_dir {
            fs::create_dir_all(dir).map_err(|error| error.to_string())?;
            let path = Path::new(dir).join(format!("core-{index}.wasm"));
            fs::write(&path, module).map_err(|error| error.to_string())?;
            println!("  wrote {}", path.display());
        }
    }
    let guest = guest.ok_or_else(|| "component has no wasi:cli/run export".to_string())?;
    println!("wasmparser_validate core_guest: {}", show(parse_like_transform(&guest)));
    println!("deploy_open core_guest: {}", show(open_like_deploy(&guest)));

    let p1_stats = module_stats(&p1)?;
    println!(
        "preview1 bytes {} code_section_bytes {} functions {} imports {} memory_pages {:?} custom_bytes {}",
        p1_stats.bytes,
        p1_stats.code_section_bytes,
        p1_stats.function_count,
        p1_stats.import_count,
        p1_stats.memory_min_pages,
        p1_stats.custom_bytes
    );
    for import in &p1_stats.imports {
        println!("  import {import}");
    }

    let compiled_p1 = GuestWasm::compile(&p1)?;
    let compiled_p2 = GuestWasm::compile(&guest)?;
    for (label, stdin) in inputs() {
        let expected = digest(&stdin);
        println!();
        println!("input {label} bytes {} sha256 {}", stdin.len(), hex(&expected));
        let mut p1_fuel = Vec::new();
        let mut p2_fuel = Vec::new();
        let mut p1_calls = None;
        let mut p2_calls = None;
        for run in 0..RUNS {
            let left = run_preview1(&compiled_p1, &stdin)?;
            check("preview1", label, &left, &expected)?;
            let right = run_preview2(&compiled_p2, &stdin)?;
            check("preview2", label, &right, &expected)?;
            println!(
                "  run {run} preview1_fuel {} preview2_fuel {} preview1_exit {} preview2_exit {} preview1_stderr {} preview2_stderr {} preview1_before_trap {:?} preview2_before_trap {:?}",
                left.fuel,
                right.fuel,
                left.exit_code,
                right.exit_code,
                left.stderr_bytes,
                right.stderr_bytes,
                left.fuel_before_trap,
                right.fuel_before_trap
            );
            if run == 0 {
                p1_calls = Some(left.calls.clone());
                p2_calls = Some(right.calls.clone());
            } else if p1_calls.as_ref() != Some(&left.calls) || p2_calls.as_ref() != Some(&right.calls) {
                return Err(format!("{label} call counts changed between runs"));
            }
            p1_fuel.push(left.fuel);
            p2_fuel.push(right.fuel);
        }
        println!("  preview1_fuel {}", summarize(&p1_fuel));
        println!("  preview2_fuel {}", summarize(&p2_fuel));
        print_calls("preview1", p1_calls.as_ref().unwrap());
        print_calls("preview2", p2_calls.as_ref().unwrap());
    }
    Ok(())
}

fn inputs() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", Vec::new()),
        ("abc", b"abc".to_vec()),
        ("64kib-zeros", vec![0; 65536]),
    ]
}

fn check(side: &str, label: &str, finished: &Finished, expected: &[u8; 32]) -> Result<(), String> {
    if finished.exit_code != 0 {
        return Err(format!("{side} {label} exit {}", finished.exit_code));
    }
    if finished.stdout.as_slice() != expected {
        return Err(format!(
            "{side} {label} stdout {} bytes hex {} stderr {} calls {:?}",
            finished.stdout.len(),
            hex(&finished.stdout),
            finished.stderr_bytes,
            finished.calls
        ));
    }
    if finished.stdout.len() != 32 {
        return Err(format!("{side} {label} wrote {} bytes", finished.stdout.len()));
    }
    Ok(())
}

fn summarize(values: &[u64]) -> String {
    let min = values.iter().copied().min().unwrap_or(0);
    let max = values.iter().copied().max().unwrap_or(0);
    let median = {
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    };
    format!("median {median} min {min} max {max} n {}", values.len())
}

fn print_calls(side: &str, calls: &BTreeMap<&'static str, u64>) {
    let mut pairs = calls
        .iter()
        .map(|(name, count)| format!("{name}={count}"))
        .collect::<Vec<_>>();
    pairs.sort();
    println!("  {side}_calls {}", pairs.join(" "));
}

fn print_file(label: &str, path: &str, bytes: &[u8]) -> Result<(), String> {
    let stats = if bytes.len() >= 8 && u32::from_le_bytes(bytes[4..8].try_into().unwrap()) == 1 {
        Some(module_stats(bytes)?)
    } else {
        None
    };
    println!(
        "{label} path {path} bytes {} blake3 {} code_section_bytes {}",
        bytes.len(),
        blake3::hash(bytes),
        stats
            .as_ref()
            .map(|stats| stats.code_section_bytes.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    );
    Ok(())
}

fn show(result: Result<(), String>) -> String {
    match result {
        Ok(()) => "ok".to_string(),
        Err(error) => format!("err {error}"),
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0xf)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abc_digest_matches_on_both_guests() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let p1 = fs::read(root.join("target/wasm32-wasip1/release/sha256-preimage.wasm")).expect("preview 1 build");
        let p2 = fs::read(root.join("target/wasm32-wasip2/release/sha256-preimage.wasm")).expect("preview 2 build");
        let guest = parts(&p2)
            .expect("component")
            .modules
            .into_iter()
            .find(|module| {
                module_stats(module)
                    .expect("stats")
                    .exports
                    .iter()
                    .any(|name| name == "wasi:cli/run@0.2.12#run")
            })
            .expect("run export");
        let stdin = b"abc";
        let expected = digest(stdin);
        let compiled_p1 = GuestWasm::compile(&p1).expect("compile preview 1");
        let compiled_p2 = GuestWasm::compile(&guest).expect("compile preview 2");
        let left = run_preview1(&compiled_p1, stdin).expect("run preview 1");
        let right = run_preview2(&compiled_p2, stdin).expect("run preview 2");
        check("preview1", "abc", &left, &expected).unwrap();
        check("preview2", "abc", &right, &expected).unwrap();
    }
}
