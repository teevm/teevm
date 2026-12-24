use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let guest_manifest = manifest_dir.join("../guest-chacha/Cargo.toml");
    let guest_src = manifest_dir.join("../guest-chacha/src/lib.rs");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_dir = out_dir.join("guest-chacha-target");
    let mut command = Command::new(env!("CARGO"));
    command
        .arg("build")
        .arg("--release")
        .arg("--locked")
        .arg("--offline")
        .arg("--manifest-path")
        .arg(&guest_manifest)
        .arg("--target")
        .arg("wasm32-unknown-unknown")
        .env("CARGO_TARGET_DIR", &target_dir)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS");
    let status = command.status().expect("spawn cargo for guest-chacha");
    if !status.success() {
        panic!("guest-chacha wasm build failed");
    }
    let built = target_dir.join("wasm32-unknown-unknown/release/guest_chacha.wasm");
    let wasm_path = out_dir.join("guest_chacha.wasm");
    fs::copy(&built, &wasm_path).expect("copy guest_chacha.wasm");
    let wasm = fs::read(&wasm_path).expect("read guest_chacha.wasm");
    if let Err(err) = chacha_layout::check_layout(&wasm) {
        panic!("guest-chacha layout check failed: {err}");
    }
    let workspace = manifest_dir.join("../..");
    for path in [
        guest_manifest,
        guest_src,
        workspace.join("clients/rust/teevm-core/src/guest/chacha_layout.rs"),
        workspace.join("Cargo.lock"),
        workspace.join("rust-toolchain.toml"),
        workspace.join(".cargo/config.toml"),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

#[path = "../../clients/rust/teevm-core/src/guest/chacha_layout.rs"]
mod chacha_layout;
