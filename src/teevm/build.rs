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
    fs::copy(&built, out_dir.join("guest_chacha.wasm")).expect("copy guest_chacha.wasm");
    println!("cargo:rerun-if-changed={}", guest_manifest.display());
    println!("cargo:rerun-if-changed={}", guest_src.display());
}
