use std::path::PathBuf;

use candid::Principal;

pub fn ledger_wasm() -> Vec<u8> {
    let path = std::env::var_os("TEEVM_LEDGER_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/wasm32-unknown-unknown/release/teevm_ledger.wasm")
        });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set TEEVM_LEDGER_WASM",
            path.display()
        )
    })
}

pub fn principal(tag: u8) -> Principal {
    Principal::self_authenticating([tag])
}

/// The ledger wasm at 8719e40. `scripts/test.sh` builds it and sets `TEEVM_LEDGER_BASE_WASM`.
#[allow(dead_code)]
pub fn ledger_base_wasm() -> Vec<u8> {
    let path = std::env::var_os("TEEVM_LEDGER_BASE_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/wasm32-unknown-unknown/release/teevm_ledger_8719e40.wasm")
        });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set TEEVM_LEDGER_BASE_WASM",
            path.display()
        )
    })
}

/// The ledger wasm at f6c57a6. `scripts/test.sh` builds it and sets `TEEVM_LEDGER_F6C57A6_WASM`.
#[allow(dead_code)]
pub fn ledger_f6c57a6_wasm() -> Vec<u8> {
    let path = std::env::var_os("TEEVM_LEDGER_F6C57A6_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/wasm32-unknown-unknown/release/teevm_ledger_f6c57a6.wasm")
        });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set TEEVM_LEDGER_F6C57A6_WASM",
            path.display()
        )
    })
}

/// The ledger wasm at 5c01d36. `scripts/test.sh` builds it and sets `TEEVM_LEDGER_5C01D36_WASM`.
#[allow(dead_code)]
pub fn ledger_main_wasm() -> Vec<u8> {
    let path = std::env::var_os("TEEVM_LEDGER_5C01D36_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/wasm32-unknown-unknown/release/teevm_ledger_5c01d36.wasm")
        });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set TEEVM_LEDGER_5C01D36_WASM",
            path.display()
        )
    })
}

/// The ledger wasm at c15fc01. `scripts/test.sh` builds it and sets `TEEVM_LEDGER_C15FC01_WASM`.
#[allow(dead_code)]
pub fn ledger_c15fc01_wasm() -> Vec<u8> {
    let path = std::env::var_os("TEEVM_LEDGER_C15FC01_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/wasm32-unknown-unknown/release/teevm_ledger_c15fc01.wasm")
        });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set TEEVM_LEDGER_C15FC01_WASM",
            path.display()
        )
    })
}

/// The ledger wasm at 6352d58 (main with claimer and credited-tx cache, prior to delegated rate limit).
/// `scripts/test.sh` builds it and sets `TEEVM_LEDGER_6352D58_WASM`.
#[allow(dead_code)]
pub fn ledger_6352d58_wasm() -> Vec<u8> {
    let path = std::env::var_os("TEEVM_LEDGER_6352D58_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/wasm32-unknown-unknown/release/teevm_ledger_6352d58.wasm")
        });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set TEEVM_LEDGER_6352D58_WASM",
            path.display()
        )
    })
}

/// The ledger wasm at 7398de5 (v0.5.0 on main, prior to deposit history, deposit address registry,
/// and accounts listing). `scripts/test.sh` builds it and sets `TEEVM_LEDGER_7398DE5_WASM`.
#[allow(dead_code)]
pub fn ledger_7398de5_wasm() -> Vec<u8> {
    let path = std::env::var_os("TEEVM_LEDGER_7398DE5_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/wasm32-unknown-unknown/release/teevm_ledger_7398de5.wasm")
        });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set TEEVM_LEDGER_7398DE5_WASM",
            path.display()
        )
    })
}
