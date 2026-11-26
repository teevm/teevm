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
