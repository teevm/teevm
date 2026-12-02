//! Same check as `signing::tests::signing_is_deterministic`.
//!
//! `cargo test -p teevm` pulls dev-dependencies that do not build for `wasm32-wasip1`.
//! This crate links the teevm library alone, so CI can run the fingerprint under wasmtime.

#[test]
fn signing_is_deterministic() {
    assert_eq!(
        teevm::signing::deterministic_signing_fingerprints()
            .each_ref()
            .map(String::as_str),
        teevm::signing::DETERMINISTIC_SIGNING_FINGERPRINTS
    );
}
