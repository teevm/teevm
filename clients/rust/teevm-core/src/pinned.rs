use fn_dsa::{FN_DSA_LOGN_1024, vrfy_key_size};
use ic_principal::Principal;

/// Mainnet teeVM canister id in text form.
pub const MAINNET_TEEVM: &str = "tacke-5iaaa-aaaay-aae4q-cai";

/// Mainnet teeVM canister principal (`tacke-5iaaa-aaaay-aae4q-cai`).
pub const MAINNET_TEEVM_PRINCIPAL: Principal =
    Principal::from_slice(&[0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x39, 0x01, 0x01]);

/// Mainnet remote signer canister id in text form.
pub const MAINNET_SIGNER: &str = "7rqb7-fqaaa-aaaay-aafsa-cai";

/// Mainnet remote signer canister principal (`7rqb7-fqaaa-aaaay-aafsa-cai`).
pub const MAINNET_SIGNER_PRINCIPAL: Principal =
    Principal::from_slice(&[0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x64, 0x01, 0x01]);

/// Length in bytes of a Falcon-1024 attestation verifying key.
pub const ATTESTATION_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);

/// Mainnet teeVM canister principal (`tacke-5iaaa-aaaay-aae4q-cai`).
pub const fn mainnet_teevm() -> Principal {
    MAINNET_TEEVM_PRINCIPAL
}

/// Mainnet remote signer canister principal (`7rqb7-fqaaa-aaaay-aafsa-cai`).
pub const fn mainnet_signer() -> Principal {
    MAINNET_SIGNER_PRINCIPAL
}

mod generated {
    include!(concat!(env!("OUT_DIR"), "/mainnet_attestation_key.rs"));
}

/// Falcon-1024 attestation verifying key pinned for the mainnet teeVM canister
/// (`tacke-5iaaa-aaaay-aae4q-cai`).
pub const MAINNET_ATTESTATION_KEY: [u8; ATTESTATION_KEY_LEN] = generated::MAINNET_ATTESTATION_KEY;

/// Build-time pinned Falcon-1024 attestation verifying key for this build.
///
/// Equals [`MAINNET_ATTESTATION_KEY`] in production builds. When compiled with the
/// `test-overrides` feature and `TEEVM_ATTESTATION_KEY` set to a 1793-byte hex key,
/// holds that build-time key instead.
pub const PINNED_ATTESTATION_KEY: [u8; ATTESTATION_KEY_LEN] = generated::PINNED_ATTESTATION_KEY;

/// Mainnet deposit-watcher Worker base URL.
pub const MAINNET_DEPOSIT_WATCHER_URL: &str = generated::MAINNET_DEPOSIT_WATCHER_URL;

/// Build-time deposit-watcher Worker base URL for mainnet sessions.
///
/// Equals [`MAINNET_DEPOSIT_WATCHER_URL`] in production builds. When compiled with the
/// `test-overrides` feature and `TEEVM_DEPOSIT_WATCHER_URL` set at build time, holds
/// that override instead.
pub const PINNED_DEPOSIT_WATCHER_URL: &str = generated::PINNED_DEPOSIT_WATCHER_URL;

/// Build-time deposit-watcher override URL for custom/PocketIC test sessions.
///
/// `Some` only when compiled with `test-overrides` and a non-empty
/// `TEEVM_DEPOSIT_WATCHER_URL` build-time override.
#[cfg(feature = "test-overrides")]
pub const CUSTOM_DEPOSIT_WATCHER_URL: Option<&str> = generated::CUSTOM_DEPOSIT_WATCHER_URL;

/// Returns the `POST /watch` endpoint URL for a deposit-watcher base URL.
pub fn watch_endpoint(base_url: &str) -> String {
    format!("{}/watch", base_url.trim_end_matches('/'))
}

/// Returns the JSON request body for `POST /watch`.
pub fn watch_request_body(principal: Principal) -> String {
    format!(r#"{{"principal":"{}"}}"#, principal.to_text())
}

#[cfg(not(feature = "test-overrides"))]
const _: () = {
    let mut i = 0;
    while i < ATTESTATION_KEY_LEN {
        assert!(PINNED_ATTESTATION_KEY[i] == MAINNET_ATTESTATION_KEY[i]);
        i += 1;
    }
    let pinned_url = PINNED_DEPOSIT_WATCHER_URL.as_bytes();
    let mainnet_url = MAINNET_DEPOSIT_WATCHER_URL.as_bytes();
    assert!(pinned_url.len() == mainnet_url.len());
    let mut j = 0;
    while j < mainnet_url.len() {
        assert!(pinned_url[j] == mainnet_url[j]);
        j += 1;
    }
    assert!(generated::CUSTOM_DEPOSIT_WATCHER_URL.is_none());
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::public_key_decodes;
    use crate::types::SignatureScheme;

    #[test]
    fn mainnet_principal_matches_text() {
        assert_eq!(MAINNET_TEEVM_PRINCIPAL.to_text(), MAINNET_TEEVM);
        assert_eq!(mainnet_teevm(), Principal::from_text(MAINNET_TEEVM).unwrap());
        assert_eq!(MAINNET_SIGNER_PRINCIPAL.to_text(), MAINNET_SIGNER);
        assert_eq!(mainnet_signer(), Principal::from_text(MAINNET_SIGNER).unwrap());
    }

    #[test]
    fn pinned_attestation_key_constant_matches_build_mode() {
        assert_eq!(MAINNET_ATTESTATION_KEY.len(), ATTESTATION_KEY_LEN);
        assert!(public_key_decodes(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &MAINNET_ATTESTATION_KEY
        ));
        #[cfg(not(feature = "test-overrides"))]
        assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
        #[cfg(feature = "test-overrides")]
        if option_env!("TEEVM_ATTESTATION_KEY").is_some_and(|v| !v.trim().is_empty()) {
            assert_ne!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
        } else {
            assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
        }
    }

    #[test]
    fn deposit_watcher_url_and_helpers_match_build_mode() {
        assert_eq!(MAINNET_DEPOSIT_WATCHER_URL, "https://watcher.teevm.run");
        assert!(MAINNET_DEPOSIT_WATCHER_URL.starts_with("https://"));
        assert!(!MAINNET_DEPOSIT_WATCHER_URL.ends_with('/'));
        assert_eq!(
            watch_endpoint("https://watcher.example/"),
            "https://watcher.example/watch"
        );
        assert_eq!(
            watch_endpoint("https://watcher.example"),
            "https://watcher.example/watch"
        );
        let principal = Principal::from_text(MAINNET_TEEVM).unwrap();
        assert_eq!(
            watch_request_body(principal),
            format!(r#"{{"principal":"{MAINNET_TEEVM}"}}"#)
        );
        #[cfg(not(feature = "test-overrides"))]
        assert_eq!(PINNED_DEPOSIT_WATCHER_URL, MAINNET_DEPOSIT_WATCHER_URL);
        #[cfg(feature = "test-overrides")]
        match option_env!("TEEVM_DEPOSIT_WATCHER_URL") {
            Some(value) if !value.trim().is_empty() => {
                let normalized = value.trim().trim_end_matches('/');
                assert_eq!(PINNED_DEPOSIT_WATCHER_URL, normalized);
                assert_eq!(CUSTOM_DEPOSIT_WATCHER_URL, Some(normalized));
            }
            Some(_) => {
                assert_eq!(PINNED_DEPOSIT_WATCHER_URL, "");
                assert_eq!(CUSTOM_DEPOSIT_WATCHER_URL, None);
            }
            None => {
                assert_eq!(PINNED_DEPOSIT_WATCHER_URL, MAINNET_DEPOSIT_WATCHER_URL);
                assert_eq!(CUSTOM_DEPOSIT_WATCHER_URL, None);
            }
        }
    }
}
