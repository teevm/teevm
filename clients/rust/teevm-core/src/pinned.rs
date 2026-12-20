use fn_dsa::{FN_DSA_LOGN_1024, VerifyingKey as _, VerifyingKey1024, vrfy_key_size};
use ic_principal::Principal;

use crate::error::ArgumentError;
use crate::signature::attestation_key_hash;
use crate::types::SignatureScheme;

/// Mainnet teeVM canister id in text form.
pub const MAINNET_TEEVM: &str = "tacke-5iaaa-aaaay-aae4q-cai";

/// Mainnet teeVM canister principal (`tacke-5iaaa-aaaay-aae4q-cai`).
pub const MAINNET_TEEVM_PRINCIPAL: Principal =
    Principal::from_slice(&[0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x39, 0x01, 0x01]);

/// Length in bytes of a Falcon-1024 attestation verifying key.
pub const ATTESTATION_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);

/// Mainnet teeVM canister principal (`tacke-5iaaa-aaaay-aae4q-cai`).
pub const fn mainnet_teevm() -> Principal {
    MAINNET_TEEVM_PRINCIPAL
}

mod generated {
    include!(concat!(env!("OUT_DIR"), "/mainnet_attestation_key.rs"));
}

/// Falcon-1024 attestation verifying key pinned for the mainnet teeVM canister
/// (`tacke-5iaaa-aaaay-aae4q-cai`).
pub const MAINNET_ATTESTATION_KEY: [u8; ATTESTATION_KEY_LEN] = generated::MAINNET_ATTESTATION_KEY;

/// Default pinned Falcon-1024 attestation verifying key for this build.
///
/// Equals [`MAINNET_ATTESTATION_KEY`] in production builds. When compiled with the
/// `test-overrides` feature and `TEEVM_ATTESTATION_KEY` set to a 1793-byte hex key,
/// holds that build-time test override instead.
pub const PINNED_ATTESTATION_KEY: [u8; ATTESTATION_KEY_LEN] = generated::PINNED_ATTESTATION_KEY;

/// Validated 1793-byte Falcon-1024 attestation verifying key of a teeVM canister.
///
/// Use [`AttestationKey::mainnet`] for the hardcoded mainnet key,
/// [`AttestationKey::pinned`] for the build's default pin, or
/// [`AttestationKey::from_bytes`] for an explicit runtime override or rotation key.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AttestationKey {
    bytes: Vec<u8>,
}

impl AttestationKey {
    /// Hardcoded mainnet Falcon-1024 attestation verifying key for [`MAINNET_TEEVM`].
    pub fn mainnet() -> Self {
        Self {
            bytes: MAINNET_ATTESTATION_KEY.to_vec(),
        }
    }

    /// Default pinned Falcon-1024 attestation verifying key for this build.
    ///
    /// Identical to [`Self::mainnet`] unless compiled with `test-overrides` and
    /// `TEEVM_ATTESTATION_KEY`.
    pub fn pinned() -> Self {
        Self {
            bytes: PINNED_ATTESTATION_KEY.to_vec(),
        }
    }

    /// Builds an attestation key from raw bytes.
    ///
    /// Returns [`ArgumentError::AttestationKeyLength`] when `bytes` is not
    /// [`ATTESTATION_KEY_LEN`] bytes, or [`ArgumentError::PublicKey`] when it does not
    /// decode as a Falcon-1024 verifying key.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self, ArgumentError> {
        let bytes = bytes.into();
        if bytes.len() != ATTESTATION_KEY_LEN {
            return Err(ArgumentError::AttestationKeyLength {
                expected: ATTESTATION_KEY_LEN,
                got: bytes.len(),
            });
        }
        if VerifyingKey1024::decode(&bytes).is_none() {
            return Err(ArgumentError::PublicKey {
                scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
            });
        }
        Ok(Self { bytes })
    }

    /// Raw 1793-byte Falcon-1024 verifying key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `SHA-256("teevm/v0/certified-attestation-key" || key)` committed in canister `certified_data`.
    pub fn certified_data_hash(&self) -> [u8; 32] {
        attestation_key_hash(&self.bytes)
    }
}

/// How an online client obtains and trusts the canister's Falcon-1024 attestation key.
#[cfg(feature = "prove")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttestationPolicy {
    /// Trust one or more pinned Falcon-1024 attestation keys without querying
    /// `attestation_key` during `public_keys` or `run`.
    ///
    /// An empty key list fails closed with [`crate::VerificationFailure::Attestation`].
    Pinned(Vec<AttestationKey>),
    /// Query `attestation_key` and verify its IC state-tree certificate against the
    /// client's IC root key and clock.
    #[cfg(feature = "ic-cert")]
    IcCertificate,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_principal_matches_text() {
        assert_eq!(MAINNET_TEEVM_PRINCIPAL.to_text(), MAINNET_TEEVM);
        assert_eq!(mainnet_teevm(), Principal::from_text(MAINNET_TEEVM).unwrap());
    }

    #[test]
    fn mainnet_attestation_key_decodes() {
        let key = AttestationKey::mainnet();
        assert_eq!(key.as_bytes().len(), ATTESTATION_KEY_LEN);
        assert_eq!(
            AttestationKey::from_bytes(MAINNET_ATTESTATION_KEY.to_vec()).unwrap(),
            key
        );
        #[cfg(not(feature = "test-overrides"))]
        assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
        #[cfg(feature = "test-overrides")]
        if option_env!("TEEVM_ATTESTATION_KEY").is_some_and(|v| !v.trim().is_empty()) {
            assert_ne!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
            assert_eq!(AttestationKey::pinned().as_bytes(), &PINNED_ATTESTATION_KEY);
        } else {
            assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
        }
        assert!(matches!(
            AttestationKey::from_bytes(vec![0u8; 10]),
            Err(ArgumentError::AttestationKeyLength {
                expected: ATTESTATION_KEY_LEN,
                got: 10
            })
        ));
        let mut invalid = vec![0xffu8; ATTESTATION_KEY_LEN];
        invalid[0] = 0x00;
        assert!(matches!(
            AttestationKey::from_bytes(invalid),
            Err(ArgumentError::PublicKey {
                scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0
            })
        ));
    }
}
