#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

#[cfg(feature = "canister")]
pub mod canister;
#[cfg(feature = "falcon")]
pub mod falcon;
mod kdf;
mod provision;
mod rng;
mod secret;
mod vetkd;

pub use kdf::kdf;
pub use provision::{
    CancelOnDrop, Draw, EphemeralProvisioningKey, OpenFailure, OpenProvisionError, PROVISION_CIPHERTEXT_LEN,
    PROVISION_PUBLIC_KEY_LEN, ProvisioningKey, seal_provision,
};
pub use rng::ZeroizingChaCha20;
pub use secret::{
    Accept, Decoded, DifferentSecret, HedgeSecret, PROVISIONED_TAG, RecordBytes, SECRET_LEN, UNSET_TAG, accept,
    check_value,
};
pub use vetkd::{VetKdQuery, fetch_vetkey, raw_rand_32, symmetric_key, verification_key};
