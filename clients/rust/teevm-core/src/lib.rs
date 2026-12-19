#![forbid(unsafe_code)]

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
use ic_dummy_getrandom_for_wasm as _;

mod certificate;
mod client;
mod deploy;
mod error;
mod ids;
mod seal;
mod signature;
mod transport;
mod types;
mod verified;

pub use certificate::{
    CERTIFICATE_MAX_AGE, MAINNET_ROOT_KEY, ROOT_KEY_LEN, RootKey, attestation_key_hash, verify_attestation_key,
    verify_certificate,
};
pub use client::{Client, RunInput, STDOUT_LIMIT};
pub use deploy::{BuiltDeploy, MAX_WASM_BYTES, check_against_stored, immutable, updatable_first, updatable_replace};
pub use error::{ArgumentError, ClientError, SealError, VerificationFailure};
pub use ids::{Nonce, SigningNonce, Vk};
pub use seal::seal;
pub use signature::{
    CERTIFIED_ATTESTATION_KEY_DOMAIN, PRIVATE_INPUT_INFO, PUBLIC_KEYS_CONTEXT, ecdsa_prehash_is_zero, module_hash,
    public_key_decodes, public_key_len, public_keys_message, signature_len, signed_message, updatable_vk,
    verify_deploy, verify_public_keys, verify_stdout,
};
pub use transport::{Clock, Transport, TransportError};
pub use types::{
    AttestationKeyResponse, AttestationKeyResult, BalanceResult, DeployRequest, DeployResponse, DeployResult, Error,
    LedgerError, ModuleMetadata, ModuleMetadataRequest, ModuleMetadataResult, PrepareError, PrepareRequest,
    PrepareResponse, PrepareResult, Prices, PublicKeyRequest, PublicKeyResponse, PublicKeyResult, RunRequest,
    RunResponse, RunResult, SignatureScheme, Signed,
};
pub use verified::{VerifiedAttestationKey, VerifiedPublicKeys, VerifiedRun};
