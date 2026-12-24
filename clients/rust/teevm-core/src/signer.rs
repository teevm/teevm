use candid::{CandidType, Principal, encode_args};
use serde::Deserialize;
use serde_bytes::ByteBuf;

use crate::deploy::{BuiltDeploy, prepare_wire_wasm, signed_deploy_with_wire};
use crate::error::{ArgumentError, ClientError, VerificationFailure};
use crate::ids::Vk;
use crate::signature::{module_hash, public_key_decodes, signed_message, updatable_vk, verify_deploy};
use crate::transport::{Transport, TransportError};
use crate::types::SignatureScheme;

/// Maximum remote signer key derivation identifier length in bytes.
pub const SIGNER_MAX_IDENTIFIER_LEN: usize = 128;

/// Verified Falcon-1024 signature and verifying key returned by the remote signer canister.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FnDsaSignature {
    /// 1793-byte Falcon-1024 verifying key for `(caller, identifier)`.
    pub public_key: Vec<u8>,
    /// 1280-byte Falcon-1024 signature over the 32-byte digest (`DOMAIN_NONE`, `HASH_ID_RAW`).
    pub signature: Vec<u8>,
}

impl FnDsaSignature {
    /// Updatable module VK bound to [`Self::public_key`]:
    /// `BLAKE3("fn-dsa-1024-v0-4-0" || public_key)`.
    pub fn vk(&self) -> Vk {
        Vk::new(updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &self.public_key))
    }
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
enum SignerScheme {
    #[serde(rename = "fn-dsa-1024-v0-4-0")]
    FnDsa1024V040,
    #[serde(rename = "schnorr-secp256k1")]
    SchnorrSecp256k1,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct SignArgs {
    scheme: SignerScheme,
    identifier: ByteBuf,
    digest: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct SignResult {
    public_key: ByteBuf,
    signature: ByteBuf,
}

/// Transport-agnostic client for the teeVM remote signer canister.
///
/// Every method requires a non-anonymous caller with a credit account on the ledger.
pub struct SignerClient<T> {
    transport: T,
    signer: Principal,
}

impl<T> SignerClient<T>
where
    T: Transport,
{
    /// Builds a remote signer client targeting `signer`.
    pub fn new(transport: T, signer: Principal) -> Self {
        Self { transport, signer }
    }

    /// Principal reported by [`Transport::caller`].
    pub fn caller(&self) -> Principal {
        self.transport.caller()
    }

    /// Remote signer canister principal.
    pub fn signer(&self) -> Principal {
        self.signer
    }

    /// Fetches the 1793-byte Falcon-1024 verifying key for `(caller, identifier)`.
    ///
    /// Paid update call. Rejects anonymous callers, identifiers longer than
    /// [`SIGNER_MAX_IDENTIFIER_LEN`], and malformed public keys.
    pub async fn fn_dsa_public_key(&self, identifier: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.paid()?;
        check_identifier(identifier)?;
        let arg = ByteBuf::from(identifier.to_vec());
        let bytes = self.update("fn_dsa_public_key", &encode(&arg)?).await?;
        let key: ByteBuf = decode(&bytes)?;
        let public_key = key.into_vec();
        if !public_key_decodes(SignatureScheme::Fn_Dsa_1024_V0_4_0, &public_key) {
            return Err(VerificationFailure::PublicKey {
                scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
            }
            .into());
        }
        Ok(public_key)
    }

    /// Signs a 32-byte `digest` under `(caller, identifier)` with Falcon-1024 (`DOMAIN_NONE`, `HASH_ID_RAW`).
    ///
    /// Returns both the 1793-byte verifying key and 1280-byte signature in one paid call after
    /// checking both locally with [`verify_deploy`].
    pub async fn sign_fn_dsa(&self, identifier: &[u8], digest: &[u8; 32]) -> Result<FnDsaSignature, ClientError> {
        self.paid()?;
        check_identifier(identifier)?;
        let args = SignArgs {
            scheme: SignerScheme::FnDsa1024V040,
            identifier: ByteBuf::from(identifier.to_vec()),
            digest: ByteBuf::from(digest.to_vec()),
        };
        let bytes = self.update("sign", &encode(&args)?).await?;
        let result: SignResult = decode(&bytes)?;
        let public_key = result.public_key.into_vec();
        let signature = result.signature.into_vec();
        if !public_key_decodes(SignatureScheme::Fn_Dsa_1024_V0_4_0, &public_key) {
            return Err(VerificationFailure::PublicKey {
                scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
            }
            .into());
        }
        if !verify_deploy(SignatureScheme::Fn_Dsa_1024_V0_4_0, &public_key, digest, &signature) {
            return Err(VerificationFailure::Signature {
                scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
            }
            .into());
        }
        Ok(FnDsaSignature { public_key, signature })
    }

    /// Signs the [`signed_message`] deploy digest for `(version, new_hash, previous_hash)` in one paid call.
    pub async fn sign_deploy_message(
        &self,
        identifier: &[u8],
        version: u32,
        new_hash: &[u8; 32],
        previous_hash: Option<&[u8; 32]>,
    ) -> Result<FnDsaSignature, ClientError> {
        if version < 1 {
            return Err(ArgumentError::VersionTooLow { version }.into());
        }
        let digest = signed_message(version, new_hash, previous_hash);
        self.sign_fn_dsa(identifier, &digest).await
    }

    /// Validates raw or gzip-compressed `wasm`, signs its updatable deploy message via the remote
    /// signer in a single paid `sign` call, and returns a verified [`BuiltDeploy`].
    pub async fn sign_updatable_deploy(
        &self,
        wasm: &[u8],
        identifier: &[u8],
        version: u32,
        previous_hash: Option<[u8; 32]>,
    ) -> Result<BuiltDeploy, ClientError> {
        self.paid()?;
        check_identifier(identifier)?;
        if version < 1 {
            return Err(ArgumentError::VersionTooLow { version }.into());
        }
        let (decompressed, wire) = prepare_wire_wasm(wasm)?;
        let code_hash = module_hash(&decompressed);
        let digest = signed_message(version, &code_hash, previous_hash.as_ref());
        let signed = self.sign_fn_dsa(identifier, &digest).await?;
        let built = signed_deploy_with_wire(
            &decompressed,
            wire,
            version,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &signed.public_key,
            &signed.signature,
            previous_hash,
        )?;
        Ok(built)
    }

    fn paid(&self) -> Result<(), ClientError> {
        if self.caller() == Principal::anonymous() {
            Err(ArgumentError::Anonymous.into())
        } else {
            Ok(())
        }
    }

    async fn update(&self, method: &str, args: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.transport
            .update(self.signer, method, args)
            .await
            .map_err(transport)
    }
}

fn check_identifier(identifier: &[u8]) -> Result<(), ClientError> {
    if identifier.len() > SIGNER_MAX_IDENTIFIER_LEN {
        Err(ArgumentError::IdentifierTooLarge {
            got: identifier.len(),
            limit: SIGNER_MAX_IDENTIFIER_LEN,
        }
        .into())
    } else {
        Ok(())
    }
}

fn transport(error: TransportError) -> ClientError {
    ClientError::Transport(error.message)
}

fn encode<T: CandidType>(value: &T) -> Result<Vec<u8>, ClientError> {
    encode_args((value,)).map_err(|_| ClientError::Decode)
}

fn decode<T>(bytes: &[u8]) -> Result<T, ClientError>
where
    T: CandidType + for<'a> Deserialize<'a>,
{
    let (value,): (T,) = candid::decode_args(bytes).map_err(|_| ClientError::Decode)?;
    Ok(value)
}
