use std::io::Write as _;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_bytes::ByteBuf;

use crate::error::ArgumentError;
use crate::ids::Vk;
use crate::signature::{module_hash, public_key_decodes, signed_message, updatable_vk, verify_deploy};
use crate::types::{DeployRequest, ModuleMetadata, SignatureScheme, Signed};

/// Maximum uncompressed Wasm length accepted by the deploy builders, in bytes.
pub const MAX_WASM_BYTES: usize = 10 * 1024 * 1024;

/// A deploy request whose VK, signature, and `previous_hash` shape have been checked.
#[derive(Clone, Debug)]
pub struct BuiltDeploy {
    vk: Vk,
    request: DeployRequest,
}

impl BuiltDeploy {
    /// VK that this request must produce.
    pub fn vk(&self) -> Vk {
        self.vk
    }

    /// Candid `deploy` argument.
    pub fn request(&self) -> &DeployRequest {
        &self.request
    }
}

/// Immutable deploy. `gzip` wraps the Wasm. The VK is BLAKE3 of the uncompressed bytes.
///
/// Returns [`ArgumentError::WasmTooLarge`] when `wasm` exceeds [`MAX_WASM_BYTES`].
/// Returns [`ArgumentError::Gzip`] when gzip encoding fails.
pub fn immutable(wasm: &[u8], gzip: bool) -> Result<BuiltDeploy, ArgumentError> {
    check_len(wasm)?;
    let vk = Vk::new(module_hash(wasm));
    Ok(BuiltDeploy {
        vk,
        request: DeployRequest {
            wasm_module: ByteBuf::from(wire_wasm(wasm, gzip)?),
            vk: bytes32(vk.as_bytes()),
            signed: None,
        },
    })
}

/// First developer-signed deploy. `previous_hash` is absent. `version` is at least 1.
///
/// The builder checks that `public_key` decodes and that `signature` verifies
/// over [`signed_message`]. It does not read stored metadata. Call
/// [`check_against_stored`] or [`crate::Client::deploy`] for that check.
pub fn updatable_first(
    wasm: &[u8],
    version: u32,
    scheme: SignatureScheme,
    public_key: &[u8],
    signature: &[u8],
    gzip: bool,
) -> Result<BuiltDeploy, ArgumentError> {
    signed_deploy(wasm, version, scheme, public_key, signature, None, gzip)
}

/// Replacement. `previous_hash` is BLAKE3 of the Wasm stored at this VK.
/// `version` may equal the stored version. The stored-version check is separate.
///
/// The builder checks the signature over [`signed_message`] with `previous_hash`
/// present. Call [`check_against_stored`] or [`crate::Client::deploy`] to
/// compare `version` with stored metadata.
pub fn updatable_replace(
    wasm: &[u8],
    version: u32,
    scheme: SignatureScheme,
    public_key: &[u8],
    signature: &[u8],
    previous_hash: [u8; 32],
    gzip: bool,
) -> Result<BuiltDeploy, ArgumentError> {
    signed_deploy(wasm, version, scheme, public_key, signature, Some(previous_hash), gzip)
}

/// Version, scheme, key, and `previous_hash` rules against stored metadata.
///
/// `None` means the VK is not deployed. An equal version is allowed. An exact repeat of the
/// stored signature is allowed, including after `u32::MAX` freezes the module. Any other signed
/// deploy of a frozen module is rejected.
pub fn check_against_stored(stored: Option<&ModuleMetadata>, deploy: &BuiltDeploy) -> Result<(), ArgumentError> {
    let Some(signed) = deploy.request.signed.as_ref() else {
        return match stored {
            None | Some(ModuleMetadata::Immutable) => Ok(()),
            Some(ModuleMetadata::Updatable { .. }) => Err(ArgumentError::SignedRequired),
        };
    };
    if let Some(metadata) = stored
        && signed_fields_match(metadata, signed)
    {
        return Ok(());
    }
    if signed.version < 1 {
        return Err(ArgumentError::VersionTooLow {
            version: signed.version,
        });
    }
    if let Some(ModuleMetadata::Updatable { version: u32::MAX, .. }) = stored {
        return Err(ArgumentError::Frozen);
    }
    match (stored, signed.previous_hash.as_ref()) {
        (None, Some(_)) => Err(ArgumentError::PreviousHashOnFirstDeploy),
        (None, None) => Ok(()),
        (Some(ModuleMetadata::Immutable), _) => Err(ArgumentError::SignedForbidden),
        (Some(ModuleMetadata::Updatable { .. }), None) => Err(ArgumentError::PreviousHashRequired),
        (
            Some(ModuleMetadata::Updatable {
                version,
                signature_scheme,
                public_key,
                ..
            }),
            Some(previous),
        ) => {
            if previous.len() != 32 {
                return Err(ArgumentError::Length {
                    field: "previous_hash",
                    expected: 32,
                    got: previous.len(),
                });
            }
            if *signature_scheme != signed.signature_scheme {
                return Err(ArgumentError::SchemeMismatch);
            }
            if public_key.as_slice() != signed.public_key.as_slice() {
                return Err(ArgumentError::PublicKeyMismatch);
            }
            if signed.version < *version {
                return Err(ArgumentError::VersionLower {
                    current: *version,
                    version: signed.version,
                });
            }
            Ok(())
        }
    }
}

fn signed_fields_match(stored: &ModuleMetadata, signed: &Signed) -> bool {
    let ModuleMetadata::Updatable {
        version,
        signature_scheme,
        public_key,
        previous_hash,
        signature,
    } = stored
    else {
        return false;
    };
    *version == signed.version
        && *signature_scheme == signed.signature_scheme
        && public_key.as_slice() == signed.public_key.as_slice()
        && signature.as_slice() == signed.signature.as_slice()
        && match (previous_hash, signed.previous_hash.as_ref()) {
            (None, None) => true,
            (Some(stored_hash), Some(requested)) => stored_hash.as_slice() == requested.as_slice(),
            _ => false,
        }
}

fn signed_deploy(
    wasm: &[u8],
    version: u32,
    scheme: SignatureScheme,
    public_key: &[u8],
    signature: &[u8],
    previous_hash: Option<[u8; 32]>,
    gzip: bool,
) -> Result<BuiltDeploy, ArgumentError> {
    check_len(wasm)?;
    if version < 1 {
        return Err(ArgumentError::VersionTooLow { version });
    }
    if !public_key_decodes(scheme, public_key) {
        return Err(ArgumentError::PublicKey { scheme });
    }
    let code_hash = module_hash(wasm);
    let message = signed_message(version, &code_hash, previous_hash.as_ref());
    if !verify_deploy(scheme, public_key, &message, signature) {
        return Err(ArgumentError::DeploySignature);
    }
    let vk = Vk::new(updatable_vk(scheme, public_key));
    Ok(BuiltDeploy {
        vk,
        request: DeployRequest {
            wasm_module: ByteBuf::from(wire_wasm(wasm, gzip)?),
            vk: bytes32(vk.as_bytes()),
            signed: Some(Signed {
                version,
                signature_scheme: scheme,
                public_key: ByteBuf::from(public_key.to_vec()),
                previous_hash: previous_hash.map(|hash| bytes32(&hash)),
                signature: ByteBuf::from(signature.to_vec()),
            }),
        },
    })
}

fn check_len(wasm: &[u8]) -> Result<(), ArgumentError> {
    if wasm.len() > MAX_WASM_BYTES {
        Err(ArgumentError::WasmTooLarge { limit: MAX_WASM_BYTES })
    } else {
        Ok(())
    }
}

fn wire_wasm(wasm: &[u8], gzip: bool) -> Result<Vec<u8>, ArgumentError> {
    if !gzip {
        return Ok(wasm.to_vec());
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(wasm).map_err(|_| ArgumentError::Gzip)?;
    encoder.finish().map_err(|_| ArgumentError::Gzip)
}

fn bytes32(bytes: &[u8]) -> ByteBuf {
    ByteBuf::from(bytes.to_vec())
}
