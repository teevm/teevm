use std::io::Write as _;

use candid::encode_args;
use flate2::Compression;
use flate2::write::GzEncoder;
use lzma_rust2::{DICT_SIZE_MIN, XzOptions, XzWriter};
use serde_bytes::ByteBuf;

use crate::error::{ArgumentError, ClientError};
use crate::ids::Vk;
use crate::signature::{
    module_hash, public_key_decodes, public_key_len, signature_len, signed_message, updatable_vk, verify_deploy,
};
use crate::types::{DeployRequest, ModuleMetadata, SignatureScheme, Signed};
use crate::wasm::{GZIP_MAGIC, XZ_MAGIC, check_len, decode_wasm_module};

/// ICP ingress message size limit, in bytes.
pub const MAX_INGRESS_BYTES: usize = 2 * 1024 * 1024;

/// Maximum Candid argument size for an ICP ingress call, reserving 4 KiB for the CBOR envelope
/// (sender, canister id, method name, expiry, nonce, signature, and optional delegation).
pub const MAX_INGRESS_ARG_BYTES: usize = MAX_INGRESS_BYTES - 4 * 1024;

const WIRE_XZ_THRESHOLD: usize = MAX_INGRESS_ARG_BYTES - 4 * 1024;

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

    /// Candid-encodes [`Self::request`] as the `deploy` method argument (`DIDL...`).
    pub fn encode_candid(&self) -> Result<Vec<u8>, ClientError> {
        encode_args((&self.request,)).map_err(|_| ClientError::Decode)
    }
}

/// Decodes `input` via [`decode_wasm_module`] and selects wire bytes.
///
/// Pre-compressed `.gz` and `.xz` inputs are preserved when strictly smaller than both the
/// decompressed module and re-compressed output. When the best candidate still exceeds the
/// ingress wire budget, xz compression is attempted automatically. Returns `(decompressed, wire)`.
pub fn prepare_wire_wasm(input: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ArgumentError> {
    let input_is_compressed = input.starts_with(&GZIP_MAGIC) || input.starts_with(&XZ_MAGIC);
    let decompressed = decode_wasm_module(input)?;
    let gzipped = wire_wasm(&decompressed, true)?;
    let mut wire = if gzipped.len() < decompressed.len() {
        gzipped
    } else {
        decompressed.clone()
    };
    if input_is_compressed && input.len() < wire.len() {
        wire = input.to_vec();
    }
    if wire.len() > WIRE_XZ_THRESHOLD {
        let xzed = xz_wasm(&decompressed)?;
        if xzed.len() < wire.len() {
            wire = xzed;
        }
    }
    Ok((decompressed, wire))
}

/// Returns the exact Candid-encoded size in bytes of a signed updatable [`DeployRequest`]
/// carrying `wire` as `wasm_module` under `scheme`.
pub fn encoded_signed_deploy_len(
    wire: &[u8],
    version: u32,
    scheme: SignatureScheme,
    previous_hash: Option<[u8; 32]>,
) -> Result<usize, ClientError> {
    let request = DeployRequest {
        wasm_module: ByteBuf::from(wire),
        vk: bytes32(&[0u8; 32]),
        signed: Some(Signed {
            version,
            signature_scheme: scheme,
            public_key: ByteBuf::from(vec![0u8; public_key_len(scheme)]),
            previous_hash: previous_hash.map(|hash| bytes32(&hash)),
            signature: ByteBuf::from(vec![0u8; signature_len(scheme)]),
        }),
    };
    encode_args((&request,))
        .map(|encoded| encoded.len())
        .map_err(|_| ClientError::Decode)
}

/// Immutable deploy from raw, gzip-compressed, or xz-compressed Wasm, checking
/// [`crate::MAX_WASM_BYTES`] and [`crate::WASM_MAGIC`] and selecting compressed wire bytes via
/// [`prepare_wire_wasm`].
pub fn immutable_auto(input: &[u8]) -> Result<BuiltDeploy, ArgumentError> {
    let (decompressed, wire) = prepare_wire_wasm(input)?;
    let vk = Vk::new(module_hash(&decompressed));
    Ok(BuiltDeploy {
        vk,
        request: DeployRequest {
            wasm_module: ByteBuf::from(wire),
            vk: bytes32(vk.as_bytes()),
            signed: None,
        },
    })
}

/// Immutable deploy compressed with XZ. The VK is BLAKE3 of the uncompressed bytes.
///
/// Accepts raw, gzip-compressed, or xz-compressed input. Pre-compressed `.xz` input is validated
/// and preserved without re-compressing.
pub fn immutable_xz(input: &[u8]) -> Result<BuiltDeploy, ArgumentError> {
    let input_is_xz = input.starts_with(&XZ_MAGIC);
    let decompressed = if input.starts_with(&GZIP_MAGIC) || input_is_xz {
        decode_wasm_module(input)?
    } else {
        check_len(input)?;
        input.to_vec()
    };
    let wire = if input_is_xz {
        input.to_vec()
    } else {
        xz_wasm(&decompressed)?
    };
    let vk = Vk::new(module_hash(&decompressed));
    Ok(BuiltDeploy {
        vk,
        request: DeployRequest {
            wasm_module: ByteBuf::from(wire),
            vk: bytes32(vk.as_bytes()),
            signed: None,
        },
    })
}

/// Builds and signs a Falcon-1024 updatable deploy from raw, gzip-compressed, or xz-compressed
/// Wasm.
///
/// Checks [`crate::MAX_WASM_BYTES`] and [`crate::WASM_MAGIC`], selects compressed wire bytes via
/// [`prepare_wire_wasm`], signs [`signed_message`] under `DOMAIN_NONE` and `HASH_ID_RAW`, and
/// verifies the signature before returning.
#[cfg(feature = "sign")]
pub fn updatable_sign_falcon<R: crate::sign::FnDsaCryptoRng + crate::sign::FnDsaRngCore>(
    input: &[u8],
    version: u32,
    secret_key: &[u8],
    previous_hash: Option<[u8; 32]>,
    rng: &mut R,
) -> Result<BuiltDeploy, ArgumentError> {
    if version < 1 {
        return Err(ArgumentError::VersionTooLow { version });
    }
    let (decompressed, wire) = prepare_wire_wasm(input)?;
    let code_hash = module_hash(&decompressed);
    let public_key = crate::sign::falcon_public_key_from_secret(secret_key)?;
    let signature = crate::sign::sign_deploy_falcon(secret_key, version, &code_hash, previous_hash.as_ref(), rng)?;
    signed_deploy_with_wire(
        &decompressed,
        wire,
        version,
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &public_key,
        &signature,
        previous_hash,
    )
}

/// Immutable deploy. `gzip` wraps the Wasm. The VK is BLAKE3 of the uncompressed bytes.
///
/// Returns [`ArgumentError::WasmTooLarge`] when `wasm` exceeds [`crate::MAX_WASM_BYTES`].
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
    let wire = wire_wasm(wasm, gzip)?;
    signed_deploy_with_wire(wasm, wire, version, scheme, public_key, signature, previous_hash)
}

pub(crate) fn signed_deploy_with_wire(
    decompressed: &[u8],
    wire: Vec<u8>,
    version: u32,
    scheme: SignatureScheme,
    public_key: &[u8],
    signature: &[u8],
    previous_hash: Option<[u8; 32]>,
) -> Result<BuiltDeploy, ArgumentError> {
    check_len(decompressed)?;
    if version < 1 {
        return Err(ArgumentError::VersionTooLow { version });
    }
    if !public_key_decodes(scheme, public_key) {
        return Err(ArgumentError::PublicKey { scheme });
    }
    let code_hash = module_hash(decompressed);
    let message = signed_message(version, &code_hash, previous_hash.as_ref());
    if !verify_deploy(scheme, public_key, &message, signature) {
        return Err(ArgumentError::DeploySignature);
    }
    let vk = Vk::new(updatable_vk(scheme, public_key));
    Ok(BuiltDeploy {
        vk,
        request: DeployRequest {
            wasm_module: ByteBuf::from(wire),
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

fn wire_wasm(wasm: &[u8], gzip: bool) -> Result<Vec<u8>, ArgumentError> {
    if !gzip {
        return Ok(wasm.to_vec());
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(wasm).map_err(|_| ArgumentError::Gzip)?;
    encoder.finish().map_err(|_| ArgumentError::Gzip)
}

fn xz_wasm(wasm: &[u8]) -> Result<Vec<u8>, ArgumentError> {
    let mut options = XzOptions::with_preset(6);
    options.lzma_options.dict_size = u32::try_from(wasm.len())
        .unwrap_or(u32::MAX)
        .clamp(DICT_SIZE_MIN, options.lzma_options.dict_size);
    let mut encoder = XzWriter::new(Vec::new(), options).map_err(|_| ArgumentError::Xz)?;
    encoder.write_all(wasm).map_err(|_| ArgumentError::Xz)?;
    encoder.finish().map_err(|_| ArgumentError::Xz)
}

fn bytes32(bytes: &[u8]) -> ByteBuf {
    ByteBuf::from(bytes.to_vec())
}
