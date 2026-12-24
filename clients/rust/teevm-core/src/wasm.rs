use std::io::Read as _;

use flate2::bufread::MultiGzDecoder;

use crate::error::ArgumentError;

/// Maximum uncompressed Wasm length accepted by deploy builders and `check_guest`, in bytes.
pub const MAX_WASM_BYTES: usize = 10 * 1024 * 1024;

/// Wasm binary magic header (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = *b"\0asm";

pub(crate) const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Decodes a raw or gzip-compressed Wasm module, enforcing [`MAX_WASM_BYTES`] and [`WASM_MAGIC`].
pub fn decode_wasm_module(bytes: &[u8]) -> Result<Vec<u8>, ArgumentError> {
    let decompressed = if bytes.starts_with(&GZIP_MAGIC) {
        let mut decoder = MultiGzDecoder::new(bytes);
        let mut out = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = decoder.read(&mut chunk).map_err(|_| ArgumentError::InvalidGzip)?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > MAX_WASM_BYTES {
                return Err(ArgumentError::WasmTooLarge { limit: MAX_WASM_BYTES });
            }
            out.extend_from_slice(&chunk[..n]);
        }
        out
    } else {
        check_len(bytes)?;
        bytes.to_vec()
    };
    if !decompressed.starts_with(&WASM_MAGIC) {
        return Err(ArgumentError::InvalidWasmMagic);
    }
    Ok(decompressed)
}

pub(crate) fn check_len(wasm: &[u8]) -> Result<(), ArgumentError> {
    if wasm.len() > MAX_WASM_BYTES {
        Err(ArgumentError::WasmTooLarge { limit: MAX_WASM_BYTES })
    } else {
        Ok(())
    }
}
