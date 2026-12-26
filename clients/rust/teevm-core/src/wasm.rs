use std::io::Read;

use flate2::bufread::MultiGzDecoder;
use lzma_rust2::XzReader;

use crate::error::ArgumentError;

/// Maximum uncompressed Wasm length accepted by deploy builders and `check_guest`, in bytes.
pub const MAX_WASM_BYTES: usize = 10 * 1024 * 1024;

/// Maximum per-block LZMA2 decoder memory budget for XZ decompression, in KiB (16 MiB).
pub const MAX_XZ_MEMORY_KIB: u32 = 16 * 1024;

/// Wasm binary magic header (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = *b"\0asm";

pub(crate) const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

pub(crate) const XZ_MAGIC: [u8; 6] = [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];

fn read_bounded<R: Read>(mut decoder: R, invalid: ArgumentError) -> Result<Vec<u8>, ArgumentError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = decoder.read(&mut chunk).map_err(|_| invalid.clone())?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > MAX_WASM_BYTES {
            return Err(ArgumentError::WasmTooLarge { limit: MAX_WASM_BYTES });
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Decodes a raw, gzip-compressed, or xz-compressed Wasm module, enforcing [`MAX_WASM_BYTES`]
/// and [`WASM_MAGIC`].
pub fn decode_wasm_module(bytes: &[u8]) -> Result<Vec<u8>, ArgumentError> {
    let decompressed = if bytes.starts_with(&GZIP_MAGIC) {
        read_bounded(MultiGzDecoder::new(bytes), ArgumentError::InvalidGzip)?
    } else if bytes.starts_with(&XZ_MAGIC) {
        read_bounded(
            XzReader::new_mem_limit(bytes, true, MAX_XZ_MEMORY_KIB),
            ArgumentError::InvalidXz,
        )?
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
