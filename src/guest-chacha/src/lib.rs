//! ChaCha20 keystream from the `chacha20` crate, the same generator as
//! `teevm_hedge::ZeroizingChaCha20`.
//!
//! The wasm32 build is linked into the guest shim. It has no allocator and no
//! imports. The caller passes the 32-byte seed and the destination.

#![cfg_attr(target_arch = "wasm32", no_std)]

use chacha20::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Fills `dst[..len]` from a `ChaCha20Rng` seeded with `seed`, starting at byte `byte_pos`.
///
/// # Safety
///
/// `seed` must point at 32 readable bytes. `dst` must point at `len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chacha20_fill(seed: *const u8, byte_pos: u64, dst: *mut u8, len: usize) {
    let mut key = [0u8; 32];
    unsafe {
        core::ptr::copy_nonoverlapping(seed, key.as_mut_ptr(), 32);
        let mut rng = ChaCha20Rng::from_seed(key);
        rng.set_word_pos(u128::from(byte_pos / 4));
        let extra = (byte_pos % 4) as usize;
        let mut out = core::slice::from_raw_parts_mut(dst, len);
        if extra != 0 {
            // `fill_bytes` of a short slice still consumes the whole 32-bit word.
            let mut word = [0u8; 4];
            rng.fill_bytes(&mut word);
            let take = (4 - extra).min(out.len());
            out[..take].copy_from_slice(&word[extra..extra + take]);
            out = &mut out[take..];
            word.fill(0);
        }
        if !out.is_empty() {
            rng.fill_bytes(out);
        }
    }
    key.fill(0);
}

#[cfg(test)]
mod tests {
    use rand_core::{Rng, SeedableRng};

    use super::*;

    #[test]
    fn continuation_matches_one_fill() {
        let seed = [0x5au8; 32];
        let mut whole = [0u8; 257];
        unsafe { chacha20_fill(seed.as_ptr(), 0, whole.as_mut_ptr(), whole.len()) };
        let mut parts = [0u8; 257];
        let mut pos = 0u64;
        for len in [1usize, 63, 65, 128] {
            unsafe {
                chacha20_fill(seed.as_ptr(), pos, parts[pos as usize..].as_mut_ptr(), len);
            }
            pos += len as u64;
        }
        assert_eq!(whole, parts);
        let mut rng = chacha20::ChaCha20Rng::from_seed(seed);
        let mut expected = [0u8; 257];
        rng.fill_bytes(&mut expected);
        assert_eq!(whole, expected);
    }
}
