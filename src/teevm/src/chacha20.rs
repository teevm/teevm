//! ChaCha20 RNG for fn-dsa. The real generator lands in the next change. This stub exists so
//! the stream comparison fails before that generator replaces `rand_chacha` 0.3.

use rand_chacha::rand_core::{CryptoRng, Error as RngError, RngCore};

pub(crate) struct ZeroizingChaCha20;

impl ZeroizingChaCha20 {
    pub(crate) fn from_seed(_seed: [u8; 32]) -> Self {
        Self
    }
}

impl RngCore for ZeroizingChaCha20 {
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ZeroizingChaCha20 {}

#[cfg(test)]
mod tests {
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;

    #[test]
    fn stream_matches_rand_chacha_03() {
        let mut counted = [0u8; 32];
        for (i, byte) in counted.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let seeds = [[0u8; 32], [0x5a; 32], counted, [0xff; 32]];
        // Odd lengths discard the rest of the last ChaCha word. Lengths past 64 and 256 cross
        // one block and the four-block window `rand_chacha` 0.3 buffers.
        let sizes = [1usize, 3, 5, 7, 16, 40, 63, 64, 65, 100, 256, 257, 1024];
        for seed in seeds {
            let mut ours = ZeroizingChaCha20::from_seed(seed);
            let mut stock = ChaCha20Rng::from_seed(seed);
            for size in sizes {
                let mut got = vec![0u8; size];
                let mut expected = vec![0u8; size];
                ours.fill_bytes(&mut got);
                stock.fill_bytes(&mut expected);
                assert_eq!(got, expected, "seed {seed:?} after {size} bytes");
            }
        }
    }
}
