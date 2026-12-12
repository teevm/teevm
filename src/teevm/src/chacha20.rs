//! fn-dsa 0.4.0 takes `rand_core` 0.6. `rand_chacha` 0.3 is that interface and does not implement
//! `Zeroize`.

use rand_core::{CryptoRng, Error as RngError, RngCore, impls::fill_via_u32_chunks};
use zeroize::{Zeroize, ZeroizeOnDrop};

const CONSTANTS: [u32; 4] = {
    let bytes = *b"expand 32-byte k";
    [
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    ]
};
const BLOCK_WORDS: usize = 16;
const DOUBLE_ROUNDS: usize = 10;

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct ZeroizingChaCha20 {
    state: [u32; BLOCK_WORDS],
    buffer: [u32; BLOCK_WORDS],
    remaining: usize,
}

impl ZeroizingChaCha20 {
    pub(crate) fn from_seed(mut seed: [u8; 32]) -> Self {
        let mut state = [0u32; BLOCK_WORDS];
        state[..4].copy_from_slice(&CONSTANTS);
        for i in 0..8 {
            let mut chunk = [0u8; 4];
            chunk.copy_from_slice(&seed[i * 4..i * 4 + 4]);
            state[4 + i] = u32::from_le_bytes(chunk);
            chunk.zeroize();
        }
        seed.zeroize();
        Self {
            state,
            buffer: [0; BLOCK_WORDS],
            remaining: 0,
        }
    }

    fn refill(&mut self) {
        let mut working = self.state;
        for _ in 0..DOUBLE_ROUNDS {
            column_round(&mut working);
            diagonal_round(&mut working);
        }
        for i in 0..BLOCK_WORDS {
            self.buffer[i] = working[i].wrapping_add(self.state[i]);
        }
        let counter = u64::from(self.state[12]) | (u64::from(self.state[13]) << 32);
        let next = counter.wrapping_add(1);
        self.state[12] = next as u32;
        self.state[13] = (next >> 32) as u32;
        self.remaining = BLOCK_WORDS;
        working.zeroize();
    }
}

impl RngCore for ZeroizingChaCha20 {
    fn next_u32(&mut self) -> u32 {
        if self.remaining == 0 {
            self.refill();
        }
        let word = self.buffer[BLOCK_WORDS - self.remaining];
        self.remaining -= 1;
        word
    }

    fn next_u64(&mut self) -> u64 {
        let low = u64::from(self.next_u32());
        let high = u64::from(self.next_u32());
        (high << 32) | low
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut read = 0;
        while read < dest.len() {
            if self.remaining == 0 {
                self.refill();
            }
            let start = BLOCK_WORDS - self.remaining;
            let (words, filled) = fill_via_u32_chunks(&self.buffer[start..], &mut dest[read..]);
            self.remaining -= words;
            read += filled;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ZeroizingChaCha20 {}

fn quarter(state: &mut [u32; BLOCK_WORDS], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn column_round(state: &mut [u32; BLOCK_WORDS]) {
    quarter(state, 0, 4, 8, 12);
    quarter(state, 1, 5, 9, 13);
    quarter(state, 2, 6, 10, 14);
    quarter(state, 3, 7, 11, 15);
}

fn diagonal_round(state: &mut [u32; BLOCK_WORDS]) {
    quarter(state, 0, 5, 10, 15);
    quarter(state, 1, 6, 11, 12);
    quarter(state, 2, 7, 8, 13);
    quarter(state, 3, 4, 9, 14);
}

#[cfg(test)]
mod tests {
    use rand_chacha_03::{ChaCha20Rng, rand_core::SeedableRng};

    use super::*;

    #[test]
    fn stream_matches_rand_chacha_03() {
        let mut counted = [0u8; 32];
        for (i, byte) in counted.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let seeds = [[0u8; 32], [0x5a; 32], counted, [0xff; 32]];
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

            let mut ours = ZeroizingChaCha20::from_seed(seed);
            let mut stock = ChaCha20Rng::from_seed(seed);
            for _ in 0..68 {
                assert_eq!(ours.next_u32(), stock.next_u32(), "seed {seed:?}");
            }
            let mut ours = ZeroizingChaCha20::from_seed(seed);
            let mut stock = ChaCha20Rng::from_seed(seed);
            for _ in 0..36 {
                assert_eq!(ours.next_u64(), stock.next_u64(), "seed {seed:?}");
            }
        }
    }

    #[test]
    fn zeroize_clears_a_used_rng() {
        let mut rng = ZeroizingChaCha20::from_seed([0x5a; 32]);
        let _drawn = rng.next_u32();
        assert!(
            rng.state.iter().any(|word| *word != 0) || rng.buffer.iter().any(|word| *word != 0),
            "a used ChaCha RNG is not all zeros"
        );
        rng.zeroize();
        assert!(rng.state.iter().all(|word| *word == 0));
        assert!(rng.buffer.iter().all(|word| *word == 0));
        assert_eq!(rng.remaining, 0);
    }
}
