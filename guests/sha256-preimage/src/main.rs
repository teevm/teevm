//! Example teeVM guest: proves knowledge of a SHA-256 preimage.
//!
//! Reads the private input from stdin and writes its SHA-256 digest to stdout. Running it with
//! the expected digest as public input commits "I know an input that hashes to this" without
//! revealing the input.

use std::io::{Read, Write};

use sha2::{Digest, Sha256};

fn main() {
    let mut preimage = Vec::new();
    std::io::stdin().read_to_end(&mut preimage).expect("read private input");
    std::io::stdout()
        .write_all(&Sha256::digest(&preimage))
        .expect("write commitment");
}
