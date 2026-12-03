//! Example teeVM guest: proves knowledge of a SHA-256 preimage.
//!
//! Reads the private input from stdin and writes its 32-byte SHA-256 digest to stdout. The
//! signature over that digest proves knowledge of a preimage without revealing it.

use std::io::{Read, Write};

use sha2::{Digest, Sha256};

fn main() {
    let mut preimage = Vec::new();
    std::io::stdin().read_to_end(&mut preimage).expect("read private input");
    std::io::stdout()
        .write_all(&Sha256::digest(&preimage))
        .expect("write commitment");
}
