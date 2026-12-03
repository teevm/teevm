//! Example teeVM guest: proves knowledge of a SHA-256 preimage.
//!
//! Reads the private input from stdin and writes its 32-byte SHA-256 digest to stdout. Sign with
//! `Schnorr_Secp256k1`, `Ed25519`, or `Falcon_1024` for a standalone preimage proof; raw-prehash
//! `Ecdsa_Secp256k1` is existentially forgeable for prover-chosen 32-byte values (such as all
//! zeros) unless the verifier independently hashes a structured payload (e.g. a Bitcoin sighash).

use std::io::{Read, Write};

use sha2::{Digest, Sha256};

fn main() {
    let mut preimage = Vec::new();
    std::io::stdin().read_to_end(&mut preimage).expect("read private input");
    std::io::stdout()
        .write_all(&Sha256::digest(&preimage))
        .expect("write commitment");
}
