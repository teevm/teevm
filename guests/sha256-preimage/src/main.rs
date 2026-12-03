//! Example teeVM guest: writes the SHA-256 digest of stdin to stdout.
//!
//! A BIP-340, Ed25519, or Falcon-1024 signature is a standalone attestation that the guest
//! emitted that digest, and therefore that it knew a preimage. An ECDSA signature does not
//! prove the guest emitted those bytes or knew a preimage. A raw ECDSA prehash is existentially
//! forgeable from the public key alone: for the all-zero 32-byte digest, `r = x(Q) mod n` and
//! `s = r` (then low-S) verifies without the private key and without running the guest. An
//! ECDSA verifier has to compute the expected 32-byte sighash from the transaction and check
//! the signature against that sighash.
//!
//! # Security warning: never lock coins to this guest's keys
//!
//! This module is a universal Bitcoin signer for its own keys. Any caller can supply
//! `SHA-256(BIP-143 preimage)` on stdin to obtain a BIP-143 double-SHA-256 sighash, or
//! `SHA-256("TapSighash") || SHA-256("TapSighash") || 0x00 || SigMsg` to obtain a BIP-341/342
//! Taproot sighash, and receive a valid signature under this module's keys. Never send or lock
//! coins to its derived public keys.

use std::io::{Read, Write};

use sha2::{Digest, Sha256};

fn main() {
    let mut preimage = Vec::new();
    std::io::stdin().read_to_end(&mut preimage).expect("read private input");
    std::io::stdout()
        .write_all(&Sha256::digest(&preimage))
        .expect("write commitment");
}
