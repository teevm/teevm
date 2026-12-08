//! Example teeVM guest: writes the SHA-256 digest of stdin to stdout.
//!
//! A BIP-340, Ed25519, or `fn-dsa-1024-v0-4-0` signature is a standalone attestation that the guest
//! emitted that digest, and therefore that it knew a preimage. An ECDSA signature binds that
//! digest only when the verifier fixes the digest independently of, and before, whoever supplies
//! the signature, except for 32 zero bytes, which can be signed from the public key alone
//! (`r = x(Q) mod n` and `s = r`, then low-S). It is forgeable if the digest comes with the
//! signature, because whoever supplies the signature can invent both the digest and the signature
//! (`R = aG + bQ`, `r = x(R) mod n`, `s = r / b mod n`, `z = a * s mod n`).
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
