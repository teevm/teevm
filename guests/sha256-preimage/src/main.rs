//! Example teeVM guest: proves knowledge of a SHA-256 preimage.
//!
//! Reads the private input from stdin and writes its 32-byte SHA-256 digest to stdout. Request
//! `Schnorr_Secp256k1`, `Ed25519`, or `Falcon_1024` for a standalone preimage proof; raw-prehash
//! `Ecdsa_Secp256k1` only attests to a digest the verifier independently computes from data it
//! holds (such as a Bitcoin BIP-143 sighash or an EVM Keccak-256 / EIP-712 digest), never to
//! `committed` taken as given.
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
