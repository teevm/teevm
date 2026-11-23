//! Private-input envelope: single-shot HPKE (RFC 9180) base mode with
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305.
//!
//! Wire format: `encapsulated key (32 bytes) || ciphertext`. The HPKE `info` binds the module
//! VK and the nonce, so a ciphertext only opens in a `run` for the same pair.

use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
    rand_core::{CryptoRng, RngCore},
};
use zeroize::Zeroizing;

use crate::store::Vk;

pub type Kem = X25519HkdfSha256;
pub type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
pub type PublicKey = <Kem as hpke::Kem>::PublicKey;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

const ENCAPPED_KEY_LEN: usize = 32;
const INFO_PREFIX: &[u8] = b"teevm/v0/private-input";

fn info(vk: &Vk, nonce: &[u8; 32]) -> Vec<u8> {
    [INFO_PREFIX, vk, nonce].concat()
}

pub fn encode_public_key(key: &PublicKey) -> Vec<u8> {
    key.to_bytes().to_vec()
}

/// Client side: seals `plaintext` to the `encryption_key` that `prepare` returned for
/// (`vk`, `nonce`).
pub fn seal<R: CryptoRng + RngCore>(
    encryption_key: &[u8],
    vk: &Vk,
    nonce: &[u8; 32],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, hpke::HpkeError> {
    let public_key = PublicKey::from_bytes(encryption_key)?;
    let (encapped, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem, R>(
        &OpModeS::Base,
        &public_key,
        &info(vk, nonce),
        plaintext,
        &[],
        rng,
    )?;
    Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
}

pub(crate) fn open(private_key: &PrivateKey, vk: &Vk, nonce: &[u8; 32], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (encapped, ciphertext) = sealed.split_at_checked(ENCAPPED_KEY_LEN)?;
    let encapped = EncappedKey::from_bytes(encapped).ok()?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        private_key,
        &encapped,
        &info(vk, nonce),
        ciphertext,
        &[],
    )
    .ok()
    .map(Zeroizing::new)
}
