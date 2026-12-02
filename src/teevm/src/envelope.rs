//! Private-input envelope: single-shot HPKE (RFC 9180) base mode with
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305.
//!
//! Wire format: `encapsulated key (32 bytes) || ciphertext`. The HPKE `info` binds the module
//! VK, the nonce, and the caller's principal. A ciphertext opens only in a `run` from that
//! principal for the same pair. The associated data is empty; the binding is entirely in `info`.

use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256,
    rand_core::CryptoRng,
};
use zeroize::Zeroizing;

use crate::store::Vk;

pub type Kem = X25519HkdfSha256;
pub type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
pub type PublicKey = <Kem as hpke::Kem>::PublicKey;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

const ENCAPPED_KEY_LEN: usize = 32;
const INFO_PREFIX: &[u8] = b"teevm/v0/private-input";

/// `b"teevm/v0/private-input" || vk || nonce || u32be(caller.len()) || caller`.
///
/// `vk` and `nonce` are 32 bytes. `caller` is the IC principal's canonical bytes
/// (`Principal::as_slice()`), not its text form, and is the only length-prefixed field.
fn info(vk: &Vk, nonce: &[u8; 32], caller: &[u8]) -> Vec<u8> {
    let caller_len = u32::try_from(caller.len()).expect("a principal fits in a u32");
    let mut out = Vec::with_capacity(INFO_PREFIX.len() + vk.len() + nonce.len() + 4 + caller.len());
    out.extend_from_slice(INFO_PREFIX);
    out.extend_from_slice(vk);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&caller_len.to_be_bytes());
    out.extend_from_slice(caller);
    out
}

pub fn encode_public_key(key: &PublicKey) -> Vec<u8> {
    key.to_bytes().to_vec()
}

/// Client side: seals `plaintext` to the `encryption_key` that `prepare` returned for
/// (`vk`, `nonce`). `caller` must be the principal that will call `run`.
///
/// That principal is the immediate caller of `run`. A shared proxy or wallet canister is that
/// caller for every user behind it, so those users can submit each other's ciphertexts. Seal to
/// the principal that actually calls `run`, not to the user who only asked the proxy to call.
pub fn seal<R: CryptoRng>(
    encryption_key: &[u8],
    vk: &Vk,
    nonce: &[u8; 32],
    caller: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, hpke::HpkeError> {
    let public_key = PublicKey::from_bytes(encryption_key)?;
    let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        &public_key,
        &info(vk, nonce, caller),
        plaintext,
        &[],
        rng,
    )?;
    Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
}

pub(crate) fn open(
    private_key: &PrivateKey,
    vk: &Vk,
    nonce: &[u8; 32],
    caller: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let (encapped, ciphertext) = sealed.split_at_checked(ENCAPPED_KEY_LEN)?;
    let encapped = EncappedKey::from_bytes(encapped).ok()?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        private_key,
        &encapped,
        &info(vk, nonce, caller),
        ciphertext,
        &[],
    )
    .ok()
    .map(Zeroizing::new)
}
