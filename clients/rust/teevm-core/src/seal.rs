use candid::Principal;
use hpke::{
    Deserializable, OpModeS, Serializable as _, aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::MlKem1024P384,
    rand_core::CryptoRng,
};

use crate::error::SealError;
use crate::ids::{Nonce, Vk};
use crate::signature::PRIVATE_INPUT_INFO;

/// Length in bytes of the MLKEM1024-P384 HPKE public key from `prepare`.
pub const ENCRYPTION_KEY_LEN: usize = 1665;

type Kem = MlKem1024P384;

/// Seals `plaintext` to the `encryption_key` from `prepare` for `(vk, nonce)`.
///
/// `caller` must be the principal that calls `run`. A proxy canister is that caller for every
/// user behind it.
///
/// `encryption_key` must be 1665 bytes. HPKE `info` is
/// [`PRIVATE_INPUT_INFO`] `|| vk || nonce || u32be(caller.len()) || caller`.
/// The result is the encapsulated key followed by the ciphertext.
///
/// Returns [`SealError::EncryptionKey`] when the key length or decode fails.
/// Returns [`SealError::Failed`] when HPKE seal fails.
pub fn seal<R: CryptoRng>(
    encryption_key: &[u8],
    vk: &Vk,
    nonce: &Nonce,
    caller: &Principal,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, SealError> {
    if encryption_key.len() != ENCRYPTION_KEY_LEN {
        return Err(SealError::EncryptionKey);
    }
    let public_key = <Kem as hpke::Kem>::PublicKey::from_bytes(encryption_key).map_err(|_| SealError::EncryptionKey)?;
    let Some(info) = info(vk, nonce, caller.as_slice()) else {
        return Err(SealError::Failed);
    };
    let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        &public_key,
        &info,
        plaintext,
        &[],
        rng,
    )
    .map_err(|_| SealError::Failed)?;
    Ok([encapped.to_bytes().as_slice(), ciphertext.as_slice()].concat())
}

fn info(vk: &Vk, nonce: &Nonce, caller: &[u8]) -> Option<Vec<u8>> {
    let caller_len = u32::try_from(caller.len()).ok()?;
    let mut out = Vec::with_capacity(PRIVATE_INPUT_INFO.len() + 32 + 32 + 4 + caller.len());
    out.extend_from_slice(PRIVATE_INPUT_INFO);
    out.extend_from_slice(vk.as_bytes());
    out.extend_from_slice(nonce.as_bytes());
    out.extend_from_slice(&caller_len.to_be_bytes());
    out.extend_from_slice(caller);
    Some(out)
}
