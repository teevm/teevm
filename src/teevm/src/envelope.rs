//! Private-input envelope: single-shot HPKE (RFC 9180) base mode with
//! MLKEM1024-P384 (KEM id `0x0051`), HKDF-SHA256, and ChaCha20-Poly1305.
//!
//! Wire format: `encapsulated key (1665 bytes: ML-KEM-1024 ciphertext 1568 bytes || P-384
//! uncompressed SEC1 point 97 bytes) || ciphertext`. The HPKE `info` binds the module VK, the
//! nonce, and the caller's principal. A ciphertext opens only in a `run` from that principal for
//! the same pair. The associated data is empty; the binding is entirely in `info`.

use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::MlKem1024P384,
    rand_core::CryptoRng,
};
use zeroize::Zeroizing;

use crate::store::Vk;

pub type Kem = MlKem1024P384;
pub type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
pub type PublicKey = <Kem as hpke::Kem>::PublicKey;
pub(crate) type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

pub(crate) const ENCAPPED_KEY_LEN: usize = 1665;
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

#[cfg(test)]
mod tests {
    use hpke::{Deserializable, HpkeError, Kem as _, Serializable};
    use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};
    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    use super::*;

    const MLKEM1024_CT_LEN: usize = 1568;

    #[derive(Deserialize)]
    struct HybridVectors {
        mlkem1024_p384: Vec<HybridVector>,
    }

    #[derive(Deserialize)]
    struct HybridVector {
        encapsulation_key: String,
        decapsulation_key: String,
        ciphertext: String,
        shared_secret: String,
    }

    #[test]
    fn concrete_hybrid_kems_kat_vectors_match() {
        let vectors: HybridVectors =
            serde_json::from_str(include_str!("../test-vectors/hybrid-defafa2.json")).expect("valid vector JSON");
        assert_eq!(vectors.mlkem1024_p384.len(), 10);

        let v0_ek = hex::decode(&vectors.mlkem1024_p384[0].encapsulation_key).unwrap();
        assert_eq!(
            hex::encode(&v0_ek[..32]),
            "a10bc8b554cd51980cdbbccc3041420fd320fe8b74c7a84278c63c17070dc231"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&v0_ek)),
            "9275d0f9dfe19bd24a15364a9e010baf1ec4b78211c03263c3d6a94025de98f8"
        );

        for (i, tv) in vectors.mlkem1024_p384.iter().enumerate() {
            let dk_bytes = hex::decode(&tv.decapsulation_key).unwrap();
            let ek_bytes = hex::decode(&tv.encapsulation_key).unwrap();
            let ct_bytes = hex::decode(&tv.ciphertext).unwrap();
            let ss_bytes = hex::decode(&tv.shared_secret).unwrap();

            assert_eq!(dk_bytes.len(), 32, "vector {i} dk len");
            assert_eq!(ek_bytes.len(), ENCAPPED_KEY_LEN, "vector {i} ek len");
            assert_eq!(ct_bytes.len(), ENCAPPED_KEY_LEN, "vector {i} ct len");

            let sk = PrivateKey::from_bytes(&dk_bytes).unwrap();
            let pk = Kem::sk_to_pk(&sk);
            assert_eq!(pk.to_bytes().as_slice(), ek_bytes.as_slice(), "vector {i} ek");

            let enc = EncappedKey::from_bytes(&ct_bytes).unwrap();
            let ss = Kem::decap(&sk, None, &enc).unwrap();
            assert_eq!(ss.0.as_slice(), ss_bytes.as_slice(), "vector {i} ss");
        }
    }

    #[test]
    fn hpke_pq_05_a6_key_values_match() {
        // draft-ietf-hpke-pq-05 Appendix A.6 (ikmR 14c036a5...7df1 -> skRm 0ba4a1ff...9b37).
        // A.6 uses HKDF-SHA384 + AES-256-GCM, so only the KEM key values are pinned here.
        let sk_rm = hex::decode("0ba4a1ff718a4444da0016d59f449e28d8abdeac107ee105e5ac0dc1e8219b37").unwrap();
        let sk = PrivateKey::from_bytes(&sk_rm).unwrap();
        let pk_bytes = encode_public_key(&Kem::sk_to_pk(&sk));
        assert_eq!(pk_bytes.len(), 1665);
        assert_eq!(
            hex::encode(&pk_bytes[..32]),
            "dd5407b4430e39f3416a6bc8e7d43b2a72c4f7480b1fd19e0c552af07b8f5bba"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&pk_bytes)),
            "2fa438cda8bdfa993e8286a31a3c7d90766dacd114131cd5dfecf466eab936e3"
        );

        assert!(matches!(
            PrivateKey::from_bytes(&sk_rm[..31]),
            Err(HpkeError::IncorrectInputLength(32, 31))
        ));
        let mut sk_long = sk_rm;
        sk_long.push(0);
        assert!(matches!(
            PrivateKey::from_bytes(&sk_long),
            Err(HpkeError::IncorrectInputLength(32, 33))
        ));
    }

    #[test]
    fn off_curve_p384_enc_parses_then_fails_at_decap() {
        let sk = PrivateKey::from_bytes(&[7u8; 32]).unwrap();
        let pk = encode_public_key(&Kem::sk_to_pk(&sk));
        let mut rng = ChaCha20Rng::from_seed([8u8; 32]);
        let (vk, nonce, caller) = ([2u8; 32], [3u8; 32], [0x02u8, 0xab]);
        let mut sealed = seal(&pk, &vk, &nonce, &caller, b"secret", &mut rng).unwrap();

        // Flip LSB of Y in the uncompressed P-384 point at the end of `enc`.
        assert_eq!(sealed[MLKEM1024_CT_LEN], 0x04);
        sealed[ENCAPPED_KEY_LEN - 1] ^= 1;

        let enc = EncappedKey::from_bytes(&sealed[..ENCAPPED_KEY_LEN]).expect("SEC1 syntax is still valid");
        assert!(matches!(Kem::decap(&sk, None, &enc), Err(HpkeError::DecapError)));
        assert!(open(&sk, &vk, &nonce, &caller, &sealed).is_none());
    }
}
