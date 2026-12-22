use std::cell::RefCell;

use ic_cdk_management_canister::{VetKDCurve, VetKDKeyId, VetKDPublicKeyArgs, vetkd_public_key};
use ic_vetkeys::VetKey;
use serde_bytes::ByteBuf;
use teevm_hedge::falcon::{self, KeyPair};
use zeroize::Zeroizing;

use crate::derive::{BLAKE3_HEDGE_DOMAIN, FnDsaDerivation, VETKD_HKDF_DOMAIN};
use crate::{Digest, Fail, SignError, SignResult, VETKD_KEY_NAME};

const SIGNING_AUX_DOMAIN: &str = "teevm/signer/v0/signing-aux";
const SIGNING_SEED_PREFIX: &str = "teevm/signer/v0";

thread_local! {
    static VETKD_PUBLIC: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

fn signing_nonce(tape: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(SIGNING_AUX_DOMAIN);
    hasher.update(tape);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn hedge_seed(seed: &[u8; 32], hedge: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    teevm_hedge::kdf(BLAKE3_HEDGE_DOMAIN, seed, hedge)
}

fn keypair_from_parts(vetkey_seed: &[u8; 32], hedge: &[u8; 32]) -> KeyPair {
    let hedged = hedge_seed(vetkey_seed, hedge);
    falcon::keygen(&hedged)
}

fn keypair_from_vetkey(vetkey: VetKey, hedge: &[u8; 32]) -> KeyPair {
    let seed = teevm_hedge::symmetric_key(&vetkey, VETKD_HKDF_DOMAIN);
    drop(vetkey);
    keypair_from_parts(&seed, hedge)
}

fn key_id() -> VetKDKeyId {
    VetKDKeyId {
        curve: VetKDCurve::Bls12_381_G2,
        name: VETKD_KEY_NAME.to_string(),
    }
}

async fn verification_key(context: &[u8]) -> Result<Vec<u8>, SignError> {
    let cached = VETKD_PUBLIC.with(|slot| slot.borrow().clone());
    if let Some(key) = cached {
        return Ok(key);
    }
    let derived = vetkd_public_key(&VetKDPublicKeyArgs {
        canister_id: None,
        context: context.to_vec(),
        key_id: key_id(),
    })
    .await
    .map_err(|err| SignError::Call(err.to_string()))?;
    VETKD_PUBLIC.with(|slot| *slot.borrow_mut() = Some(derived.public_key.clone()));
    Ok(derived.public_key)
}

async fn open(derived: FnDsaDerivation) -> Result<(KeyPair, Zeroizing<[u8; 32]>), SignError> {
    let verification_key = verification_key(derived.context).await?;
    let tape = teevm_hedge::raw_rand_32().await.map_err(SignError::Call)?;
    let nonce = signing_nonce(&tape);
    let vetkey = teevm_hedge::fetch_vetkey(
        teevm_hedge::VetKdQuery {
            key_name: VETKD_KEY_NAME,
            context: derived.context,
            input: &derived.input,
        },
        tape,
        &verification_key,
    )
    .await
    .map_err(SignError::Call)?;
    let hedge = crate::hedge::load().ok_or(SignError::from(Fail::NotReady))?;
    let pair = keypair_from_vetkey(vetkey, hedge.as_bytes());
    Ok((pair, nonce))
}

pub async fn public_key(derived: FnDsaDerivation) -> Result<ByteBuf, SignError> {
    let (pair, _nonce) = open(derived).await?;
    let KeyPair { public_key, secret_key } = pair;
    drop(secret_key);
    Ok(ByteBuf::from(public_key))
}

pub async fn sign(derived: FnDsaDerivation, digest: &Digest) -> Result<SignResult, SignError> {
    let (pair, nonce) = open(derived).await?;
    let signature = falcon::sign(SIGNING_SEED_PREFIX, &pair.secret_key, &[], digest.as_bytes(), &nonce);
    let KeyPair { public_key, secret_key } = pair;
    drop(secret_key);
    Ok(SignResult {
        public_key: ByteBuf::from(public_key),
        signature: ByteBuf::from(signature.map_err(|err| SignError::Call(err.to_string()))?),
    })
}

#[cfg(test)]
mod tests {
    use fn_dsa_vrfy::{
        DOMAIN_NONE as VRFY_DOMAIN_NONE, DomainContext, HASH_ID_RAW as VRFY_HASH_ID_RAW, VerifyingKey as _,
        VerifyingKey1024 as VrfyKey1024,
    };

    use super::*;

    const VETKEY_SEED: [u8; 32] = [0x11; 32];
    const HEDGE: [u8; 32] = [0x22; 32];
    const NONCE: [u8; 32] = [0x33; 32];

    #[test]
    fn hedged_signature_verifies_and_tracks_seed_s_message_and_nonce() {
        let digest = [0x42; 32];
        let (public_key, signature) = sign_parts(&VETKEY_SEED, &HEDGE, &digest, &NONCE);
        let again = sign_parts(&VETKEY_SEED, &HEDGE, &digest, &NONCE);
        assert_eq!(public_key, again.0);
        assert_eq!(signature, again.1);
        assert_eq!(public_key.len(), falcon::PUBLIC_KEY_LEN);
        assert_eq!(signature.len(), falcon::SIGNATURE_LEN);

        let other_seed = sign_parts(&[0x12; 32], &HEDGE, &digest, &NONCE);
        assert_ne!(public_key, other_seed.0);
        assert_ne!(signature, other_seed.1);
        let other_hedge = sign_parts(&VETKEY_SEED, &[0x23; 32], &digest, &NONCE);
        assert_ne!(public_key, other_hedge.0);
        assert_ne!(signature, other_hedge.1);
        let other_digest = sign_parts(&VETKEY_SEED, &HEDGE, &[0x43; 32], &NONCE);
        assert_eq!(public_key, other_digest.0);
        assert_ne!(signature, other_digest.1);
        let other_nonce = sign_parts(&VETKEY_SEED, &HEDGE, &digest, &[0x34; 32]);
        assert_eq!(public_key, other_nonce.0);
        assert_ne!(signature, other_nonce.1);

        let key = VrfyKey1024::decode(&public_key).expect("verifying key");
        assert!(key.verify(&signature, &VRFY_DOMAIN_NONE, &VRFY_HASH_ID_RAW, &digest));
        assert!(key.verify(&other_digest.1, &VRFY_DOMAIN_NONE, &VRFY_HASH_ID_RAW, &[0x43; 32]));
        assert!(!key.verify(
            &signature,
            &DomainContext(b"teevm/v0/public-keys"),
            &VRFY_HASH_ID_RAW,
            &digest
        ));
        assert!(!key.verify(&signature, &VRFY_DOMAIN_NONE, &VRFY_HASH_ID_RAW, &[0x43; 32]));
    }

    #[test]
    fn derived_public_key_matches_bytes_pinned_before_the_refactor() {
        let hedged = hedge_seed(&VETKEY_SEED, &HEDGE);
        assert_eq!(
            hex::encode(hedged.as_slice()),
            "891563416fa179e562d5ca6eb4460e3bc81a54585ccc34c9f346fdab46030dde"
        );
        let pair = keypair_from_parts(&VETKEY_SEED, &HEDGE);
        assert_eq!(pair.public_key.len(), falcon::PUBLIC_KEY_LEN);
        assert_eq!(
            hex::encode(&pair.public_key),
            "0a2860d6c21df9707358f291abb15a4bce8852872c010d1608973addbdd1161efb74354bdda8ee9b297c5fdcd8dff5878a821ca4da224eb93d3fac88e6d9b882c21386f88b8124062aa801e2ec08d64f8728c890184aab666136347c2868c590138967c95ca685b02e3b1ca16830d76d391809d9e401514e2a678d08e22083d00cdc79f35db00d8fa25405568214a02fc524855f220a2f0513925f4897c695fb825d0011c6786d1d603ca5963bab5a985ae037b1ec0865691bff0096b2707d4ea11b57dd4cb61e80e9c47560dbdb7b78e5b6687696ce4819f8291718ca588ca48f4a156c8424fa4a9c93fcd8d4fa819ae40004f7e993ba9eba0280c18b4cc249b829716b6d04176031fd84d5991148643608a21610e1ecf4687c5b218974fd290d8a30aa0a6d557a4ef30073ca17f85e48d05efa795485d8a7806a37c9ac26f3fcd6bab18c0884873506ea42ae022dba8d182630bb713838b50836e2eb1222640ee40248d833724392d7462206b2c16b69a88d8ca36c94a863faaa02e1db54c83025ae8bfa75bf16a7ca48aed4870013eb4e86fbd4124a8786c874cfcc06385b1cf7a7893ab80ed29b21784873d3b411155854d8ccfbd106159a5ed746f53908493e05008a285926b7966b36e3f99b1f91b56703d254daa6d756958246c7a1ed026a7d4704ea7fca77fcba6885c297d08a4e33df53b2515419206d63db5d7613ce0a6c7ab8a915cb2d736277d92cf0d9a4e4fcda11280ebf25c1a11c17e271fb095d9ca1a2b855f44cb8ee448b68013a07fb8b46177f7c209ed525e7efd219ca6afb394701bfb661d52826666b07ed0bc5452da76609baa8500c64d9680d13fd4ea2dea47b996854aa25d4c13af1ec24f0179a69b3f09dc3d2782392ae6607ca7482d2c6bc56abcdd8fa0e9c93224c657d184c5c073b63173c894c0935ab5ebe9c4a69ed49abae033746013ba5f817582ed480091625146398089f7d12ff26f5b543c56bd2000683a2ca2ae42226b8347e30a1cecee4f87254bade3d42498a6101e05a51abfc67ba034032432968820f8a38e8bc730059d877016a80ba674f9ba336196ba250520b499310916f1241a4391181ba18bafea2acd4f984e5920ed72f6000f0ea085fcc1319932e2a5e214ae4e66a9b44eda473490dafcbee88563cdd2ef9c8ca4ab1e49216a6f6a25eee8e8213d9069050aef1c7721987711c94eee9480f3a882bce8ce8f80483d181a74691916d6e0f9bb219e04078e6baf5f4d28c3946df37256ea1f44c01c4befd2f76883da53aae95968b7eb81bbd37f482f1eb8600294fc69b92fdd41f590d9dbaa71862d01165e64ef402b354fbb670d55ce21b67e100f624c5188587b58c4c311fe038c39598422d9b5452d54f8a5d629bfe1c657f05ff19119e6bcbcf290774ed6f6e201a4a6fbd2ab4948ce387b09b27464aa5559d3535d1d8d6a64d9a9e1a5a7b7311800a1bf2a6ef682f7b0bb41b33b16bd32dd89b40503cfcd3edb8586271162457246a5ebdfe0d48d684864202cf5eb5227a30791c5a262e284737dc317bcb195c7b9bb5bb7dcdbeefcba1e5b9369b18401145e2e43fbecad869790114054d1c5a17e2a416c57c51c00e53065412092176756226b807f5c59b446717f90738ab3dd25520975c45982436c8975e1e70537f4751dd48cfd28fa6533d610800afb42a5a118c8b445817c9007b98e787a6ce61e2a31ab3ea0da4dae2d9097e52708c4e6989aab63699501981945138d2e015529c626c980614da92a865108b41e8ae1cb1f952d996ed6689c6656014ef2a6ce1a61d41a0d17a51dde235299572311aa5571e3d217e8f4594edc49a94e147115f262f76023d46e6f95002c1dc2b6f456f8b1edc18f00d5a57a317278948300fefbee943c968264ef362c44c2ec485fcba08e0595ba1b6a74f591a915d7eb1a0557b991327da2e29a75b459e678e761a75a2bbe08ec580b8258aaa7e2160d416f62335c8541b14a0a8ad10ad680ec633bb1e9848a41d61b61a4fafd28171107120f7e67bd898de2f7a8143879f1531c0aaaf821c4a27182154b6586d1fbf460f367cd969c5dbb87b047896e72c967539319acb9142875e06aebf9f0225b0b273bf5e9374dff42083ebf587cffa2ad9c8f2e876c28775d7efc96c99a5dea39712d1e56cd70026953bca4c1d9223fa7421b2c117bb69718e45e5e72494a1989d6de03f05d28e2ad554235a44ae3b87c563957af4160f085f6346414366048b31e8359389a204d031823cde846c75ac2eaa0966e771999aafe3214a77a0699ffb8b4548106224d7cd58bb9c503500e9c07535227e5aca3c46e7c886b7a8f8e8e185104081535adc3260595f4fa627c812284d5c294ba83e74156032aeb07054ec23e834603fda4723c9d724840e909002fb919cb7e4f31062303364c84ba5a4745304153ea3c2ca82afa5738bdd8986909ceaf394095d7983eb61720915be93cad763221269186bb047a1512a6c4a3a50e43425840f5b3fe65d2327bf5b49c679"
        );
    }

    #[test]
    fn signing_nonce_is_not_the_tape() {
        let tape = [0x58; 32];
        let nonce = signing_nonce(&tape);
        assert_ne!(*nonce, tape);
        assert_eq!(*signing_nonce(&tape), *nonce);
        assert_ne!(*signing_nonce(&[0x59; 32]), *nonce);
    }

    fn sign_parts(vetkey_seed: &[u8; 32], hedge: &[u8; 32], digest: &[u8; 32], nonce: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let pair = keypair_from_parts(vetkey_seed, hedge);
        let signature = falcon::sign(SIGNING_SEED_PREFIX, &pair.secret_key, &[], digest, nonce).unwrap();
        let KeyPair { public_key, secret_key } = pair;
        drop(secret_key);
        (public_key, signature)
    }
}
