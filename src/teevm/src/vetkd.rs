//! The vetKD boundary: fetches vetKeys from the management canister and decrypts them in the
//! canister with a transport key drawn from `raw_rand`.

use ic_cdk_management_canister::{
    VetKDCurve, VetKDDeriveKeyArgs, VetKDKeyId, VetKDPublicKeyArgs, raw_rand, vetkd_derive_key, vetkd_public_key,
};
use ic_vetkeys::{DerivedPublicKey, EncryptedVetKey, TransportSecretKey, VetKey};

pub const DECRYPTION_KEY_CONTEXT: &[u8] = b"teevm:decryption-key";
pub const DECRYPTION_KEY_INPUT: &[u8] = b"v0";
pub const SIGNING_KEY_CONTEXT: &[u8] = b"teevm:signing-key";
pub const ATTESTATION_KEY_CONTEXT: &[u8] = b"teevm:attestation-key";
pub const ATTESTATION_KEY_INPUT: &[u8] = b"v0";

pub async fn derive_vetkey(key_name: &str, context: &[u8], input: &[u8]) -> Result<VetKey, String> {
    let key_id = VetKDKeyId {
        curve: VetKDCurve::Bls12_381_G2,
        name: key_name.to_string(),
    };

    let seed = raw_rand().await.map_err(|e| format!("raw_rand: {e}"))?;
    let transport_key = TransportSecretKey::from_seed(seed)?;

    let public_key = vetkd_public_key(&VetKDPublicKeyArgs {
        canister_id: None,
        context: context.to_vec(),
        key_id: key_id.clone(),
    })
    .await
    .map_err(|e| format!("vetkd_public_key: {e}"))?;

    let encrypted = vetkd_derive_key(&VetKDDeriveKeyArgs {
        input: input.to_vec(),
        context: context.to_vec(),
        transport_public_key: transport_key.public_key(),
        key_id,
    })
    .await
    .map_err(|e| format!("vetkd_derive_key: {e}"))?;

    let public_key =
        DerivedPublicKey::deserialize(&public_key.public_key).map_err(|e| format!("vetKD public key: {e:?}"))?;
    EncryptedVetKey::deserialize(&encrypted.encrypted_key)?.decrypt_and_verify(&transport_key, &public_key, input)
}
