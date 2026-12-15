use ic_vetkeys::VetKey;

pub const DECRYPTION_KEY_CONTEXT: &[u8] = b"teevm:decryption-key";
pub const DECRYPTION_KEY_INPUT: &[u8] = b"v0";
pub const SIGNING_KEY_CONTEXT: &[u8] = b"teevm:signing-key";

pub async fn derive_vetkey(key_name: &str, context: &[u8], input: &[u8]) -> Result<VetKey, String> {
    let public_key = teevm_hedge::verification_key(key_name, context).await?;
    let seed = teevm_hedge::raw_rand_32().await?;
    teevm_hedge::fetch_vetkey(
        teevm_hedge::VetKdQuery {
            key_name,
            context,
            input,
        },
        seed,
        &public_key,
    )
    .await
}
