use ic_cdk_management_canister::{
    VetKDCurve, VetKDDeriveKeyArgs, VetKDKeyId, VetKDPublicKeyArgs, raw_rand, vetkd_derive_key, vetkd_public_key,
};
use ic_vetkeys::{DerivedPublicKey, EncryptedVetKey, TransportSecretKey, VetKey};
use zeroize::Zeroizing;

pub struct VetKdQuery<'a> {
    pub key_name: &'a str,
    pub context: &'a [u8],
    pub input: &'a [u8],
}

pub async fn raw_rand_32() -> Result<Zeroizing<[u8; 32]>, String> {
    let bytes = Zeroizing::new(raw_rand().await.map_err(|error| format!("raw_rand: {error}"))?);
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("raw_rand returned {} bytes", bytes.len()))?;
    Ok(Zeroizing::new(array))
}

pub fn symmetric_key(vetkey: &VetKey, domain: &str) -> Zeroizing<[u8; 32]> {
    let bytes = Zeroizing::new(vetkey.derive_symmetric_key(domain, 32));
    Zeroizing::new(bytes.as_slice().try_into().expect("requested 32 bytes"))
}

pub async fn verification_key(key_name: &str, context: &[u8]) -> Result<Vec<u8>, String> {
    let key_id = VetKDKeyId {
        curve: VetKDCurve::Bls12_381_G2,
        name: key_name.to_string(),
    };
    Ok(vetkd_public_key(&VetKDPublicKeyArgs {
        canister_id: None,
        context: context.to_vec(),
        key_id,
    })
    .await
    .map_err(|error| format!("vetkd_public_key: {error}"))?
    .public_key)
}

pub async fn fetch_vetkey(
    query: VetKdQuery<'_>,
    transport_seed: Zeroizing<[u8; 32]>,
    public_key: &[u8],
) -> Result<VetKey, String> {
    let transport = TransportSecretKey::from_seed(transport_seed.to_vec())?;
    drop(transport_seed);
    let encrypted = vetkd_derive_key(&VetKDDeriveKeyArgs {
        input: query.input.to_vec(),
        context: query.context.to_vec(),
        transport_public_key: transport.public_key(),
        key_id: VetKDKeyId {
            curve: VetKDCurve::Bls12_381_G2,
            name: query.key_name.to_string(),
        },
    })
    .await
    .map_err(|error| format!("vetkd_derive_key: {error}"))?;
    let derived = DerivedPublicKey::deserialize(public_key).map_err(|error| format!("vetKD public key: {error:?}"))?;
    let vetkey = EncryptedVetKey::deserialize(&encrypted.encrypted_key)?.decrypt_and_verify(
        &transport,
        &derived,
        query.input,
    )?;
    drop(transport);
    Ok(vetkey)
}
