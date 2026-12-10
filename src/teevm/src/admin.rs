use candid::{CandidType, Deserialize};
use fn_dsa::{FN_DSA_LOGN_1024, VerifyingKey as _, VerifyingKey1024, vrfy_key_size};
use serde::Serialize;
use serde_bytes::ByteBuf;

pub const FN_DSA_1024_V040_VERIFYING_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_1024);
const _: () = assert!(FN_DSA_1024_V040_VERIFYING_KEY_LEN == 1793);

pub const MAX_ADMIN_KEYS: usize = 16;

pub const ADMIN_KEY_TAG_FN_DSA_1024_V040: u8 = 0x00;

pub const NEXT_ADMIN_ABSENT: u8 = 0x00;
pub const NEXT_ADMIN_PRESENT: u8 = 0x01;

pub const VK_UPDATABLE_CONTEXT: &str = "teevm/v0/vk/updatable";
pub const ADMIN_POLICY_CONTEXT: &str = "teevm/v0/admin-policy";

#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub enum AdminKey {
    FnDsa1024V040(ByteBuf),
}

impl AdminKey {
    pub fn verifying_key(&self) -> Result<&[u8], String> {
        match self {
            Self::FnDsa1024V040(bytes) => {
                if bytes.len() != FN_DSA_1024_V040_VERIFYING_KEY_LEN {
                    return Err(format!(
                        "fn-dsa-1024-v0-4-0 admin key must be {FN_DSA_1024_V040_VERIFYING_KEY_LEN} bytes, got {}",
                        bytes.len()
                    ));
                }
                if VerifyingKey1024::decode(bytes.as_slice()).is_none() {
                    return Err("fn-dsa-1024-v0-4-0 admin key does not decode".to_string());
                }
                Ok(bytes.as_slice())
            }
        }
    }
}

/// k-of-n admin. `keys` order is the signer index order and is part of the encoding.
#[derive(CandidType, Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct AdminPolicy {
    pub threshold: u8,
    pub keys: Vec<AdminKey>,
}

/// One approval of a deploy or update. `signer` indexes [`AdminPolicy::keys`].
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AdminSignature {
    pub signer: u8,
    pub signature: ByteBuf,
}

pub fn validate_admin_policy(policy: &AdminPolicy) -> Result<(), String> {
    if policy.keys.is_empty() {
        return Err("admin policy needs at least one key".to_string());
    }
    if policy.keys.len() > MAX_ADMIN_KEYS {
        return Err(format!(
            "admin policy accepts at most {MAX_ADMIN_KEYS} keys, got {}",
            policy.keys.len()
        ));
    }
    for key in &policy.keys {
        key.verifying_key()?;
    }
    for (index, key) in policy.keys.iter().enumerate() {
        let bytes = key.verifying_key()?;
        if policy.keys[..index]
            .iter()
            .any(|earlier| earlier.verifying_key().ok() == Some(bytes))
        {
            return Err("duplicate admin key".to_string());
        }
    }
    let count = policy.keys.len();
    if policy.threshold < 1 || usize::from(policy.threshold) > count {
        return Err(format!(
            "admin threshold must be from 1 to {count}, got {}",
            policy.threshold
        ));
    }
    Ok(())
}

/// Canonical encoding:
///
/// ```text
/// u8(threshold) || u8(keys.len()) || for each key, in vector order:
///   u8(tag) || u16be(key.len()) || key
/// ```
///
/// `tag` is [`ADMIN_KEY_TAG_FN_DSA_1024_V040`] (`0x00`). The same keys in a different order
/// are a different policy.
pub fn encode_admin_policy(policy: &AdminPolicy) -> Result<Vec<u8>, String> {
    validate_admin_policy(policy)?;
    let mut out = Vec::with_capacity(2 + policy.keys.len() * (1 + 2 + FN_DSA_1024_V040_VERIFYING_KEY_LEN));
    out.push(policy.threshold);
    out.push(u8::try_from(policy.keys.len()).expect("validated admin policies have at most 16 keys"));
    for key in &policy.keys {
        match key {
            AdminKey::FnDsa1024V040(bytes) => {
                out.push(ADMIN_KEY_TAG_FN_DSA_1024_V040);
                let len = u16::try_from(bytes.len()).expect("a validated fn-dsa admin key fits in u16");
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(bytes);
            }
        }
    }
    Ok(out)
}

pub fn admin_policy_commitment(policy: &AdminPolicy) -> Result<[u8; 32], String> {
    Ok(blake3::derive_key(ADMIN_POLICY_CONTEXT, &encode_admin_policy(policy)?))
}

pub fn updatable_vk(initial_policy: &AdminPolicy) -> Result<[u8; 32], String> {
    Ok(blake3::derive_key(
        VK_UPDATABLE_CONTEXT,
        &encode_admin_policy(initial_policy)?,
    ))
}

/// Bytes an admin signs under fn-dsa domain `teevm/v0/deploy-updatable`, `HASH_ID_RAW`:
///
/// ```text
/// u8(canister_id.len()) || canister_id || vk (32) || u64be(version) || code_hash (32) || tag
/// ```
///
/// `tag` is `0x00` when `next_admin` is absent, or `0x01 || commitment` (33 bytes) when it is
/// present. `commitment` is [`admin_policy_commitment`].
pub fn deploy_updatable_message(
    canister_id: &[u8],
    vk: &[u8; 32],
    version: u64,
    code_hash: &[u8; 32],
    next_admin: Option<&AdminPolicy>,
) -> Result<Vec<u8>, String> {
    let canister_len = u8::try_from(canister_id.len()).map_err(|_| {
        format!(
            "canister id must be at most {} bytes, got {}",
            u8::MAX,
            canister_id.len()
        )
    })?;
    let tag = match next_admin {
        None => vec![NEXT_ADMIN_ABSENT],
        Some(policy) => {
            let mut tag = Vec::with_capacity(33);
            tag.push(NEXT_ADMIN_PRESENT);
            tag.extend_from_slice(&admin_policy_commitment(policy)?);
            tag
        }
    };
    let mut message = Vec::with_capacity(1 + canister_id.len() + 32 + 8 + 32 + tag.len());
    message.push(canister_len);
    message.extend_from_slice(canister_id);
    message.extend_from_slice(vk);
    message.extend_from_slice(&version.to_be_bytes());
    message.extend_from_slice(code_hash);
    message.extend_from_slice(&tag);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> AdminKey {
        AdminKey::FnDsa1024V040(ByteBuf::from(vec![byte; FN_DSA_1024_V040_VERIFYING_KEY_LEN]))
    }

    fn real_key(seed: u8) -> AdminKey {
        let pair = crate::signing::derive(crate::api::SignatureScheme::Fn_Dsa_1024_V0_4_0, &[seed; 32]);
        AdminKey::FnDsa1024V040(ByteBuf::from(pair.public_key))
    }

    fn policy_of(threshold: u8, keys: Vec<AdminKey>) -> AdminPolicy {
        AdminPolicy { threshold, keys }
    }

    #[test]
    fn policy_rejects_empty_oversized_duplicate_short_and_bad_threshold() {
        assert_eq!(
            validate_admin_policy(&AdminPolicy {
                threshold: 1,
                keys: Vec::new(),
            }),
            Err("admin policy needs at least one key".to_string())
        );
        let mut too_many = policy_of(1, vec![key(1)]);
        too_many.keys = (0..17).map(key).collect();
        too_many.threshold = 1;
        assert_eq!(
            validate_admin_policy(&too_many).unwrap_err(),
            "admin policy accepts at most 16 keys, got 17"
        );
        let one = real_key(1);
        assert_eq!(
            validate_admin_policy(&policy_of(1, vec![one.clone(), one.clone()])),
            Err("duplicate admin key".to_string())
        );
        let mut short = policy_of(1, vec![one.clone()]);
        short.keys = vec![AdminKey::FnDsa1024V040(ByteBuf::from(vec![1, 2, 3]))];
        assert_eq!(
            validate_admin_policy(&short).unwrap_err(),
            "fn-dsa-1024-v0-4-0 admin key must be 1793 bytes, got 3"
        );
        assert_eq!(
            validate_admin_policy(&policy_of(1, vec![key(0x11)])).unwrap_err(),
            "fn-dsa-1024-v0-4-0 admin key does not decode"
        );
        assert_eq!(
            validate_admin_policy(&policy_of(0, vec![one.clone()])).unwrap_err(),
            "admin threshold must be from 1 to 1, got 0"
        );
        assert_eq!(
            validate_admin_policy(&policy_of(2, vec![one.clone()])).unwrap_err(),
            "admin threshold must be from 1 to 1, got 2"
        );
        validate_admin_policy(&policy_of(2, vec![one, real_key(2)])).unwrap();
    }

    #[test]
    fn encoding_is_length_prefixed_and_order_sensitive() {
        let first = real_key(0x11);
        let second = real_key(0x22);
        let policy = policy_of(2, vec![first.clone(), second.clone()]);
        let encoded = encode_admin_policy(&policy).unwrap();
        let mut expected = vec![2, 2];
        for key in [&first, &second] {
            let AdminKey::FnDsa1024V040(bytes) = key;
            expected.push(ADMIN_KEY_TAG_FN_DSA_1024_V040);
            expected.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
            expected.extend_from_slice(bytes);
        }
        assert_eq!(encoded, expected);

        let swapped = policy_of(2, vec![second, first]);
        assert_ne!(encode_admin_policy(&swapped).unwrap(), encoded);
        assert_ne!(updatable_vk(&policy).unwrap(), updatable_vk(&swapped).unwrap());
        assert_ne!(
            admin_policy_commitment(&policy).unwrap(),
            admin_policy_commitment(&swapped).unwrap()
        );
        assert_ne!(
            updatable_vk(&policy).unwrap(),
            blake3::derive_key(ADMIN_POLICY_CONTEXT, &encoded)
        );
        assert_eq!(
            updatable_vk(&policy).unwrap(),
            blake3::derive_key(VK_UPDATABLE_CONTEXT, &encoded)
        );
    }

    #[test]
    fn signed_message_binds_canister_vk_version_code_and_next_admin() {
        let canister = [0x07, 0x01];
        let vk = [0xab; 32];
        let code = [0xcd; 32];
        let next = policy_of(1, vec![real_key(9)]);
        let message = deploy_updatable_message(&canister, &vk, 4, &code, Some(&next)).unwrap();
        let commitment = admin_policy_commitment(&next).unwrap();
        let mut expected = vec![2];
        expected.extend_from_slice(&canister);
        expected.extend_from_slice(&vk);
        expected.extend_from_slice(&4u64.to_be_bytes());
        expected.extend_from_slice(&code);
        expected.push(NEXT_ADMIN_PRESENT);
        expected.extend_from_slice(&commitment);
        assert_eq!(message, expected);
        assert_eq!(message.len(), 1 + 2 + 32 + 8 + 32 + 33);

        let frozen = deploy_updatable_message(&canister, &vk, 4, &code, None).unwrap();
        assert_eq!(*frozen.last().unwrap(), NEXT_ADMIN_ABSENT);
        assert_ne!(frozen, message);
        assert_ne!(
            deploy_updatable_message(&canister, &vk, 5, &code, Some(&next)).unwrap(),
            message
        );
        assert_ne!(
            deploy_updatable_message(&[0x08, 0x01], &vk, 4, &code, Some(&next)).unwrap(),
            message
        );
        let other = policy_of(1, vec![real_key(8)]);
        assert_ne!(
            deploy_updatable_message(&canister, &vk, 4, &code, Some(&other)).unwrap(),
            message
        );
        assert!(deploy_updatable_message(&[0; 256], &vk, 4, &code, None).is_err());
    }
}
