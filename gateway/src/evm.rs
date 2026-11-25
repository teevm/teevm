//! EVM pieces of an x402 `exact` payment: the network, addresses, and the EIP-3009
//! `TransferWithAuthorization` signature (EIP-712 typed data) that USDC checks.

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

pub type Address = [u8; 20];

/// An EVM network and its USDC contract. Only testnets are defined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    /// CAIP-2 identifier, as x402 names networks.
    pub caip2: &'static str,
    pub chain_id: u64,
    pub usdc: Address,
    /// The USDC contract's EIP-712 domain name and version.
    pub usdc_name: &'static str,
    pub usdc_version: &'static str,
}

pub const BASE_SEPOLIA: Network = Network {
    caip2: "eip155:84532",
    chain_id: 84_532,
    usdc: [
        0x03, 0x6c, 0xbd, 0x53, 0x84, 0x2c, 0x54, 0x26, 0x63, 0x4e, 0x79, 0x29, 0x54, 0x1e, 0xc2, 0x31, 0x8f, 0x3d,
        0xcf, 0x7e,
    ],
    usdc_name: "USDC",
    usdc_version: "2",
};

/// The signed fields of an EIP-3009 `transferWithAuthorization`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferWithAuthorization {
    pub from: Address,
    pub to: Address,
    pub value: u128,
    pub valid_after: u64,
    pub valid_before: u64,
    pub nonce: [u8; 32],
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn uint_word(value: u128) -> [u8; 32] {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn address_word(address: &Address) -> [u8; 32] {
    let mut word = [0; 32];
    word[12..].copy_from_slice(address);
    word
}

/// The EIP-712 hash a payer signs for `authorization` on `network`'s USDC.
pub fn signing_hash(network: &Network, authorization: &TransferWithAuthorization) -> [u8; 32] {
    let domain = keccak(&[
        &keccak(&[b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"]),
        &keccak(&[network.usdc_name.as_bytes()]),
        &keccak(&[network.usdc_version.as_bytes()]),
        &uint_word(network.chain_id.into()),
        &address_word(&network.usdc),
    ]);
    let message = keccak(&[
        &keccak(&[
            b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
        ]),
        &address_word(&authorization.from),
        &address_word(&authorization.to),
        &uint_word(authorization.value),
        &uint_word(authorization.valid_after.into()),
        &uint_word(authorization.valid_before.into()),
        &authorization.nonce,
    ]);
    keccak(&[b"\x19\x01", &domain, &message])
}

pub fn address_of(key: &VerifyingKey) -> Address {
    let point = key.to_encoded_point(false);
    let hash = keccak(&[&point.as_bytes()[1..]]);
    hash[12..].try_into().expect("20 bytes")
}

/// A 65-byte `r ‖ s ‖ v` signature, `v` being 27 or 28, as wallets produce.
pub fn sign(key: &SigningKey, network: &Network, authorization: &TransferWithAuthorization) -> [u8; 65] {
    let (signature, recovery) = key
        .sign_prehash_recoverable(&signing_hash(network, authorization))
        .expect("a 32-byte prehash always signs");
    let mut bytes = [0; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = 27 + recovery.to_byte();
    bytes
}

/// The address that signed `authorization`, if the signature is well formed.
pub fn recover(network: &Network, authorization: &TransferWithAuthorization, signature: &[u8]) -> Option<Address> {
    let (rs, v) = signature.split_at_checked(64)?;
    let v = match v {
        [v @ (27 | 28)] => v - 27,
        [v @ (0 | 1)] => *v,
        _ => return None,
    };
    let signature = Signature::from_slice(rs).ok()?;
    let key = VerifyingKey::recover_from_prehash(
        &signing_hash(network, authorization),
        &signature,
        RecoveryId::from_byte(v)?,
    )
    .ok()?;
    Some(address_of(&key))
}

/// Parses `0x`-prefixed hex of exactly `N` bytes. Case does not matter.
pub fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))?;
    let mut bytes = [0; N];
    hex::decode_to_slice(digits, &mut bytes).ok()?;
    Some(bytes)
}

pub fn format_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The signed example in the x402 v2 specification, `exact` scheme on Base Sepolia.
    fn spec_example() -> (TransferWithAuthorization, Vec<u8>) {
        let authorization = TransferWithAuthorization {
            from: parse_hex("0x857b06519E91e3A54538791bDbb0E22373e36b66").unwrap(),
            to: parse_hex("0x209693Bc6afc0C5328bA36FaF03C514EF312287C").unwrap(),
            value: 10_000,
            valid_after: 1_740_672_089,
            valid_before: 1_740_672_154,
            nonce: parse_hex("0xf3746613c2d920b5fdabc0856f2aeb2d4f88ee6037b8cc5d04a71a4462f13480").unwrap(),
        };
        let signature = hex::decode(
            "2d6a7588d6acca505cbf0d9a4a227e0c52c6c34008c8e8986a1283259764173608a2ce6496642e377d6da8dbbf5836e9bd15092f9ecab05ded3d6293af148b571c",
        )
        .unwrap();
        (authorization, signature)
    }

    #[test]
    fn recovers_the_payer_of_the_specification_example() {
        let (authorization, signature) = spec_example();
        assert_eq!(
            recover(&BASE_SEPOLIA, &authorization, &signature),
            Some(authorization.from)
        );

        let tampered = TransferWithAuthorization {
            value: 10_001,
            ..authorization.clone()
        };
        assert_ne!(recover(&BASE_SEPOLIA, &tampered, &signature), Some(authorization.from));
    }

    #[test]
    fn signatures_round_trip() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let (mut authorization, _) = spec_example();
        authorization.from = address_of(key.verifying_key());
        let signature = sign(&key, &BASE_SEPOLIA, &authorization);
        assert!(matches!(signature[64], 27 | 28));
        assert_eq!(
            recover(&BASE_SEPOLIA, &authorization, &signature),
            Some(authorization.from)
        );
    }

    #[test]
    fn hex_parsing_needs_the_prefix_and_the_length() {
        assert_eq!(parse_hex::<2>("0xABcd"), Some([0xab, 0xcd]));
        assert_eq!(parse_hex::<2>("abcd"), None);
        assert_eq!(parse_hex::<2>("0xabcdef"), None);
        assert_eq!(
            format_hex(&BASE_SEPOLIA.usdc),
            "0x036cbd53842c5426634e7929541ec2318f3dcf7e"
        );
    }
}
