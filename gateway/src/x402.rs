//! x402 version 2 wire types for the `exact` scheme on EVM, and the HTTP header encoding.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::evm::{self, Address, Network, TransferWithAuthorization};

pub const X402_VERSION: u32 = 2;
pub const PAYMENT_REQUIRED_HEADER: &str = "payment-required";
pub const PAYMENT_SIGNATURE_HEADER: &str = "payment-signature";
pub const PAYMENT_RESPONSE_HEADER: &str = "payment-response";
pub const EXACT_SCHEME: &str = "exact";
pub const EIP3009_TRANSFER: &str = "eip3009";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// The token's EIP-712 domain, which the payer needs to sign.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetExtra {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_transfer_method: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequirements {
    pub scheme: String,
    pub network: String,
    /// Atomic units of `asset`.
    pub amount: String,
    pub asset: String,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    pub extra: AssetExtra,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequired {
    pub x402_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub resource: ResourceInfo,
    pub accepts: Vec<PaymentRequirements>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Authorization {
    pub from: String,
    pub to: String,
    pub value: String,
    pub valid_after: String,
    pub valid_before: String,
    pub nonce: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExactEvmPayload {
    pub signature: String,
    pub authorization: Authorization,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    pub x402_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceInfo>,
    pub accepted: PaymentRequirements,
    pub payload: ExactEvmPayload,
}

/// The body of a facilitator's `/verify` and `/settle`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FacilitatorRequest {
    pub x402_version: u32,
    pub payment_payload: PaymentPayload,
    pub payment_requirements: PaymentRequirements,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub is_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SettleResponse {
    pub success: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// Empty when nothing was broadcast.
    pub transaction: String,
    pub network: String,
}

pub fn encode_header<T: Serialize>(value: &T) -> String {
    STANDARD.encode(serde_json::to_vec(value).expect("x402 types serialize"))
}

pub fn decode_header<T: DeserializeOwned>(header: &str) -> Result<T, String> {
    let json = STANDARD
        .decode(header.trim())
        .map_err(|error| format!("not base64: {error}"))?;
    serde_json::from_slice(&json).map_err(|error| format!("not the expected JSON: {error}"))
}

/// What this gateway asks for: `amount` USDC base units on `network`, paid to `pay_to`.
pub fn exact_usdc(network: &Network, pay_to: &Address, amount: u64, max_timeout_seconds: u64) -> PaymentRequirements {
    PaymentRequirements {
        scheme: EXACT_SCHEME.to_string(),
        network: network.caip2.to_string(),
        amount: amount.to_string(),
        asset: evm::format_hex(&network.usdc),
        pay_to: evm::format_hex(pay_to),
        max_timeout_seconds,
        extra: AssetExtra {
            name: network.usdc_name.to_string(),
            version: network.usdc_version.to_string(),
            asset_transfer_method: None,
        },
    }
}

/// Whether `accepted`, from a payment, is the offer in `requirements`. Addresses compare without
/// regard to case, since checksummed and lowercase spellings name the same account.
pub fn accepts(requirements: &PaymentRequirements, accepted: &PaymentRequirements) -> bool {
    accepted.scheme == requirements.scheme
        && accepted.network == requirements.network
        && accepted.amount == requirements.amount
        && accepted.asset.eq_ignore_ascii_case(&requirements.asset)
        && accepted.pay_to.eq_ignore_ascii_case(&requirements.pay_to)
        && accepted
            .extra
            .asset_transfer_method
            .as_deref()
            .is_none_or(|method| method == EIP3009_TRANSFER)
}

/// Parses the signed authorization of an `exact` EVM payload.
pub fn authorization(payload: &ExactEvmPayload) -> Result<TransferWithAuthorization, String> {
    let auth = &payload.authorization;
    let address = |field: &str, text: &str| {
        evm::parse_hex::<20>(text).ok_or_else(|| format!("authorization.{field} is not an address"))
    };
    let number = |field: &str, text: &str| {
        text.parse::<u64>()
            .map_err(|_| format!("authorization.{field} is not an integer"))
    };
    Ok(TransferWithAuthorization {
        from: address("from", &auth.from)?,
        to: address("to", &auth.to)?,
        value: auth
            .value
            .parse()
            .map_err(|_| "authorization.value is not an integer".to_string())?,
        valid_after: number("validAfter", &auth.valid_after)?,
        valid_before: number("validBefore", &auth.valid_before)?,
        nonce: evm::parse_hex(&auth.nonce).ok_or("authorization.nonce is not 32 bytes of hex")?,
    })
}

/// Identifies one payment. USDC accepts an EIP-3009 nonce once per payer, so the payer and nonce
/// on a given token contract name a single transfer.
pub fn payment_id(network: &Network, authorization: &TransferWithAuthorization) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("teevm/x402/v2/payment-id");
    hasher.update(&network.chain_id.to_be_bytes());
    hasher.update(&network.usdc);
    hasher.update(&authorization.from);
    hasher.update(&authorization.nonce);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evm::BASE_SEPOLIA;

    #[test]
    fn headers_round_trip_and_use_the_spec_field_names() {
        let requirements = exact_usdc(&BASE_SEPOLIA, &[0x20; 20], 10_000, 300);
        let required = PaymentRequired {
            x402_version: X402_VERSION,
            error: None,
            resource: ResourceInfo {
                url: "http://localhost/v1/prepare".to_string(),
                description: None,
                mime_type: Some("application/json".to_string()),
            },
            accepts: vec![requirements.clone()],
        };
        let header = encode_header(&required);
        assert_eq!(decode_header::<PaymentRequired>(&header), Ok(required));

        let json = serde_json::to_value(&requirements).unwrap();
        assert_eq!(json["network"], "eip155:84532");
        assert_eq!(json["payTo"], "0x2020202020202020202020202020202020202020");
        assert_eq!(json["maxTimeoutSeconds"], 300);
        assert_eq!(json["asset"], "0x036cbd53842c5426634e7929541ec2318f3dcf7e");
        assert_eq!(json["extra"], serde_json::json!({ "name": "USDC", "version": "2" }));
        assert!(decode_header::<PaymentRequired>("not base64!").is_err());
    }

    #[test]
    fn an_offer_is_accepted_only_as_made() {
        let offer = exact_usdc(&BASE_SEPOLIA, &[0xab; 20], 10_000, 300);
        let mut accepted = offer.clone();
        accepted.pay_to = accepted.pay_to.to_uppercase().replace("0X", "0x");
        assert!(accepts(&offer, &accepted));
        accepted.extra.asset_transfer_method = Some(EIP3009_TRANSFER.to_string());
        assert!(accepts(&offer, &accepted));

        for change in [
            |r: &mut PaymentRequirements| r.amount = "9999".to_string(),
            |r: &mut PaymentRequirements| r.network = "eip155:8453".to_string(),
            |r: &mut PaymentRequirements| r.pay_to = evm::format_hex(&[0xac; 20]),
            |r: &mut PaymentRequirements| r.extra.asset_transfer_method = Some("permit2".to_string()),
        ] {
            let mut changed = offer.clone();
            change(&mut changed);
            assert!(!accepts(&offer, &changed), "{changed:?}");
        }
    }

    #[test]
    fn a_payment_id_names_one_payer_nonce_pair() {
        let authorization = TransferWithAuthorization {
            from: [1; 20],
            to: [2; 20],
            value: 10_000,
            valid_after: 0,
            valid_before: 100,
            nonce: [3; 32],
        };
        let id = payment_id(&BASE_SEPOLIA, &authorization);
        let other_amount = TransferWithAuthorization {
            value: 20_000,
            ..authorization.clone()
        };
        assert_eq!(id, payment_id(&BASE_SEPOLIA, &other_amount));
        let other_nonce = TransferWithAuthorization {
            nonce: [4; 32],
            ..authorization.clone()
        };
        assert_ne!(id, payment_id(&BASE_SEPOLIA, &other_nonce));
        let other_payer = TransferWithAuthorization {
            from: [5; 20],
            ..authorization
        };
        assert_ne!(id, payment_id(&BASE_SEPOLIA, &other_payer));
    }
}
