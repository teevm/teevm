//! The payer's side of x402: answer a `PaymentRequired` with a signed EIP-3009 authorization.

use k256::ecdsa::SigningKey;

use crate::{
    evm::{self, Network},
    x402::{self, Authorization, ExactEvmPayload, PaymentPayload, PaymentRequired},
};

/// Signs a payment for the first offer in `required`. `nonce` must never repeat for this key;
/// `now` is Unix seconds. The authorization is valid from a minute ago for the offer's timeout.
pub fn pay(
    required: &PaymentRequired,
    network: &Network,
    key: &SigningKey,
    nonce: [u8; 32],
    now: u64,
) -> Result<PaymentPayload, String> {
    let offer = required.accepts.first().ok_or("the server offered no way to pay")?;
    if offer.network != network.caip2 || !offer.asset.eq_ignore_ascii_case(&evm::format_hex(&network.usdc)) {
        return Err(format!("the server wants {} on {}", offer.asset, offer.network));
    }
    let authorization = evm::TransferWithAuthorization {
        from: evm::address_of(key.verifying_key()),
        to: evm::parse_hex(&offer.pay_to).ok_or("payTo is not an address")?,
        value: offer.amount.parse().map_err(|_| "amount is not an integer")?,
        valid_after: now.saturating_sub(60),
        valid_before: now + offer.max_timeout_seconds,
        nonce,
    };
    let signature = evm::sign(key, network, &authorization);
    Ok(PaymentPayload {
        x402_version: x402::X402_VERSION,
        resource: Some(required.resource.clone()),
        accepted: offer.clone(),
        payload: ExactEvmPayload {
            signature: evm::format_hex(&signature),
            authorization: Authorization {
                from: evm::format_hex(&authorization.from),
                to: evm::format_hex(&authorization.to),
                value: authorization.value.to_string(),
                valid_after: authorization.valid_after.to_string(),
                valid_before: authorization.valid_before.to_string(),
                nonce: evm::format_hex(&authorization.nonce),
            },
        },
    })
}
