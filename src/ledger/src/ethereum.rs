//! Buying credits with ETH, USDC, or USDT: each account gets an Ethereum deposit address under the
//! ledger's threshold ECDSA key. A claim names a transaction, and the ledger reads it over JSON-RPC
//! through HTTPS outcalls and credits what it paid to the caller's address once its block is
//! finalized.

use candid::Principal;
use ic_cdk_management_canister::{
    HttpMethod, HttpRequest, HttpRequestResult, TransformArgs, transform_context_from_query,
};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use teevm_ledger_api::{Asset, Error, EthereumPayments, PurchaseResult};

use crate::payments::{self, ETHEREUM};

const DERIVATION_TAG: &[u8] = b"eth-deposit";
/// keccak256("Transfer(address,address,uint256)"), the first topic of every ERC-20 transfer log.
const TRANSFER_TOPIC: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
/// The log index that stands for the transaction's own ETH value.
const VALUE_INDEX: u32 = u32::MAX;
/// Raw responses, before the transform trims them. A finalized mainnet block lists every
/// transaction hash in it.
const MAX_RESPONSE_BYTES: u64 = 1_000_000;
/// The name of the query method that [`transform`] answers.
pub const TRANSFORM_METHOD: &str = "transform_rpc";

#[derive(Deserialize)]
struct RpcResponse {
    #[serde(default)]
    result: Value,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    message: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    status: Option<String>,
    block_number: String,
    to: Option<String>,
    logs: Vec<Log>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Log {
    address: String,
    topics: Vec<String>,
    data: String,
    log_index: String,
    #[serde(default)]
    removed: bool,
}

#[derive(Deserialize)]
struct Transaction {
    value: String,
}

#[derive(Deserialize)]
struct Block {
    number: String,
}

fn payments_config() -> Result<EthereumPayments, Error> {
    payments::config()
        .ethereum
        .ok_or_else(|| Error::NotAccepted("Ethereum payments are not configured".to_string()))
}

pub fn parse_address(text: &str) -> Result<[u8; 20], Error> {
    let bytes = text
        .strip_prefix("0x")
        .and_then(|digits| hex::decode(digits).ok())
        .ok_or_else(|| Error::InvalidArgument(format!("{text} is not a 0x-prefixed hex address")))?;
    bytes
        .try_into()
        .map_err(|_| Error::InvalidArgument(format!("{text} is not 20 bytes")))
}

fn parse_tx_hash(text: &str) -> Result<[u8; 32], Error> {
    text.strip_prefix("0x")
        .and_then(|digits| hex::decode(digits).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Error::InvalidArgument(format!("{text} is not a 0x-prefixed 32-byte transaction hash")))
}

/// A JSON-RPC quantity or a 32-byte word, as long as it fits in 128 bits.
fn parse_quantity(text: &str) -> Result<u128, Error> {
    let digits = text
        .strip_prefix("0x")
        .ok_or_else(|| Error::PaymentFailed(format!("{text} is not a hex quantity")))?;
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(digits, 16).map_err(|_| Error::PaymentFailed(format!("{text} is not a 128-bit quantity")))
}

/// The Ethereum address of a SEC1-encoded secp256k1 public key.
pub fn address_from_public_key(public_key: &[u8]) -> Result<[u8; 20], Error> {
    let key = k256::PublicKey::from_sec1_bytes(public_key)
        .map_err(|_| Error::PaymentFailed("the deposit key is not a secp256k1 point".to_string()))?;
    let point = key.to_encoded_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    Ok(hash[12..].try_into().expect("the last 20 bytes of a 32-byte hash"))
}

/// EIP-55 mixed-case encoding.
pub fn checksummed(address: &[u8; 20]) -> String {
    let lower = hex::encode(address);
    let hash = Keccak256::digest(lower.as_bytes());
    let mut text = String::from("0x");
    for (i, digit) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        text.push(if nibble >= 8 { digit.to_ascii_uppercase() } else { digit });
    }
    text
}

fn same_address(text: &str, address: &[u8; 20]) -> bool {
    parse_address(text).is_ok_and(|parsed| &parsed == address)
}

/// The topic that holds `address` as an indexed event argument.
fn address_topic(address: &[u8; 20]) -> String {
    format!("0x{}{}", "0".repeat(24), hex::encode(address))
}

async fn deposit_address(config: &EthereumPayments, account: Principal) -> Result<[u8; 20], Error> {
    let public_key = payments::deposit_public_key(&config.ecdsa_key_name, DERIVATION_TAG, account).await?;
    address_from_public_key(&public_key)
}

pub async fn caller_deposit_address() -> Result<String, Error> {
    let buyer = payments::buyer()?;
    Ok(checksummed(&deposit_address(&payments_config()?, buyer).await?))
}

/// Makes a JSON-RPC call. `keep` lists the fields of an object result that the transform keeps.
async fn rpc<T: DeserializeOwned>(
    config: &EthereumPayments,
    method: &str,
    params: Value,
    keep: &[&str],
) -> Result<Option<T>, Error> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let response = HttpRequest::new(&config.rpc_url)
        .with_method(HttpMethod::POST)
        .with_header("Content-Type", "application/json")
        .with_body(body.to_string().into_bytes())
        .with_max_response_bytes(MAX_RESPONSE_BYTES)
        .with_transform(transform_context_from_query(
            TRANSFORM_METHOD.to_string(),
            keep.join(",").into_bytes(),
        ))
        .send()
        .await
        .map_err(|error| Error::PaymentFailed(format!("{method} failed: {error}")))?;
    if response.status != 200_u16 {
        return Err(Error::PaymentFailed(format!(
            "{method} returned HTTP {}",
            response.status
        )));
    }
    let response: RpcResponse = serde_json::from_slice(&response.body)
        .map_err(|error| Error::PaymentFailed(format!("{method} returned invalid JSON: {error}")))?;
    if let Some(error) = response.error {
        return Err(Error::PaymentFailed(format!("{method}: {}", error.message)));
    }
    if response.result.is_null() {
        return Ok(None);
    }
    serde_json::from_value(response.result)
        .map(Some)
        .map_err(|error| Error::PaymentFailed(format!("{method} returned an unexpected result: {error}")))
}

/// Every replica must hand consensus the same bytes, so the transform drops headers and the
/// envelope, keeps only the result fields the ledger reads, and reserializes with sorted keys.
pub fn transform(args: TransformArgs) -> HttpRequestResult {
    let TransformArgs { response, context } = args;
    let keep = String::from_utf8_lossy(&context);
    let body = trimmed(&response.body, &keep).unwrap_or(response.body);
    HttpRequestResult {
        status: response.status,
        headers: Vec::new(),
        body,
    }
}

fn trimmed(body: &[u8], keep: &str) -> Option<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(body).ok()?;
    let envelope = value.as_object_mut()?;
    envelope.retain(|field, _| field == "result" || field == "error");
    if !keep.is_empty()
        && let Some(Value::Object(result)) = envelope.get_mut("result")
    {
        result.retain(|field, _| keep.split(',').any(|kept| kept == field));
    }
    serde_json::to_vec(&value).ok()
}

/// Credits the caller for what transaction `tx_hash` paid its deposit address: the transaction's
/// ETH value, and USDC and USDT transfer logs. Each is credited once.
pub async fn claim(tx_hash: String) -> PurchaseResult {
    let buyer = payments::buyer()?;
    let config = payments_config()?;
    let hash = parse_tx_hash(&tx_hash)?;
    let tokens = [
        (Asset::Usdc, parse_address(&config.usdc_contract)?),
        (Asset::Usdt, parse_address(&config.usdt_contract)?),
    ];
    let address = deposit_address(&config, buyer).await?;
    let hash_param = json!([format!("0x{}", hex::encode(hash))]);

    let chain_id: String = rpc(&config, "eth_chainId", json!([]), &[])
        .await?
        .ok_or_else(|| Error::PaymentFailed("eth_chainId returned nothing".to_string()))?;
    if parse_quantity(&chain_id)? != u128::from(config.chain_id) {
        return Err(Error::PaymentFailed(format!(
            "the RPC endpoint serves chain {chain_id}, not {}",
            config.chain_id
        )));
    }
    // The finalized height is read before the receipt. A receipt read afterwards from a block at or
    // below it comes from a block that can no longer be reorganized away.
    let finalized: Block = rpc(
        &config,
        "eth_getBlockByNumber",
        json!(["finalized", false]),
        &["number"],
    )
    .await?
    .ok_or_else(|| Error::PaymentFailed("the endpoint has no finalized block".to_string()))?;
    let finalized = parse_quantity(&finalized.number)?;
    let receipt: Receipt = rpc(
        &config,
        "eth_getTransactionReceipt",
        hash_param.clone(),
        &["status", "blockNumber", "to", "logs"],
    )
    .await?
    .ok_or_else(|| Error::PaymentFailed(format!("transaction {tx_hash} is not mined yet")))?;
    if receipt.status.as_deref() != Some("0x1") {
        return Err(Error::PaymentFailed(format!("transaction {tx_hash} failed")));
    }
    let mined_in = parse_quantity(&receipt.block_number)?;
    if mined_in > finalized {
        return Err(Error::PaymentFailed(format!(
            "block {mined_in} is not finalized yet; the latest finalized block is {finalized}"
        )));
    }

    let mut paid = Vec::new();
    if receipt.to.as_deref().is_some_and(|to| same_address(to, &address)) {
        let transaction: Transaction = rpc(&config, "eth_getTransactionByHash", hash_param, &["value"])
            .await?
            .ok_or_else(|| Error::PaymentFailed(format!("transaction {tx_hash} disappeared")))?;
        paid.push((
            payments::deposit_key(ETHEREUM, &hash, VALUE_INDEX),
            Asset::Eth,
            parse_quantity(&transaction.value)?,
        ));
    }
    for log in &receipt.logs {
        if log.removed
            || log.topics.len() != 3
            || !log.topics[0].eq_ignore_ascii_case(TRANSFER_TOPIC)
            || !log.topics[2].eq_ignore_ascii_case(&address_topic(&address))
        {
            continue;
        }
        let Some((asset, _)) = tokens.iter().find(|(_, contract)| same_address(&log.address, contract)) else {
            continue;
        };
        let index = u32::try_from(parse_quantity(&log.log_index)?)
            .ok()
            .filter(|index| *index != VALUE_INDEX)
            .ok_or_else(|| Error::PaymentFailed(format!("log index {} is out of range", log.log_index)))?;
        paid.push((
            payments::deposit_key(ETHEREUM, &hash, index),
            *asset,
            parse_quantity(&log.data)?,
        ));
    }

    // No await from here on, so a concurrent claim cannot credit the same payment.
    let mut deposits = Vec::new();
    let mut credited: u128 = 0;
    for (key, asset, amount) in paid {
        if payments::is_credited(&key) {
            continue;
        }
        credited = payments::quote(asset, amount)?
            .checked_add(credited)
            .ok_or_else(|| Error::InvalidArgument("the payments are worth too much to credit".to_string()))?;
        deposits.push(key);
    }
    payments::credit_deposits(buyer, &deposits, credited)
}

#[cfg(test)]
mod tests {
    use candid::Nat;

    use super::*;

    #[test]
    fn addresses_match_known_keys() {
        // The secp256k1 generator, which is the public key of private key 1.
        let generator = hex::decode("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798").unwrap();
        let address = address_from_public_key(&generator).unwrap();
        assert_eq!(checksummed(&address), "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
        assert_eq!(parse_address("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"), Ok(address));
        assert!(same_address("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", &address));
    }

    #[test]
    fn checksums_follow_eip_55() {
        for expected in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(checksummed(&parse_address(expected).unwrap()), expected);
        }
    }

    #[test]
    fn quantities_fit_in_128_bits() {
        assert_eq!(parse_quantity("0x0"), Ok(0));
        assert_eq!(parse_quantity("0x1bc16d674ec80000"), Ok(2_000_000_000_000_000_000));
        let word = format!("0x{}{}", "0".repeat(48), "17d7840");
        assert_eq!(parse_quantity(&word), Ok(25_000_000));
        assert!(parse_quantity(&format!("0x1{}", "0".repeat(32))).is_err());
        assert!(parse_quantity("17").is_err());
        assert!(parse_tx_hash("0x12").is_err());
    }

    #[test]
    fn the_transform_keeps_only_what_the_ledger_reads() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{"number":"0x10","hash":"0xab","transactions":["0x1"]}}"#;
        let args = TransformArgs {
            response: HttpRequestResult {
                status: Nat::from(200_u16),
                headers: vec![ic_cdk_management_canister::HttpHeader {
                    name: "date".to_string(),
                    value: "now".to_string(),
                }],
                body: body.to_vec(),
            },
            context: b"number".to_vec(),
        };
        let transformed = transform(args);
        assert!(transformed.headers.is_empty());
        assert_eq!(transformed.body, br#"{"result":{"number":"0x10"}}"#);

        assert_eq!(
            trimmed(br#"{"id":7,"jsonrpc":"2.0","result":"0x7a69"}"#, ""),
            Some(br#"{"result":"0x7a69"}"#.to_vec())
        );
        assert_eq!(trimmed(b"not json", ""), None);
    }
}
