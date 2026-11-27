//! Buying credits with USDC or USDT on Ethereum: each account gets an Ethereum deposit address under
//! the ledger's threshold ECDSA key. A claim names transactions, and the ledger reads their receipts
//! over JSON-RPC through HTTPS outcalls and credits the USDC and USDT they sent to the caller's
//! address once their blocks are finalized. A controller withdraws the tokens with transactions the
//! ledger signs with the same key.

use candid::{Nat, Principal};
use ic_cdk_management_canister::{
    HttpMethod, HttpRequest, HttpRequestResult, TransformArgs, TransformContext, transform_context_from_query,
};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use teevm_ledger_api::{
    ETH_RPC_API_KEY_VAR, Error, EthereumPayments, PurchaseResult, Stablecoin, WithdrawRequest, WithdrawResult,
    Withdrawal,
};

use crate::{
    payments,
    transaction::{Eip1559Transaction, erc20_transfer, keccak256},
};

const DERIVATION_TAG: &[u8] = b"eth-deposit";
/// keccak256("Transfer(address,address,uint256)"), the first topic of every ERC-20 transfer log.
const TRANSFER_TOPIC: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
/// Raw responses, before the transform trims them. A finalized mainnet block lists every
/// transaction hash in it.
const MAX_RESPONSE_BYTES: u64 = 1_000_000;
/// The name of the query method that [`transform`] answers.
pub const TRANSFORM_METHOD: &str = "transform_rpc";
/// The name of the query method that [`transform_send`] answers.
pub const SEND_TRANSFORM_METHOD: &str = "transform_send";
/// The fields of a transaction receipt that a claim reads.
const RECEIPT_FIELDS: [&str; 3] = ["status", "blockNumber", "logs"];
/// The most transactions one claim may name. Each costs the ledger an HTTPS outcall, and a claim
/// is free for the caller.
pub const MAX_CLAIM_TRANSACTIONS: usize = 20;
/// Gas for one USDC or USDT transfer, with room to spare.
const WITHDRAWAL_GAS: u64 = 100_000;
/// How nodes answer a transaction they already have. Every replica broadcasts the same signed
/// transaction, so all but the first usually get one of these.
const ALREADY_KNOWN: [&str; 3] = ["already known", "known transaction", "alreadyknown"];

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

/// A path segment or query value at least this long is treated as an API key when an error quotes it.
const MIN_SECRET_LEN: usize = 8;

/// Whether `byte` continues a token, so a secret that is only a prefix of a longer word stays put.
/// `.` is a boundary: a key used as its own hostname label is still removed.
fn continues_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'~')
}

/// Scheme and host of `url`. Outcall errors name this and drop the path, query, and userinfo.
fn rpc_host(url: &str) -> &str {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or(without_scheme);
    authority.rsplit_once('@').map(|(_, host)| host).unwrap_or(authority)
}

fn is_api_key(value: &str) -> bool {
    value.len() >= MIN_SECRET_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
}

/// `ETH_RPC_API_KEY`, or `None` when it is unset or empty. `Err` when it is set but not one path
/// segment. The error never includes the value. A missing variable is `None`, including when no
/// payment config has been stored.
fn read_api_key() -> Result<Option<String>, String> {
    if !ic_cdk::api::env_var_name_exists(ETH_RPC_API_KEY_VAR) {
        return Ok(None);
    }
    let value = ic_cdk::api::env_var_value(ETH_RPC_API_KEY_VAR);
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if !is_api_key(value) {
        return Err(format!("{ETH_RPC_API_KEY_VAR} must be a single URL path segment"));
    }
    Ok(Some(value.to_string()))
}

/// Refuses a `rpc_url` that already contains the API key. The error does not echo the URL or the key.
pub(crate) fn validate_rpc_url(url: &str) -> Result<(), String> {
    if let Some(key) = read_api_key()?
        && url.contains(&key)
    {
        return Err("rpc_url must be the base endpoint and must not include the API key".to_string());
    }
    if userinfo(url).is_some() {
        return Err("rpc_url must not include credentials".to_string());
    }
    Ok(())
}

/// `rpc_url` as any caller, including a controller, may receive it. A key that was stored anyway is
/// removed. An empty config never calls this.
pub(crate) fn public_rpc_url(url: &str) -> String {
    let Ok(Some(key)) = read_api_key() else {
        return url.to_string();
    };
    let without_segment = url.replace(&format!("/{key}"), "");
    redact_token(&without_segment, &key).replace("[redacted]", "")
}

/// The URL of the HTTPS outcall. The key is appended here and is not stored.
fn outcall_url(base: &str) -> Result<String, String> {
    join_rpc_url(base, read_api_key()?.as_deref())
}

fn join_rpc_url(base: &str, key: Option<&str>) -> Result<String, String> {
    let Some(key) = key.filter(|key| !key.is_empty()) else {
        return Ok(base.to_string());
    };
    if !is_api_key(key) {
        return Err(format!("{ETH_RPC_API_KEY_VAR} must be a single URL path segment"));
    }
    if base.contains(key) {
        return Err("rpc_url must be the base endpoint and must not include the API key".to_string());
    }
    Ok(format!("{}/{}", base.trim_end_matches('/'), key))
}

fn outcall_failure(method: &str, base: &str, detail: &str) -> String {
    let host = rpc_host(base);
    let key = read_api_key().ok().flatten();
    let endpoint = key.as_deref().and_then(|key| join_rpc_url(base, Some(key)).ok());
    let mut detail = match endpoint.as_deref() {
        Some(endpoint) => redact_endpoint(detail, endpoint),
        None => redact_endpoint(detail, base),
    };
    if let Some(key) = key.as_deref() {
        detail = redact_token(&detail, key);
    }
    if host.is_empty() {
        format!("{method} failed: {detail}")
    } else {
        format!("{method} failed calling {host}: {detail}")
    }
}

/// Drops the endpoint from `detail`, and any userinfo, path segment, or query value long enough to
/// be an API key. The host stays. A missing payment config never reaches this: the caller has a URL.
fn redact_endpoint(detail: &str, rpc_url: &str) -> String {
    let host = rpc_host(rpc_url);
    let mut detail = detail.replace(rpc_url, host);
    let trimmed = rpc_url.trim_end_matches('/');
    if trimmed != rpc_url {
        detail = detail.replace(trimmed, host);
    }
    if let Some(info) = userinfo(rpc_url)
        && !info.is_empty()
    {
        detail = detail.replace(info, "[redacted]");
    }
    let path = path_and_query(rpc_url);
    if path.len() > 1 {
        detail = detail.replace(path, "");
    }
    for secret in endpoint_secrets(rpc_url) {
        detail = redact_token(&detail, &secret);
        if secret.contains(['.', '~']) {
            let encoded: String = secret
                .bytes()
                .map(|byte| match byte {
                    b'.' => "%2E".to_string(),
                    b'~' => "%7E".to_string(),
                    _ => (byte as char).to_string(),
                })
                .collect();
            if encoded != secret {
                detail = redact_token(&detail, &encoded);
            }
        }
    }
    detail
}

fn userinfo(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.split_once('@').map(|(info, _)| info)
}

fn path_and_query(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let after_user = rest.rsplit_once('@').map(|(_, host)| host).unwrap_or(rest);
    after_user
        .find(['/', '?', '#'])
        .map(|index| &after_user[index..])
        .unwrap_or("")
}

fn endpoint_secrets(url: &str) -> Vec<String> {
    let mut secrets = Vec::new();
    let (path, query) = path_and_query(url).split_once('?').unwrap_or((path_and_query(url), ""));
    let path = path.split('#').next().unwrap_or(path);
    for segment in path.split('/').filter(|segment| segment.len() >= MIN_SECRET_LEN) {
        secrets.push(segment.to_string());
    }
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let value = pair.split_once('=').map(|(_, value)| value).unwrap_or(pair);
        if value.len() >= MIN_SECRET_LEN {
            secrets.push(value.to_string());
        }
    }
    secrets
}

fn redact_token(text: &str, token: &str) -> String {
    if token.is_empty() {
        return text.to_string();
    }
    let mut result = String::new();
    let mut rest = text;
    while let Some(index) = rest.find(token) {
        let end = index + token.len();
        let before_ok = index == 0 || !continues_token(rest.as_bytes()[index - 1]);
        let after_ok = end == rest.len() || !continues_token(rest.as_bytes()[end]);
        result.push_str(&rest[..index]);
        if before_ok && after_ok {
            result.push_str("[redacted]");
        } else {
            result.push_str(token);
        }
        rest = &rest[end..];
    }
    result.push_str(rest);
    result
}

/// Makes a JSON-RPC call. `keep` lists the fields of an object result that the transform keeps.
async fn rpc<T: DeserializeOwned>(
    config: &EthereumPayments,
    method: &str,
    params: Value,
    keep: &[&str],
) -> Result<Option<T>, Error> {
    let transform = transform_context_from_query(TRANSFORM_METHOD.to_string(), keep.join(",").into_bytes());
    rpc_with(config, method, params, transform)
        .await
        .map_err(Error::PaymentFailed)
}

/// Makes a JSON-RPC call and returns why it failed, if it did.
async fn rpc_with<T: DeserializeOwned>(
    config: &EthereumPayments,
    method: &str,
    params: Value,
    transform: TransformContext,
) -> Result<Option<T>, String> {
    let url = match outcall_url(&config.rpc_url) {
        Ok(url) => url,
        Err(reason) => return Err(outcall_failure(method, &config.rpc_url, &reason)),
    };
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    // `url` is the only place the API key is added. Errors name the host and drop the key,
    // including when the replica's reject message quotes the request. Nothing here is logged.
    let response = HttpRequest::new(&url)
        .with_method(HttpMethod::POST)
        .with_header("Content-Type", "application/json")
        .with_body(body.to_string().into_bytes())
        .with_max_response_bytes(MAX_RESPONSE_BYTES)
        .with_transform(transform)
        .send()
        .await
        .map_err(|error| outcall_failure(method, &config.rpc_url, &error.to_string()))?;
    if response.status != 200_u16 {
        return Err(outcall_failure(
            method,
            &config.rpc_url,
            &format!("HTTP {}", response.status),
        ));
    }
    let response: RpcResponse = serde_json::from_slice(&response.body)
        .map_err(|error| outcall_failure(method, &config.rpc_url, &format!("invalid JSON: {error}")))?;
    if let Some(error) = response.error {
        return Err(outcall_failure(method, &config.rpc_url, &error.message));
    }
    if response.result.is_null() {
        return Ok(None);
    }
    serde_json::from_value(response.result)
        .map(Some)
        .map_err(|error| outcall_failure(method, &config.rpc_url, &format!("unexpected result: {error}")))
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

/// Reduces an `eth_sendRawTransaction` response to whether the node took the transaction. A node
/// that already had it counts as taking it.
pub fn transform_send(args: TransformArgs) -> HttpRequestResult {
    HttpRequestResult {
        status: args.response.status,
        headers: Vec::new(),
        body: send_outcome(&args.response.body).to_string().into_bytes(),
    }
}

fn send_outcome(body: &[u8]) -> Value {
    let response: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let error = response["error"]["message"].as_str();
    match error {
        Some(message)
            if ALREADY_KNOWN
                .iter()
                .any(|known| message.to_ascii_lowercase().contains(known)) =>
        {
            json!({ "result": true })
        }
        Some(message) => json!({ "error": { "message": message } }),
        None if !response["result"].is_null() => json!({ "result": true }),
        None => json!({ "error": { "message": "the node returned no result" } }),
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

/// Credits the caller for the USDC and USDT transfers to its deposit address in the transactions
/// `tx_hashes`, once each, if together they reach the minimum purchase. A transaction that is not
/// mined, failed, or is not finalized yet adds nothing.
pub async fn claim(tx_hashes: Vec<String>) -> PurchaseResult {
    let buyer = payments::buyer()?;
    let config = payments_config()?;
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    for text in &tx_hashes {
        let hash = parse_tx_hash(text)?;
        if hashes.contains(&hash) {
            continue;
        }
        // Refusing at the first hash over the cap keeps deduplication linear in the list's length.
        if hashes.len() == MAX_CLAIM_TRANSACTIONS {
            return Err(Error::InvalidArgument(format!(
                "a claim may name at most {MAX_CLAIM_TRANSACTIONS} distinct transactions"
            )));
        }
        hashes.push(hash);
    }
    if hashes.is_empty() {
        return Err(Error::NothingToClaim);
    }
    let stablecoins = [
        parse_address(&config.usdc_contract)?,
        parse_address(&config.usdt_contract)?,
    ];
    let address = deposit_address(&config, buyer).await?;
    check_chain(&config).await?;
    // The finalized height is read before the receipts. A receipt read afterwards from a block at or
    // below it comes from a block that can no longer be reorganized away.
    let finalized = finalized_height(&config).await?;
    let mut receipts = Vec::new();
    for hash in &hashes {
        let receipt: Option<Receipt> = rpc(
            &config,
            "eth_getTransactionReceipt",
            json!([format!("0x{}", hex::encode(hash))]),
            &RECEIPT_FIELDS,
        )
        .await?;
        receipts.extend(receipt.map(|receipt| (hash, receipt)));
    }

    // No await from here on, so a concurrent claim cannot credit the same deposit.
    if payments::config().ethereum.as_ref() != Some(&config) {
        return Err(Error::PaymentFailed(
            "the payment config changed during the claim".to_string(),
        ));
    }
    let mut deposits = Vec::new();
    let mut credited: u128 = 0;
    for (hash, receipt) in &receipts {
        if receipt.status.as_deref() != Some("0x1") || u128::from(finalized) < parse_quantity(&receipt.block_number)? {
            continue;
        }
        for log in &receipt.logs {
            if log.removed
                || log.topics.len() != 3
                || !log.topics[0].eq_ignore_ascii_case(TRANSFER_TOPIC)
                || !log.topics[2].eq_ignore_ascii_case(&address_topic(&address))
                || !stablecoins.iter().any(|contract| same_address(&log.address, contract))
            {
                continue;
            }
            let index = u32::try_from(parse_quantity(&log.log_index)?)
                .map_err(|_| Error::PaymentFailed(format!("log index {} is out of range", log.log_index)))?;
            let key = payments::deposit_key(hash, index);
            if payments::is_credited(&key) || deposits.contains(&key) {
                continue;
            }
            credited = payments::stablecoin_value(parse_quantity(&log.data)?)?
                .checked_add(credited)
                .ok_or_else(|| Error::InvalidArgument("the deposits are worth too much to credit".to_string()))?;
            deposits.push(key);
        }
    }
    payments::credit_deposits(buyer, &deposits, credited)
}

async fn finalized_height(config: &EthereumPayments) -> Result<u64, Error> {
    let block: Block = rpc(config, "eth_getBlockByNumber", json!(["finalized", false]), &["number"])
        .await?
        .ok_or_else(|| Error::PaymentFailed("the endpoint has no finalized block".to_string()))?;
    u64::try_from(parse_quantity(&block.number)?)
        .map_err(|_| Error::PaymentFailed(format!("block {} is out of range", block.number)))
}

async fn check_chain(config: &EthereumPayments) -> Result<(), Error> {
    let chain_id: String = rpc(config, "eth_chainId", json!([]), &[])
        .await?
        .ok_or_else(|| Error::PaymentFailed("eth_chainId returned nothing".to_string()))?;
    if parse_quantity(&chain_id)? != u128::from(config.chain_id) {
        return Err(Error::PaymentFailed(format!(
            "the RPC endpoint serves chain {chain_id}, not {}",
            config.chain_id
        )));
    }
    Ok(())
}

fn natural(field: &str, value: &Nat) -> Result<u128, Error> {
    u128::try_from(&value.0).map_err(|_| Error::InvalidArgument(format!("{field} {value} is too large")))
}

/// Sends `request.amount` of a stablecoin from `request.account`'s deposit address to `request.to`,
/// in a transaction signed with the deposit key. Returns once a node takes the transaction; its
/// receipt shows whether the transfer succeeded.
pub async fn withdraw(request: WithdrawRequest) -> WithdrawResult {
    let config = payments_config()?;
    let token = parse_address(match request.token {
        Stablecoin::Usdc => &config.usdc_contract,
        Stablecoin::Usdt => &config.usdt_contract,
    })?;
    let to = parse_address(&request.to)?;
    if to == [0; 20] {
        return Err(Error::InvalidArgument(
            "refusing to send to the zero address".to_string(),
        ));
    }
    if request.account == Principal::anonymous() {
        return Err(Error::InvalidArgument(
            "the anonymous principal has no deposit address".to_string(),
        ));
    }
    let amount = natural("amount", &request.amount)?;
    if amount == 0 {
        return Err(Error::InvalidArgument("amount must be positive".to_string()));
    }
    let max_fee_per_gas = natural("max_fee_per_gas", &request.max_fee_per_gas)?;
    let max_priority_fee_per_gas = natural("max_priority_fee_per_gas", &request.max_priority_fee_per_gas)?;
    if max_priority_fee_per_gas > max_fee_per_gas {
        return Err(Error::InvalidArgument(
            "max_priority_fee_per_gas exceeds max_fee_per_gas".to_string(),
        ));
    }

    let public_key = payments::deposit_public_key(&config.ecdsa_key_name, DERIVATION_TAG, request.account).await?;
    let from = address_from_public_key(&public_key)?;
    check_chain(&config).await?;
    let transaction = Eip1559Transaction {
        chain_id: config.chain_id,
        nonce: request.nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit: WITHDRAWAL_GAS,
        to: token,
        data: erc20_transfer(&to, amount),
    };
    let signature = payments::sign_with_deposit_key(
        &config.ecdsa_key_name,
        DERIVATION_TAG,
        request.account,
        transaction.signing_hash(),
    )
    .await?;
    let raw = transaction
        .signed(&signature, &public_key)
        .map_err(Error::PaymentFailed)?;
    let tx_hash = format!("0x{}", hex::encode(keccak256(&raw)));
    let send = transform_context_from_query(SEND_TRANSFORM_METHOD.to_string(), Vec::new());
    // A failed reply does not prove the node dropped the transaction, so the error names it. A
    // retry with the same nonce cannot send twice.
    rpc_with::<Value>(
        &config,
        "eth_sendRawTransaction",
        json!([format!("0x{}", hex::encode(&raw))]),
        send,
    )
    .await
    .map_err(|reason| Error::PaymentFailed(format!("transaction {tx_hash} with nonce {}: {reason}", request.nonce)))?;
    Ok(Withdrawal {
        from: checksummed(&from),
        tx_hash,
    })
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
        assert_eq!(
            trimmed(
                br#"{"result":{"status":"0x1","gasUsed":"0x5208","logs":[],"blockNumber":"0x5"}}"#,
                &RECEIPT_FIELDS.join(",")
            ),
            Some(br#"{"result":{"blockNumber":"0x5","logs":[],"status":"0x1"}}"#.to_vec())
        );
    }

    #[test]
    fn a_node_that_already_has_the_transaction_counts_as_taking_it() {
        let outcome = |body: &str| send_outcome(body.as_bytes());
        let taken = json!({ "result": true });
        assert_eq!(outcome(r#"{"jsonrpc":"2.0","id":1,"result":"0xab"}"#), taken);
        assert_eq!(
            outcome(r#"{"id":1,"error":{"code":-32000,"message":"already known"}}"#),
            taken
        );
        assert_eq!(outcome(r#"{"error":{"message":"Known transaction"}}"#), taken);
        assert_eq!(
            outcome(r#"{"error":{"message":"insufficient funds for gas * price + value"}}"#),
            json!({ "error": { "message": "insufficient funds for gas * price + value" } })
        );
        assert_eq!(
            outcome("bad gateway"),
            json!({ "error": { "message": "the node returned no result" } })
        );
    }

    #[test]
    fn errors_name_the_host_and_drop_the_api_key() {
        let key = "k7Qm2pL9xR4vN8sT3wY6";
        let url = format!("https://eth-mainnet.g.alchemy.com/v2/{key}");
        assert_eq!(rpc_host(&url), "eth-mainnet.g.alchemy.com");
        assert_eq!(rpc_host("https://user:secret@example.com/v2"), "example.com");
        assert_eq!(rpc_host("http://localhost:8545"), "localhost:8545");
        let base = "https://eth-mainnet.g.alchemy.com/v2";
        assert_eq!(join_rpc_url(base, None).unwrap(), base);
        assert_eq!(join_rpc_url(base, Some(key)).unwrap(), url);
        assert!(join_rpc_url(&url, Some(key)).is_err());

        let detail = format!("Failed to directly connect to {url}: timed out, key {key}");
        let sanitized = redact_endpoint(&detail, &url);
        assert!(!sanitized.contains(key), "{sanitized}");
        assert!(sanitized.contains("eth-mainnet.g.alchemy.com"), "{sanitized}");

        let dotted = "ab.cd~ef12";
        let dotted_url = format!("https://rpc.example/{dotted}");
        let hidden = redact_endpoint(&format!("host/{dotted}/tail and ab%2Ecd%7Eef12"), &dotted_url);
        assert!(!hidden.contains(dotted), "{hidden}");
        assert!(!hidden.contains("ab%2Ecd%7Eef12"), "{hidden}");
    }
}
