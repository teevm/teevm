//! Buying credits with USDC or USDT on Ethereum: each account gets an Ethereum deposit address under
//! the ledger's threshold ECDSA key. A claim reads the transfers to the caller's address from
//! finalized blocks over JSON-RPC through HTTPS outcalls, and credits those not credited before. A
//! controller withdraws the tokens with transactions the ledger signs with the same key.

use candid::{Nat, Principal};
use ic_cdk::call::{CallRejected, Error as CallError, RejectCode};
use ic_cdk_management_canister::{
    HttpMethod, HttpRequest, HttpRequestResult, TransformArgs, TransformContext, transform_context_from_query,
};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use sha3::{Digest, Keccak256};
use teevm_ledger_api::{
    Error, EthereumPayments, PurchaseResult, Stablecoin, WithdrawRequest, WithdrawResult, Withdrawal,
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
/// Blocks per `eth_getLogs` call. Endpoints cap the range one call may cover.
const LOG_BLOCK_WINDOW: u64 = 10_000;
/// The fields of a log that a claim reads.
const LOG_FIELDS: [&str; 6] = ["address", "topics", "data", "logIndex", "transactionHash", "removed"];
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
struct Log {
    address: String,
    topics: Vec<String>,
    data: String,
    log_index: String,
    transaction_hash: String,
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
        .ok_or_else(|| Error::PaymentFailed(format!("{text} is not a 0x-prefixed 32-byte transaction hash")))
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

/// The [`transform`] that keeps the fields `keep` lists of each result object.
fn keeping(keep: &[&str]) -> TransformContext {
    transform_context_from_query(TRANSFORM_METHOD.to_string(), keep.join(",").into_bytes())
}

/// Makes a JSON-RPC call. `keep` lists the fields of an object result that the transform keeps.
async fn rpc<T: DeserializeOwned>(
    config: &EthereumPayments,
    method: &str,
    params: Value,
    keep: &[&str],
) -> Result<Option<T>, Error> {
    rpc_with(config, method, params, keeping(keep))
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
    let response = post(config, method, params, transform)
        .await
        .map_err(|error| format!("{method} failed: {error}"))?;
    rpc_result(method, response)
}

async fn post(
    config: &EthereumPayments,
    method: &str,
    params: Value,
    transform: TransformContext,
) -> Result<HttpRequestResult, CallError> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    HttpRequest::new(&config.rpc_url)
        .with_method(HttpMethod::POST)
        .with_header("Content-Type", "application/json")
        .with_body(body.to_string().into_bytes())
        .with_max_response_bytes(MAX_RESPONSE_BYTES)
        .with_transform(transform)
        .send()
        .await
}

/// Whether the IC refused an outcall because the raw reply was larger than `MAX_RESPONSE_BYTES`.
fn is_response_too_large(reject: &CallRejected) -> bool {
    matches!(reject.reject_code(), Ok(RejectCode::SysFatal)) && reject.reject_message().contains("size limit")
}

fn rpc_result<T: DeserializeOwned>(method: &str, response: HttpRequestResult) -> Result<Option<T>, String> {
    if response.status != 200_u16 {
        return Err(format!("{method} returned HTTP {}", response.status));
    }
    let response: RpcResponse =
        serde_json::from_slice(&response.body).map_err(|error| format!("{method} returned invalid JSON: {error}"))?;
    if let Some(error) = response.error {
        return Err(format!("{method}: {}", error.message));
    }
    if response.result.is_null() {
        return Ok(None);
    }
    serde_json::from_value(response.result)
        .map(Some)
        .map_err(|error| format!("{method} returned an unexpected result: {error}"))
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
        && let Some(result) = envelope.get_mut("result")
    {
        let objects: Vec<&mut Map<String, Value>> = if let Some(items) = result.as_array_mut() {
            items.iter_mut().filter_map(Value::as_object_mut).collect()
        } else {
            result.as_object_mut().into_iter().collect()
        };
        for object in objects {
            object.retain(|field, _| keep.split(',').any(|kept| kept == field));
        }
    }
    serde_json::to_vec(&value).ok()
}

/// Credits the caller for every finalized USDC and USDT transfer to its deposit address that was
/// not credited before, if together they reach the minimum purchase.
pub async fn claim() -> PurchaseResult {
    let buyer = payments::buyer()?;
    let config = payments_config()?;
    let stablecoins = [
        parse_address(&config.usdc_contract)?,
        parse_address(&config.usdt_contract)?,
    ];
    let address = deposit_address(&config, buyer).await?;
    check_chain(&config).await?;
    // Logs are read only from blocks at or below a finalized height read first, so none of them
    // can be reorganized away.
    let finalized = finalized_height(&config).await?;
    let mut logs: Vec<Log> = Vec::new();
    let mut from = payments::scan_start(buyer, config.start_block);
    let mut window = LOG_BLOCK_WINDOW;
    // Anyone can send a deposit address enough tiny transfers that the logs of a window no longer
    // fit in an outcall reply. Retrying the same window would then fail this account's claims
    // forever, so the window halves until the reply fits, and a single block that still does not
    // fit is skipped. Its tokens stay at the deposit address.
    while from <= finalized {
        let to = finalized.min(from.saturating_add(window - 1));
        match transfer_logs(&config, &stablecoins, &address, from, to).await? {
            Some(found) => {
                logs.extend(found);
                from = to + 1;
                window = window.saturating_mul(2).min(LOG_BLOCK_WINDOW);
            }
            None if to > from => window = (to - from).div_ceil(2),
            None => {
                ic_cdk::println!(
                    "skipped block {from} for {buyer}: its transfers to {} exceed {MAX_RESPONSE_BYTES} bytes",
                    checksummed(&address)
                );
                from = to + 1;
            }
        }
    }

    // No await from here on, so a concurrent claim cannot credit the same deposit.
    if payments::config().ethereum.as_ref() != Some(&config) {
        return Err(Error::PaymentFailed(
            "the payment config changed during the claim".to_string(),
        ));
    }
    let mut deposits = Vec::new();
    let mut credited: u128 = 0;
    for log in &logs {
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
        let key = payments::deposit_key(&parse_tx_hash(&log.transaction_hash)?, index);
        if payments::is_credited(&key) || deposits.contains(&key) {
            continue;
        }
        credited = payments::stablecoin_value(parse_quantity(&log.data)?)?
            .checked_add(credited)
            .ok_or_else(|| Error::InvalidArgument("the deposits are worth too much to credit".to_string()))?;
        deposits.push(key);
    }
    payments::credit_deposits(buyer, &deposits, credited, finalized + 1)
}

/// The USDC and USDT `Transfer` logs to `address` in blocks `from` to `to`, or `None` if the raw
/// reply is larger than an outcall may return.
async fn transfer_logs(
    config: &EthereumPayments,
    stablecoins: &[[u8; 20]; 2],
    address: &[u8; 20],
    from: u64,
    to: u64,
) -> Result<Option<Vec<Log>>, Error> {
    let filter = json!({
        "address": stablecoins.map(|contract| format!("0x{}", hex::encode(contract))),
        "topics": [TRANSFER_TOPIC, null, address_topic(address)],
        "fromBlock": format!("{from:#x}"),
        "toBlock": format!("{to:#x}"),
    });
    match post(config, "eth_getLogs", json!([filter]), keeping(&LOG_FIELDS)).await {
        Ok(response) => rpc_result("eth_getLogs", response)
            .map(Option::unwrap_or_default)
            .map(Some)
            .map_err(Error::PaymentFailed),
        Err(CallError::CallRejected(reject)) if is_response_too_large(&reject) => Ok(None),
        Err(error) => Err(Error::PaymentFailed(format!("eth_getLogs failed: {error}"))),
    }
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
                br#"{"result":[{"data":"0x1","blockHash":"0xab","logIndex":"0x0"},{"data":"0x2"}]}"#,
                "data,logIndex"
            ),
            Some(br#"{"result":[{"data":"0x1","logIndex":"0x0"},{"data":"0x2"}]}"#.to_vec())
        );
    }

    #[test]
    fn only_an_oversized_reply_counts_as_too_large() {
        let reject = |code: RejectCode, message: &str| CallRejected::with_rejection(code as u32, message.to_string());
        assert!(is_response_too_large(&reject(
            RejectCode::SysFatal,
            "Http body exceeds size limit of 1000000 bytes."
        )));
        assert!(!is_response_too_large(&reject(
            RejectCode::SysTransient,
            "Http body exceeds size limit of 1000000 bytes."
        )));
        assert!(!is_response_too_large(&reject(
            RejectCode::SysFatal,
            "Connecting to example.com failed"
        )));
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
}
