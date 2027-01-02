//! Buying credits with stablecoins on Ethereum (USDC/USDT) or Base (USDC): each account gets one
//! shared EVM deposit address under the ledger's threshold ECDSA key. A claim names transactions, and
//! the ledger reads their receipts over JSON-RPC through HTTPS outcalls and credits the accepted
//! stablecoins sent to the caller's address once their blocks are finalized. A controller withdraws
//! tokens with transactions the ledger signs with the same key.

use candid::{Nat, Principal};
use ic_cdk_management_canister::{
    HttpMethod, HttpRequest, HttpRequestResult, TransformArgs, TransformContext, transform_context_from_query,
};
use k256::elliptic_curve::sec1::ToSec1Point;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use teevm_ledger_api::{
    BasePayments, CreditedDepositsResult, DelegatedPurchase, DelegatedPurchaseResult, DepositRootKey,
    DepositRootKeyResult, Error, EthereumPayments, PaymentChain, Purchase, PurchaseResult, Stablecoin,
    WithdrawEthRequest, WithdrawRequest, WithdrawResult, Withdrawal,
};

use crate::{
    payments::{self, ClaimedDeposit, ClaimedTransfer},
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
/// The most transactions one claim may name.
pub const MAX_CLAIM_TRANSACTIONS: usize = 20;
/// Gas for one USDC or USDT transfer, with room to spare.
const WITHDRAWAL_GAS: u64 = 100_000;
/// Gas for one plain native ETH transfer.
const ETH_TRANSFER_GAS: u64 = 21_000;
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

#[derive(Clone, PartialEq, Eq)]
struct ChainConfig {
    chain: PaymentChain,
    rpc_url: String,
    chain_id: u64,
    ecdsa_key_name: String,
    usdc_contract: String,
    usdt_contract: Option<String>,
}

impl ChainConfig {
    fn from_ethereum(ethereum: EthereumPayments) -> Self {
        Self {
            chain: PaymentChain::Ethereum,
            rpc_url: ethereum.rpc_url,
            chain_id: ethereum.chain_id,
            ecdsa_key_name: ethereum.ecdsa_key_name,
            usdc_contract: ethereum.usdc_contract,
            usdt_contract: Some(ethereum.usdt_contract),
        }
    }

    fn from_base(base: BasePayments) -> Self {
        Self {
            chain: PaymentChain::Base,
            rpc_url: base.rpc_url,
            chain_id: base.chain_id,
            ecdsa_key_name: base.ecdsa_key_name,
            usdc_contract: base.usdc_contract,
            usdt_contract: None,
        }
    }

    fn claimed_deposit(&self, tx_hash: &[u8; 32], log_index: u32) -> ClaimedDeposit {
        match self.chain {
            PaymentChain::Ethereum => ClaimedDeposit::Ethereum {
                chain_id: self.chain_id,
                key: payments::deposit_key(tx_hash, log_index),
            },
            PaymentChain::Base => ClaimedDeposit::Chain(payments::chain_deposit_key(self.chain_id, tx_hash, log_index)),
        }
    }
}

fn chain_config(chain: PaymentChain) -> Result<ChainConfig, Error> {
    let config = payments::config();
    match chain {
        PaymentChain::Ethereum => config
            .ethereum
            .map(ChainConfig::from_ethereum)
            .ok_or_else(|| Error::NotAccepted("Ethereum payments are not configured".to_string())),
        PaymentChain::Base => config
            .base
            .map(ChainConfig::from_base)
            .ok_or_else(|| Error::NotAccepted("Base payments are not configured".to_string())),
    }
}

fn deposit_key_name() -> Result<String, Error> {
    let config = payments::config();
    if let Some(ethereum) = config.ethereum {
        return Ok(ethereum.ecdsa_key_name);
    }
    if let Some(base) = config.base {
        return Ok(base.ecdsa_key_name);
    }
    Err(Error::NotAccepted("no payment chains are configured".to_string()))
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
    let point = key.to_sec1_point(false);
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

async fn deposit_address(ecdsa_key_name: &str, account: Principal) -> Result<[u8; 20], Error> {
    let public_key = payments::deposit_public_key(ecdsa_key_name, DERIVATION_TAG, account).await?;
    address_from_public_key(&public_key)
}

pub async fn caller_deposit_address() -> Result<String, Error> {
    let buyer = payments::buyer()?;
    let key_name = deposit_key_name()?;
    let address = deposit_address(&key_name, buyer).await?;
    if deposit_key_name().ok().as_deref() == Some(key_name.as_str()) {
        payments::record_deposit_address_on_issue(buyer, address, ic_cdk::api::time());
    }
    Ok(checksummed(&address))
}

pub async fn deposit_root_key() -> DepositRootKeyResult {
    let key_name = deposit_key_name()?;
    let (public_key, chain_code) = payments::deposit_root_public_key(&key_name).await?;
    Ok(DepositRootKey { public_key, chain_code })
}

/// A path segment or query value at least this long is treated as an API key when an error quotes it.
const MIN_SECRET_LEN: usize = 8;

/// Whether `byte` continues a token, so a secret that is only a prefix of a longer word stays put.
/// `.` is a boundary: a key used as its own hostname label is still removed.
fn continues_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'~')
}

/// Scheme and host of `url`. Outcall errors name this and drop the path, query, and userinfo,
/// which is where an API key sits.
fn rpc_host(url: &str) -> &str {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or(without_scheme);
    authority.rsplit_once('@').map(|(_, host)| host).unwrap_or(authority)
}

fn outcall_failure(method: &str, rpc_url: &str, detail: &str) -> String {
    let host = rpc_host(rpc_url);
    let detail = redact_endpoint(detail, rpc_url);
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
    config: &ChainConfig,
    method: &str,
    params: Value,
    keep: &[&str],
) -> Result<Option<T>, Error> {
    let transform = transform_context_from_query(TRANSFORM_METHOD.to_string(), keep.join(",").into_bytes());
    rpc_with(config, method, params, transform)
        .await
        .map_err(Error::PaymentFailed)
}

/// Makes a JSON-RPC call over HTTPS outcalls, redacting paths, queries, and API keys from
/// any error message so only the host appears.
async fn rpc_with<T: DeserializeOwned>(
    config: &ChainConfig,
    method: &str,
    params: Value,
    transform: TransformContext,
) -> Result<Option<T>, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let response = HttpRequest::new(&config.rpc_url)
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

enum ClaimCharge {
    ExistingAccount { reserved_ns: Option<u64> },
    NewAccount { reserved_ns: u64 },
}

fn parse_claim_tx_hashes(tx_hashes: &[String]) -> Result<Vec<[u8; 32]>, Error> {
    if tx_hashes.is_empty() {
        return Err(Error::NothingToClaim);
    }
    if tx_hashes.len() > MAX_CLAIM_TRANSACTIONS {
        return Err(Error::InvalidArgument(format!(
            "a claim may name at most {MAX_CLAIM_TRANSACTIONS} transactions"
        )));
    }
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(tx_hashes.len());
    for text in tx_hashes {
        let hash = parse_tx_hash(text)?;
        if !hashes.contains(&hash) {
            hashes.push(hash);
        }
    }
    Ok(hashes)
}

fn stablecoin_contracts(config: &ChainConfig) -> Result<Vec<(Stablecoin, [u8; 20])>, Error> {
    let mut stablecoins = vec![(Stablecoin::Usdc, parse_address(&config.usdc_contract)?)];
    if let Some(usdt_contract) = &config.usdt_contract {
        stablecoins.push((Stablecoin::Usdt, parse_address(usdt_contract)?));
    }
    Ok(stablecoins)
}

fn claim_config_fingerprint(config: &ChainConfig, stablecoins: &[(Stablecoin, [u8; 20])]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"teevm-credited-tx-v1");
    hasher.update(config.chain_id.to_be_bytes());
    hasher.update((config.ecdsa_key_name.len() as u64).to_be_bytes());
    hasher.update(config.ecdsa_key_name.as_bytes());
    hasher.update((stablecoins.len() as u64).to_be_bytes());
    for (_, contract) in stablecoins {
        hasher.update(contract);
    }
    hasher.finalize().into()
}

enum ClaimOutcome {
    Credited(Purchase),
    AlreadyCredited,
}

async fn verify_and_credit_deposits(
    account: Principal,
    chain: PaymentChain,
    config: &ChainConfig,
    stablecoins: &[(Stablecoin, [u8; 20])],
    config_fingerprint: [u8; 32],
    hashes: &[[u8; 32]],
    refund_claim_fee: bool,
) -> Result<ClaimOutcome, Error> {
    let address = deposit_address(&config.ecdsa_key_name, account).await?;
    check_chain(config).await?;
    let finalized = finalized_height(config).await?;
    let mut receipts = Vec::new();
    for hash in hashes {
        let receipt: Option<Receipt> = rpc(
            config,
            "eth_getTransactionReceipt",
            json!([format!("0x{}", hex::encode(hash))]),
            &RECEIPT_FIELDS,
        )
        .await?;
        receipts.extend(receipt.map(|receipt| (hash, receipt)));
    }

    if chain_config(chain).ok().as_ref() != Some(config) {
        return Err(Error::PaymentFailed(
            "the payment config changed during the claim".to_string(),
        ));
    }
    let mut deposits: Vec<ClaimedTransfer> = Vec::new();
    let mut credited: u128 = 0;
    let mut already_credited_hashes = Vec::new();
    for (hash, receipt) in &receipts {
        if receipt.status.as_deref() != Some("0x1") || u128::from(finalized) < parse_quantity(&receipt.block_number)? {
            continue;
        }
        let mut matched_logs = 0usize;
        let mut tx_already_credited_logs = 0usize;
        for log in &receipt.logs {
            if log.removed
                || log.topics.len() != 3
                || !log.topics[0].eq_ignore_ascii_case(TRANSFER_TOPIC)
                || !log.topics[2].eq_ignore_ascii_case(&address_topic(&address))
            {
                continue;
            }
            let Some((asset, _)) = stablecoins
                .iter()
                .find(|(_, contract)| same_address(&log.address, contract))
                .copied()
            else {
                continue;
            };
            matched_logs += 1;
            let index = u32::try_from(parse_quantity(&log.log_index)?)
                .map_err(|_| Error::PaymentFailed(format!("log index {} is out of range", log.log_index)))?;
            let key = config.claimed_deposit(hash, index);
            if payments::is_credited(&key) {
                tx_already_credited_logs += 1;
                continue;
            }
            if deposits.iter().any(|entry| entry.deposit == key) {
                continue;
            }
            let token_amount = parse_quantity(&log.data)?;
            let transfer_credited = payments::stablecoin_value(token_amount)?;
            credited = transfer_credited
                .checked_add(credited)
                .ok_or_else(|| Error::InvalidArgument("the deposits are worth too much to credit".to_string()))?;
            deposits.push(ClaimedTransfer {
                deposit: key,
                chain: config.chain,
                asset,
                token_amount,
                credited: transfer_credited,
                log_index: index,
            });
        }
        if matched_logs > 0 && tx_already_credited_logs == matched_logs {
            already_credited_hashes.push(**hash);
        }
    }
    for hash in &already_credited_hashes {
        payments::record_credited_tx_account(config_fingerprint, *hash, account);
    }
    if credited == 0 && already_credited_hashes.len() == hashes.len() {
        if refund_claim_fee {
            crate::credit_existing(account, crate::CLAIM_FEE)?;
        }
        return Ok(ClaimOutcome::AlreadyCredited);
    }
    let purchase =
        payments::credit_claimed_deposits(account, address, &deposits, ic_cdk::api::time(), refund_claim_fee)?;
    for deposit in &deposits {
        payments::record_credited_tx_account(config_fingerprint, deposit.tx_hash(), account);
    }
    Ok(ClaimOutcome::Credited(purchase))
}

/// Returns the subset of `tx_hashes` that are already recorded as credited to `account` on `chain`
/// in `MemoryId(11)`. Makes no HTTPS outcalls and consumes no delegated-claim rate-limit slots.
pub fn credited_for_on(account: Principal, chain: PaymentChain, tx_hashes: Vec<String>) -> CreditedDepositsResult {
    if account == Principal::anonymous() {
        return Err(Error::InvalidArgument(
            "cannot query credited deposits for the anonymous principal".to_string(),
        ));
    }
    let config = chain_config(chain)?;
    let hashes = parse_claim_tx_hashes(&tx_hashes)?;
    let stablecoins = stablecoin_contracts(&config)?;
    let config_fingerprint = claim_config_fingerprint(&config, &stablecoins);
    let credited = hashes
        .into_iter()
        .filter(|hash| payments::is_tx_credited_to(config_fingerprint, hash, account))
        .map(|hash| format!("0x{}", hex::encode(hash)))
        .collect();
    Ok(credited)
}

/// Credits the caller for finalized stablecoin transfers to its deposit address on `chain` in
/// `tx_hashes` once each if their total reaches the minimum purchase. Validates `tx_hashes` before
/// any debit, rate-limit check, or outcall. Waives `POINTLESS_CLAIM_FEE` when every submitted
/// transaction is valid, finalized, and all matching transfers to the caller's deposit address
/// were already credited to the caller (zero outcalls when already recorded locally, or refunded
/// on a concurrent race). Debits `POINTLESS_CLAIM_FEE` from an existing account before outcalls
/// and refunds it when any transfer is credited; gates claims without enough prepaid balance to
/// cover `POINTLESS_CLAIM_FEE` (brand-new accounts and underfunded existing accounts) with the
/// per-principal cooldown and global rate limit, refunding the slot on a qualifying credit or an
/// already-credited race.
pub async fn claim_on(chain: PaymentChain, tx_hashes: Vec<String>) -> PurchaseResult {
    let buyer = payments::buyer()?;
    let config = chain_config(chain)?;
    let hashes = parse_claim_tx_hashes(&tx_hashes)?;
    let stablecoins = stablecoin_contracts(&config)?;
    let config_fingerprint = claim_config_fingerprint(&config, &stablecoins);
    if hashes
        .iter()
        .all(|hash| payments::is_tx_credited_to(config_fingerprint, hash, buyer))
    {
        return Err(Error::NothingToClaim);
    }
    let outcalls = 2 + hashes.len() as u64;
    let claim_charge = match crate::balance_i64(buyer) {
        Some(balance) if balance >= crate::CLAIM_FEE => {
            crate::charge_pointless_claim(buyer)?;
            ClaimCharge::ExistingAccount { reserved_ns: None }
        }
        Some(balance) => {
            if balance.checked_sub(crate::CLAIM_FEE).is_none() {
                return Err(Error::InvalidArgument(
                    "the pointless-claim fee would not fit in a 64-bit balance".to_string(),
                ));
            }
            let reserved_ns = payments::acquire_new_account_claim_slot(buyer, ic_cdk::api::time(), outcalls)?;
            crate::charge_pointless_claim(buyer)?;
            ClaimCharge::ExistingAccount {
                reserved_ns: Some(reserved_ns),
            }
        }
        None => {
            let reserved_ns = payments::acquire_new_account_claim_slot(buyer, ic_cdk::api::time(), outcalls)?;
            ClaimCharge::NewAccount { reserved_ns }
        }
    };
    let refund_claim_fee = matches!(claim_charge, ClaimCharge::ExistingAccount { .. });
    let outcome = verify_and_credit_deposits(
        buyer,
        chain,
        &config,
        &stablecoins,
        config_fingerprint,
        &hashes,
        refund_claim_fee,
    )
    .await;
    if outcome.is_ok() {
        let reserved_ns = match claim_charge {
            ClaimCharge::ExistingAccount { reserved_ns } => reserved_ns,
            ClaimCharge::NewAccount { reserved_ns } => Some(reserved_ns),
        };
        if let Some(reserved_ns) = reserved_ns {
            payments::refund_new_account_claim_slot(buyer, reserved_ns);
        }
    }
    match outcome? {
        ClaimOutcome::Credited(purchase) => Ok(purchase),
        ClaimOutcome::AlreadyCredited => Err(Error::NothingToClaim),
    }
}

/// Who authorized a delegated claim call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegatedCaller {
    Controller,
    Claimer,
}

/// Delegated variant of [`claim_on`] for a controller or the configured claimer: verifies finalized
/// transfers to `account`'s deposit address and credits them atomically without charging
/// `POINTLESS_CLAIM_FEE` or touching the self-serve rate limiter. Uncached calls from the
/// configured claimer are bounded by the delegated-claim GCRA rate limiter to cap HTTPS outcall
/// cycles. Returns only the credited amount so the claimer does not learn the account's private
/// balance.
pub async fn claim_for_on(
    caller: DelegatedCaller,
    account: Principal,
    chain: PaymentChain,
    tx_hashes: Vec<String>,
) -> DelegatedPurchaseResult {
    if account == Principal::anonymous() {
        return Err(Error::InvalidArgument(
            "the anonymous principal cannot hold credits".to_string(),
        ));
    }
    let config = chain_config(chain)?;
    let hashes = parse_claim_tx_hashes(&tx_hashes)?;
    let stablecoins = stablecoin_contracts(&config)?;
    let config_fingerprint = claim_config_fingerprint(&config, &stablecoins);
    if hashes
        .iter()
        .all(|hash| payments::is_tx_credited_to(config_fingerprint, hash, account))
    {
        return Err(Error::NothingToClaim);
    }
    if caller == DelegatedCaller::Claimer {
        let outcalls = 2 + hashes.len() as u64;
        payments::acquire_delegated_claim_slot(account, ic_cdk::api::time(), outcalls)?;
    }
    match verify_and_credit_deposits(
        account,
        chain,
        &config,
        &stablecoins,
        config_fingerprint,
        &hashes,
        false,
    )
    .await?
    {
        ClaimOutcome::Credited(purchase) => Ok(DelegatedPurchase {
            credited: purchase.credited,
        }),
        ClaimOutcome::AlreadyCredited => Err(Error::NothingToClaim),
    }
}

async fn finalized_height(config: &ChainConfig) -> Result<u64, Error> {
    let block: Block = rpc(config, "eth_getBlockByNumber", json!(["finalized", false]), &["number"])
        .await?
        .ok_or_else(|| Error::PaymentFailed("the endpoint has no finalized block".to_string()))?;
    u64::try_from(parse_quantity(&block.number)?)
        .map_err(|_| Error::PaymentFailed(format!("block {} is out of range", block.number)))
}

async fn check_chain(config: &ChainConfig) -> Result<(), Error> {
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

async fn eth_balance(config: &ChainConfig, address: &[u8; 20]) -> Result<u128, Error> {
    let balance: String = rpc(
        config,
        "eth_getBalance",
        json!([format!("0x{}", hex::encode(address)), "latest"]),
        &[],
    )
    .await?
    .ok_or_else(|| Error::PaymentFailed("eth_getBalance returned nothing".to_string()))?;
    parse_quantity(&balance)
}

fn validate_eoa_code(code: &str, address: &[u8; 20]) -> Result<(), Error> {
    let digits = code
        .strip_prefix("0x")
        .ok_or_else(|| Error::PaymentFailed("eth_getCode returned invalid bytecode".to_string()))?;
    if !digits.len().is_multiple_of(2) || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::PaymentFailed(
            "eth_getCode returned invalid bytecode".to_string(),
        ));
    }
    if !digits.is_empty() {
        return Err(Error::InvalidArgument(format!(
            "recipient {} has contract code; withdraw_eth supports externally owned accounts only",
            checksummed(address)
        )));
    }
    Ok(())
}

async fn require_eoa(config: &ChainConfig, address: &[u8; 20]) -> Result<(), Error> {
    let code: String = rpc(
        config,
        "eth_getCode",
        json!([format!("0x{}", hex::encode(address)), "latest"]),
        &[],
    )
    .await?
    .ok_or_else(|| Error::PaymentFailed("eth_getCode returned nothing".to_string()))?;
    validate_eoa_code(&code, address)
}

fn validate_withdrawal_target(account: Principal, to: &str) -> Result<[u8; 20], Error> {
    let to = parse_address(to)?;
    if to == [0; 20] {
        return Err(Error::InvalidArgument(
            "refusing to send to the zero address".to_string(),
        ));
    }
    if account == Principal::anonymous() {
        return Err(Error::InvalidArgument(
            "the anonymous principal has no deposit address".to_string(),
        ));
    }
    Ok(to)
}

fn validate_fees(max_fee_per_gas: &Nat, max_priority_fee_per_gas: &Nat) -> Result<(u128, u128), Error> {
    let max_fee_per_gas = natural("max_fee_per_gas", max_fee_per_gas)?;
    let max_priority_fee_per_gas = natural("max_priority_fee_per_gas", max_priority_fee_per_gas)?;
    if max_priority_fee_per_gas > max_fee_per_gas {
        return Err(Error::InvalidArgument(
            "max_priority_fee_per_gas exceeds max_fee_per_gas".to_string(),
        ));
    }
    Ok((max_fee_per_gas, max_priority_fee_per_gas))
}

fn eth_max_gas_cost(max_fee_per_gas: u128) -> Result<u128, Error> {
    if max_fee_per_gas == 0 {
        return Err(Error::InvalidArgument("max_fee_per_gas must be positive".to_string()));
    }
    u128::from(ETH_TRANSFER_GAS)
        .checked_mul(max_fee_per_gas)
        .ok_or_else(|| Error::InvalidArgument("max_fee_per_gas is too large".to_string()))
}

fn eth_sweep_value(balance: u128, max_gas_cost: u128, from: &[u8; 20]) -> Result<u128, Error> {
    if balance <= max_gas_cost {
        return Err(Error::PaymentFailed(format!(
            "deposit address {} balance {balance} wei does not exceed max gas cost {max_gas_cost} wei",
            checksummed(from)
        )));
    }
    Ok(balance - max_gas_cost)
}

async fn sign_and_send(
    config: &ChainConfig,
    account: Principal,
    public_key: &[u8],
    from: &[u8; 20],
    transaction: &Eip1559Transaction,
) -> WithdrawResult {
    let signature = payments::sign_with_deposit_key(
        &config.ecdsa_key_name,
        DERIVATION_TAG,
        account,
        transaction.signing_hash(),
    )
    .await?;
    let raw = transaction
        .signed(&signature, public_key)
        .map_err(Error::PaymentFailed)?;
    let tx_hash = format!("0x{}", hex::encode(keccak256(&raw)));
    let send = transform_context_from_query(SEND_TRANSFORM_METHOD.to_string(), Vec::new());
    rpc_with::<Value>(
        config,
        "eth_sendRawTransaction",
        json!([format!("0x{}", hex::encode(&raw))]),
        send,
    )
    .await
    .map_err(|reason| {
        Error::PaymentFailed(format!(
            "transaction {tx_hash} with nonce {}: {reason}",
            transaction.nonce
        ))
    })?;
    Ok(Withdrawal {
        from: checksummed(from),
        tx_hash,
    })
}

/// Sends `request.amount` of an accepted stablecoin from `request.account`'s deposit address to
/// `request.to` on the requested chain (defaulting to Ethereum), in a transaction signed with the
/// deposit key. Returns once a node takes the transaction; its receipt shows whether the transfer
/// succeeded.
pub async fn withdraw(request: WithdrawRequest) -> WithdrawResult {
    let chain = request.chain.unwrap_or(PaymentChain::Ethereum);
    let config = chain_config(chain)?;
    let token_contract = match request.token {
        Stablecoin::Usdc => config.usdc_contract.as_str(),
        Stablecoin::Usdt => config
            .usdt_contract
            .as_deref()
            .ok_or_else(|| Error::InvalidArgument("USDT is not supported on Base".to_string()))?,
    };
    let token = parse_address(token_contract)?;
    let to = validate_withdrawal_target(request.account, &request.to)?;
    let amount = natural("amount", &request.amount)?;
    if amount == 0 {
        return Err(Error::InvalidArgument("amount must be positive".to_string()));
    }
    let (max_fee_per_gas, max_priority_fee_per_gas) =
        validate_fees(&request.max_fee_per_gas, &request.max_priority_fee_per_gas)?;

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
        value: 0,
        data: erc20_transfer(&to, amount),
    };
    sign_and_send(&config, request.account, &public_key, &from, &transaction).await
}

/// Sweeps native ETH from `request.account`'s deposit address to an externally owned account
/// `request.to`: verifies `request.to` has empty bytecode via `eth_getCode`, reads the deposit
/// address's `"latest"` balance, subtracts `21_000 * request.max_fee_per_gas`, refuses before
/// signing if nothing remains, and signs and broadcasts an EIP-1559 21,000-gas transfer.
pub async fn withdraw_eth(request: WithdrawEthRequest) -> WithdrawResult {
    let config = chain_config(PaymentChain::Ethereum)?;
    let to = validate_withdrawal_target(request.account, &request.to)?;
    let (max_fee_per_gas, max_priority_fee_per_gas) =
        validate_fees(&request.max_fee_per_gas, &request.max_priority_fee_per_gas)?;
    let max_gas_cost = eth_max_gas_cost(max_fee_per_gas)?;

    let public_key = payments::deposit_public_key(&config.ecdsa_key_name, DERIVATION_TAG, request.account).await?;
    let from = address_from_public_key(&public_key)?;
    check_chain(&config).await?;
    require_eoa(&config, &to).await?;
    let balance = eth_balance(&config, &from).await?;
    let value = eth_sweep_value(balance, max_gas_cost, &from)?;
    let transaction = Eip1559Transaction {
        chain_id: config.chain_id,
        nonce: request.nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit: ETH_TRANSFER_GAS,
        to,
        value,
        data: Vec::new(),
    };
    sign_and_send(&config, request.account, &public_key, &from, &transaction).await
}

#[cfg(test)]
mod tests {
    use candid::Nat;

    use super::*;

    #[test]
    fn addresses_match_known_keys() {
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

        let detail = format!("Failed to directly connect to {url}: timed out, key {key}");
        let sanitized = redact_endpoint(&detail, &url);
        assert!(!sanitized.contains(key), "{sanitized}");
        assert!(sanitized.contains("eth-mainnet.g.alchemy.com"), "{sanitized}");

        let dotted = "ab.cd~ef12";
        let dotted_url = format!("https://rpc.example/{dotted}");
        let hidden = redact_endpoint(&format!("host/{dotted}/tail and ab%2Ecd%7Eef12"), &dotted_url);
        assert!(!hidden.contains(dotted), "{hidden}");
        assert!(!hidden.contains("ab%2Ecd%7Eef12"), "{hidden}");

        let base_url = format!("https://base-mainnet.g.alchemy.com/v2/{key}");
        let base_sanitized = outcall_failure("eth_chainId", &base_url, &format!("POST {base_url} timed out"));
        assert!(!base_sanitized.contains(key), "{base_sanitized}");
        assert!(
            base_sanitized.contains("base-mainnet.g.alchemy.com"),
            "{base_sanitized}"
        );
    }

    #[test]
    fn base_mainnet_usdc_constant_matches_eip_55() {
        let parsed = parse_address(teevm_ledger_api::BASE_USDC_CONTRACT).unwrap();
        assert_eq!(checksummed(&parsed), teevm_ledger_api::BASE_USDC_CONTRACT);
        assert_eq!(teevm_ledger_api::BASE_CHAIN_ID, 8453);
    }

    #[test]
    fn claim_tx_hashes_are_validated_and_deduplicated() {
        assert_eq!(parse_claim_tx_hashes(&[]), Err(Error::NothingToClaim));
        assert!(matches!(
            parse_claim_tx_hashes(&["0x12".to_string()]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            parse_claim_tx_hashes(&["ab".repeat(32)]),
            Err(Error::InvalidArgument(_))
        ));

        let hash_a = format!("0x{}", "aa".repeat(32));
        let hash_b = format!("0x{}", "bb".repeat(32));
        let parsed = parse_claim_tx_hashes(&[hash_a.clone(), hash_b.clone(), hash_a.clone()]).unwrap();
        assert_eq!(parsed, vec![[0xaa; 32], [0xbb; 32]]);

        let too_many: Vec<String> = (0..=MAX_CLAIM_TRANSACTIONS).map(|_| hash_a.clone()).collect();
        assert!(matches!(
            parse_claim_tx_hashes(&too_many),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn eth_max_gas_cost_rejects_zero_and_overflow() {
        assert!(matches!(eth_max_gas_cost(0), Err(Error::InvalidArgument(_))));
        assert_eq!(eth_max_gas_cost(1), Ok(u128::from(ETH_TRANSFER_GAS)));
        assert_eq!(eth_max_gas_cost(10_000_000_000), Ok(210_000_000_000_000));
        let max_valid = u128::MAX / u128::from(ETH_TRANSFER_GAS);
        assert_eq!(
            eth_max_gas_cost(max_valid),
            Ok(max_valid * u128::from(ETH_TRANSFER_GAS))
        );
        assert!(matches!(
            eth_max_gas_cost(max_valid + 1),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn eth_sweep_value_requires_balance_above_gas_cost() {
        let from = parse_address("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf").unwrap();
        let gas_cost = 210_000_000_000_000_u128;
        assert!(matches!(
            eth_sweep_value(0, gas_cost, &from),
            Err(Error::PaymentFailed(_))
        ));
        assert!(matches!(
            eth_sweep_value(gas_cost - 1, gas_cost, &from),
            Err(Error::PaymentFailed(_))
        ));
        assert!(matches!(
            eth_sweep_value(gas_cost, gas_cost, &from),
            Err(Error::PaymentFailed(_))
        ));
        assert_eq!(eth_sweep_value(gas_cost + 1, gas_cost, &from), Ok(1));
        assert_eq!(
            eth_sweep_value(1_000_000_000_000_000_000, gas_cost, &from),
            Ok(999_790_000_000_000_000)
        );
    }

    #[test]
    fn withdrawal_validation_rejects_bad_targets_and_fees() {
        let alice = Principal::self_authenticating([1]);
        let treasury = "0x000000000000000000000000000000000000dEaD";
        assert!(validate_withdrawal_target(alice, treasury).is_ok());
        assert!(matches!(
            validate_withdrawal_target(alice, "0x0000000000000000000000000000000000000000"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_withdrawal_target(alice, "treasury"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_withdrawal_target(alice, "0x1234"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_withdrawal_target(Principal::anonymous(), treasury),
            Err(Error::InvalidArgument(_))
        ));

        assert_eq!(validate_fees(&Nat::from(10_u64), &Nat::from(1_u64)), Ok((10, 1)));
        assert_eq!(validate_fees(&Nat::from(10_u64), &Nat::from(10_u64)), Ok((10, 10)));
        assert!(matches!(
            validate_fees(&Nat::from(10_u64), &Nat::from(11_u64)),
            Err(Error::InvalidArgument(_))
        ));
        let over_u128 = Nat::from(u128::MAX) + Nat::from(1_u64);
        assert!(matches!(
            validate_fees(&over_u128, &Nat::from(0_u64)),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn eoa_code_check_accepts_empty_and_rejects_contracts_and_malformed() {
        let to = parse_address("0x000000000000000000000000000000000000dEaD").unwrap();
        assert_eq!(validate_eoa_code("0x", &to), Ok(()));
        assert!(matches!(
            validate_eoa_code("0x6000", &to),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_eoa_code("0xef01001111111111111111111111111111111111111111", &to),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(validate_eoa_code("", &to), Err(Error::PaymentFailed(_))));
        assert!(matches!(validate_eoa_code("0x0", &to), Err(Error::PaymentFailed(_))));
        assert!(matches!(validate_eoa_code("0xzz", &to), Err(Error::PaymentFailed(_))));
    }

    #[test]
    fn claim_config_fingerprint_changes_with_matching_settings_and_ignores_rpc_url() {
        let base = ChainConfig {
            rpc_url: "https://rpc-a.example/v2/key1".to_string(),
            chain_id: 1,
            ecdsa_key_name: "key_1".to_string(),
            usdc_contract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48".to_string(),
            usdt_contract: Some("0xdAC17F958D2ee523a2206206994597C13D831ec7".to_string()),
            chain: PaymentChain::Ethereum,
        };
        let fp = |cfg: &ChainConfig| claim_config_fingerprint(cfg, &stablecoin_contracts(cfg).unwrap());

        let base_fp = fp(&base);
        let rpc_and_case = ChainConfig {
            rpc_url: "https://rpc-b.example/v2/key2".to_string(),
            usdc_contract: base.usdc_contract.to_ascii_lowercase(),
            usdt_contract: base.usdt_contract.as_ref().map(|s| s.to_ascii_lowercase()),
            ..base.clone()
        };
        assert_eq!(base_fp, fp(&rpc_and_case));

        let mut changed_usdc = base.clone();
        changed_usdc.usdc_contract = "0x1000000000000000000000000000000000000003".to_string();
        assert_ne!(base_fp, fp(&changed_usdc));

        let mut changed_usdt = base.clone();
        changed_usdt.usdt_contract = Some("0x1000000000000000000000000000000000000003".to_string());
        assert_ne!(base_fp, fp(&changed_usdt));

        let mut changed_key = base.clone();
        changed_key.ecdsa_key_name = "key_2".to_string();
        assert_ne!(base_fp, fp(&changed_key));

        let mut changed_chain = base.clone();
        changed_chain.chain_id = 8453;
        assert_ne!(base_fp, fp(&changed_chain));
    }
}
