//! Buying credits with BTC: each account gets a P2WPKH deposit address under the ledger's threshold
//! ECDSA key, and a claim credits every confirmed output there that was not credited before.

use bech32::{
    hrp::{BC, BCRT, TB},
    segwit,
};
use candid::Principal;
use ic_cdk_bitcoin_canister::{GetUtxosRequest, Utxo, UtxosFilterInRequest, bitcoin_get_utxos};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use teevm_ledger_api::{Asset, BitcoinNetwork, BitcoinPayments, Error, PurchaseResult};

use crate::payments::{self, BITCOIN, DepositKey};

const DERIVATION_TAG: &[u8] = b"btc-deposit";

fn payments_config() -> Result<BitcoinPayments, Error> {
    payments::config()
        .bitcoin
        .ok_or_else(|| Error::NotAccepted("Bitcoin payments are not configured".to_string()))
}

/// Native SegWit v0 address of a compressed secp256k1 public key.
pub fn p2wpkh_address(network: BitcoinNetwork, public_key: &[u8]) -> String {
    let hrp = match network {
        BitcoinNetwork::Mainnet => BC,
        BitcoinNetwork::Testnet => TB,
        BitcoinNetwork::Regtest => BCRT,
    };
    let key_hash = Ripemd160::digest(Sha256::digest(public_key));
    segwit::encode_v0(hrp, &key_hash).expect("a 20-byte witness program encodes")
}

async fn deposit_address(config: &BitcoinPayments, account: Principal) -> Result<String, Error> {
    let public_key = payments::deposit_public_key(&config.ecdsa_key_name, DERIVATION_TAG, account).await?;
    Ok(p2wpkh_address(config.network, &public_key))
}

pub async fn caller_deposit_address() -> Result<String, Error> {
    let buyer = payments::buyer()?;
    deposit_address(&payments_config()?, buyer).await
}

/// Credits the caller for every output at its deposit address with at least `min_confirmations`
/// that was not credited before.
pub async fn claim() -> PurchaseResult {
    let buyer = payments::buyer()?;
    let config = payments_config()?;
    let rate = payments::rate(Asset::Btc)?;
    let address = deposit_address(&config, buyer).await?;

    let mut utxos = Vec::new();
    let mut filter = UtxosFilterInRequest::MinConfirmations(config.min_confirmations);
    loop {
        let request = GetUtxosRequest {
            address: address.clone(),
            network: network(config.network).into(),
            filter: Some(filter),
        };
        let response = bitcoin_get_utxos(&request)
            .await
            .map_err(|error| Error::PaymentFailed(format!("reading Bitcoin deposits failed: {error}")))?;
        utxos.extend(response.utxos);
        match response.next_page {
            Some(page) => filter = UtxosFilterInRequest::Page(page),
            None => break,
        }
    }

    // No await from here on, so a concurrent claim cannot credit the same outputs.
    let (deposits, credited) = uncredited(&utxos, rate)?;
    payments::credit_deposits(buyer, &deposits, credited)
}

fn uncredited(utxos: &[Utxo], rate: u128) -> Result<(Vec<DepositKey>, u128), Error> {
    let mut deposits = Vec::new();
    let mut credited: u128 = 0;
    for utxo in utxos {
        let txid: [u8; 32] = utxo.outpoint.txid.into();
        let key = payments::deposit_key(BITCOIN, &txid, utxo.outpoint.vout);
        if payments::is_credited(&key) || deposits.contains(&key) {
            continue;
        }
        let value = payments::picodollars(u128::from(utxo.value), rate, Asset::Btc.decimals())
            .and_then(|value| credited.checked_add(value))
            .ok_or_else(|| Error::InvalidArgument("the deposits are worth too much to credit".to_string()))?;
        credited = value;
        deposits.push(key);
    }
    Ok((deposits, credited))
}

fn network(network: BitcoinNetwork) -> ic_cdk_bitcoin_canister::Network {
    match network {
        BitcoinNetwork::Mainnet => ic_cdk_bitcoin_canister::Network::Mainnet,
        BitcoinNetwork::Testnet => ic_cdk_bitcoin_canister::Network::Testnet,
        BitcoinNetwork::Regtest => ic_cdk_bitcoin_canister::Network::Regtest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2wpkh_matches_bip173() {
        // The public key and address of BIP 173's P2WPKH example.
        let public_key = hex::decode("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798").unwrap();
        assert_eq!(
            p2wpkh_address(BitcoinNetwork::Mainnet, &public_key),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        );
        assert_eq!(
            p2wpkh_address(BitcoinNetwork::Testnet, &public_key),
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        );
        assert!(
            p2wpkh_address(BitcoinNetwork::Regtest, &public_key).starts_with("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7k")
        );
    }
}
