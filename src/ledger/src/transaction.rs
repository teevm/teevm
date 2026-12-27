//! EIP-1559 Ethereum transactions: RLP encoding, the hash to sign, and the signed form.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha3::{Digest, Keccak256};

const EIP_1559_TYPE: u8 = 0x02;
/// keccak256("transfer(address,uint256)")[..4].
const TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// An EIP-1559 transaction.
pub struct Eip1559Transaction {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
}

impl Eip1559Transaction {
    fn fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_uint(self.chain_id.into()),
            rlp_uint(self.nonce.into()),
            rlp_uint(self.max_priority_fee_per_gas),
            rlp_uint(self.max_fee_per_gas),
            rlp_uint(self.gas_limit.into()),
            rlp_bytes(&self.to),
            rlp_uint(self.value),
            rlp_bytes(&self.data),
            rlp_list(&[]),
        ]
    }

    pub fn signing_hash(&self) -> [u8; 32] {
        keccak256(&typed(&rlp_list(&self.fields())))
    }

    /// Encodes the signed EIP-1559 transaction from a 64-byte `r ‖ s` signature of
    /// [`Self::signing_hash`] by `public_key`, normalizing `s` to low-S and recovering the y-parity
    /// bit against `public_key`.
    pub fn signed(&self, signature: &[u8], public_key: &[u8]) -> Result<Vec<u8>, String> {
        let signature = Signature::from_slice(signature).map_err(|error| format!("bad signature: {error}"))?;
        let signature = signature.normalize_s();
        let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|error| format!("bad public key: {error}"))?;
        let hash = self.signing_hash();
        let parity = (0..=1)
            .find(|&id| {
                RecoveryId::from_byte(id)
                    .and_then(|id| VerifyingKey::recover_from_prehash(&hash, &signature, id).ok())
                    .is_some_and(|recovered| recovered == key)
            })
            .ok_or_else(|| "the signature does not match the public key".to_string())?;
        let (r, s) = signature.split_bytes();
        let mut fields = self.fields();
        fields.extend([rlp_uint(parity.into()), rlp_bytes(strip(&r)), rlp_bytes(strip(&s))]);
        Ok(typed(&rlp_list(&fields)))
    }
}

/// Calldata for ERC-20 `transfer(to, amount)`.
pub fn erc20_transfer(to: &[u8; 20], amount: u128) -> Vec<u8> {
    let mut data = TRANSFER_SELECTOR.to_vec();
    data.extend([0; 12]);
    data.extend(to);
    data.extend([0; 16]);
    data.extend(amount.to_be_bytes());
    data
}

pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

fn typed(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![EIP_1559_TYPE];
    bytes.extend(payload);
    bytes
}

fn strip(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    &bytes[zeros..]
}

fn rlp_uint(value: u128) -> Vec<u8> {
    rlp_bytes(strip(&value.to_be_bytes()))
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if let [byte] = bytes
        && *byte < 0x80
    {
        return vec![*byte];
    }
    let mut encoded = rlp_length(0x80, bytes.len());
    encoded.extend(bytes);
    encoded
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload = items.concat();
    let mut encoded = rlp_length(0xc0, payload.len());
    encoded.extend(payload);
    encoded
}

fn rlp_length(offset: u8, length: usize) -> Vec<u8> {
    if length <= 55 {
        return vec![offset + length as u8];
    }
    let length = strip(&length.to_be_bytes()).to_vec();
    let mut prefix = vec![offset + 55 + length.len() as u8];
    prefix.extend(length);
    prefix
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};

    use super::*;

    #[test]
    fn rlp_matches_the_specification_examples() {
        assert_eq!(rlp_bytes(b"dog"), b"\x83dog");
        assert_eq!(rlp_list(&[rlp_bytes(b"cat"), rlp_bytes(b"dog")]), b"\xc8\x83cat\x83dog");
        assert_eq!(rlp_bytes(b""), [0x80]);
        assert_eq!(rlp_list(&[]), [0xc0]);
        assert_eq!(rlp_uint(0), [0x80]);
        assert_eq!(rlp_uint(15), [0x0f]);
        assert_eq!(rlp_uint(1024), [0x82, 0x04, 0x00]);
        let long = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit";
        assert_eq!(rlp_bytes(long), [&[0xb8, 0x38][..], long].concat());
        assert_eq!(rlp_list(&[rlp_bytes(long)])[..3], [0xf8, 0x3a, 0xb8]);
    }

    /// The transaction and signature anvil produced with `eth_signTransaction` from its first dev
    /// account, whose private key is public.
    #[test]
    fn signed_transactions_match_anvil() {
        let key = SigningKey::from_slice(
            &hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80").unwrap(),
        )
        .unwrap();
        let public_key = key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
        let mut to = [0; 20];
        to[18..].copy_from_slice(&[0xde, 0xad]);
        let token = crate::ethereum::parse_address("0x1000000000000000000000000000000000000001").unwrap();
        let transaction = Eip1559Transaction {
            chain_id: 31337,
            nonce: 0,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 10_000_000_000,
            gas_limit: 100_000,
            to: token,
            value: 0,
            data: erc20_transfer(&to, 25_000_000),
        };
        let signature: Signature = key.sign_prehash(&transaction.signing_hash()).unwrap();

        let expected = "02f8b3827a6980843b9aca008502540be400830186a0941000000000000000000000000000000000000001\
            80b844a9059cbb000000000000000000000000000000000000000000000000000000000000dead00000000000000000\
            000000000000000000000000000000000000000017d7840c080a0a6968b47a034dba3108473993964b4647c975c0f00\
            3876a699c1f5b6ca0249f1a00a2003a2328ee33d4a0dd355214907749fd70ca88a77df502db48c359197331d";
        let signed = transaction.signed(&signature.to_bytes(), &public_key).unwrap();
        assert_eq!(hex::encode(&signed), expected);

        let (r, s) = signature.split_scalars();
        let high_s = Signature::from_scalars(r, -s).unwrap();
        assert_eq!(
            transaction.signed(&high_s.to_bytes(), &public_key).unwrap(),
            signed,
            "a high-s signature is normalized"
        );
        let other_key = SigningKey::from_slice(&[7; 32])
            .unwrap()
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        assert!(transaction.signed(&signature.to_bytes(), &other_key).is_err());
    }

    #[test]
    fn native_eth_transfer_encodes_value_and_empty_data() {
        let key = SigningKey::from_slice(
            &hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80").unwrap(),
        )
        .unwrap();
        let public_key = key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
        let to = crate::ethereum::parse_address("0x000000000000000000000000000000000000dEaD").unwrap();
        let value = 1_000_000_000_000_000_000_u128 - 21_000 * 10_000_000_000;
        let transaction = Eip1559Transaction {
            chain_id: 31337,
            nonce: 1,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 10_000_000_000,
            gas_limit: 21_000,
            to,
            value,
            data: Vec::new(),
        };
        let fields = transaction.fields();
        assert_eq!(fields[4], rlp_uint(21_000));
        assert_eq!(fields[6], rlp_uint(value));
        assert_eq!(fields[7], [0x80]);

        let signature: Signature = key.sign_prehash(&transaction.signing_hash()).unwrap();
        let signed = transaction.signed(&signature.to_bytes(), &public_key).unwrap();
        assert_eq!(signed[0], EIP_1559_TYPE);

        let (r, s) = signature.split_scalars();
        let high_s = Signature::from_scalars(r, -s).unwrap();
        assert_eq!(transaction.signed(&high_s.to_bytes(), &public_key).unwrap(), signed);

        let zero_value = Eip1559Transaction {
            value: 0,
            ..transaction
        };
        assert_ne!(
            zero_value.signing_hash(),
            Eip1559Transaction { value: 1, ..zero_value }.signing_hash()
        );
    }
}
