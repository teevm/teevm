#![allow(dead_code)]

use fn_dsa::{
    DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use ic_certification::hash_tree::{HashTree, HashTreeNode, fork, label, leaf};
use ic_verify_bls_signature::PrivateKey;
use rand_chacha_03::ChaCha20Rng;
use rand_chacha_03::rand_core::SeedableRng as _;
use teevm_core::{Principal, ROOT_KEY_LEN, RootKey, attestation_key_hash};

pub const DOMAIN: &[u8; 14] = b"\x0Dic-state-root";
pub const DER_PREFIX: &[u8; 37] =
    b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";
pub const SELF_DESCRIBED_TAG: u64 = 55799;
pub const NOW: u128 = 1_700_000_000_000_000_000;

/// CBOR data item, encoded with definite lengths and the shortest head.
#[derive(Clone, Debug)]
pub enum Cbor {
    Unsigned(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Tag(u64, Box<Cbor>),
    Raw(Vec<u8>),
}

impl Cbor {
    pub fn bytes(data: &[u8]) -> Self {
        Self::Bytes(data.to_vec())
    }

    pub fn text(text: &str) -> Self {
        Self::Text(text.to_string())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Unsigned(value) => out.extend(head(0, *value)),
            Self::Bytes(data) => {
                out.extend(head(2, data.len() as u64));
                out.extend_from_slice(data);
            }
            Self::Text(text) => {
                out.extend(head(3, text.len() as u64));
                out.extend_from_slice(text.as_bytes());
            }
            Self::Array(items) => {
                out.extend(head(4, items.len() as u64));
                items.iter().for_each(|item| item.write(out));
            }
            Self::Map(entries) => {
                out.extend(head(5, entries.len() as u64));
                for (key, value) in entries {
                    key.write(out);
                    value.write(out);
                }
            }
            Self::Tag(tag, item) => {
                out.extend(head(6, *tag));
                item.write(out);
            }
            Self::Raw(bytes) => out.extend_from_slice(bytes),
        }
    }
}

/// Shortest RFC 8949 head for `major` and `argument`.
pub fn head(major: u8, argument: u64) -> Vec<u8> {
    let major = major << 5;
    if let Ok(small) = u8::try_from(argument) {
        if small < 24 {
            return vec![major | small];
        }
        return vec![major | 24, small];
    }
    if let Ok(value) = u16::try_from(argument) {
        return [&[major | 25][..], &value.to_be_bytes()].concat();
    }
    if let Ok(value) = u32::try_from(argument) {
        return [&[major | 26][..], &value.to_be_bytes()].concat();
    }
    [&[major | 27][..], &argument.to_be_bytes()].concat()
}

pub fn leb128(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
    out
}

pub fn falcon_pair(seed: u8) -> (Vec<u8>, Vec<u8>) {
    let mut secret = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
    let mut public = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, &mut rng, &mut secret, &mut public);
    (secret, public)
}

pub fn falcon_sign(secret: &[u8], domain: &DomainContext<'_>, message: &[u8]) -> Vec<u8> {
    let mut key = SigningKey1024::decode(secret).unwrap();
    let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
    let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
    key.sign(&mut rng, domain, &HASH_ID_RAW, message, &mut signature)
        .unwrap();
    signature
}

pub fn der_of(secret: &PrivateKey) -> Vec<u8> {
    let mut der = DER_PREFIX.to_vec();
    der.extend_from_slice(&secret.public_key().serialize());
    assert_eq!(der.len(), ROOT_KEY_LEN);
    der
}

pub fn ranges_bytes(ranges: &[(&[u8], &[u8])]) -> Vec<u8> {
    Cbor::Array(
        ranges
            .iter()
            .map(|(low, high)| Cbor::Array(vec![Cbor::bytes(low), Cbor::bytes(high)]))
            .collect(),
    )
    .encode()
}

fn node_cbor(node: &HashTreeNode<Vec<u8>>) -> Cbor {
    match node {
        HashTreeNode::Empty() => Cbor::Array(vec![Cbor::Unsigned(0)]),
        HashTreeNode::Fork(children) => {
            Cbor::Array(vec![Cbor::Unsigned(1), node_cbor(&children.0), node_cbor(&children.1)])
        }
        HashTreeNode::Labeled(name, child) => {
            Cbor::Array(vec![Cbor::Unsigned(2), Cbor::bytes(name.as_bytes()), node_cbor(child)])
        }
        HashTreeNode::Leaf(data) => Cbor::Array(vec![Cbor::Unsigned(3), Cbor::bytes(data)]),
        HashTreeNode::Pruned(digest) => Cbor::Array(vec![Cbor::Unsigned(4), Cbor::bytes(digest)]),
    }
}

pub fn tree_cbor(tree: &HashTree<Vec<u8>>) -> Cbor {
    node_cbor(&HashTreeNode::from(tree.clone()))
}

/// BLS signature over `DOMAIN || tree.digest()`.
pub fn sign_tree(tree: &HashTree<Vec<u8>>, signer: &PrivateKey) -> Vec<u8> {
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&tree.digest());
    signer.sign(&message).serialize().to_vec()
}

/// Certificate map with `tree`, `signature`, and an optional `delegation`.
pub fn certificate_cbor(tree: &HashTree<Vec<u8>>, signer: &PrivateKey, delegation: Option<Cbor>) -> Cbor {
    let mut fields = vec![
        (Cbor::text("tree"), tree_cbor(tree)),
        (Cbor::text("signature"), Cbor::Bytes(sign_tree(tree, signer))),
    ];
    if let Some(delegation) = delegation {
        fields.push((Cbor::text("delegation"), delegation));
    }
    Cbor::Map(fields)
}

pub fn signed_tree(tree: &HashTree<Vec<u8>>, signer: &PrivateKey, delegation: Option<Cbor>) -> Vec<u8> {
    certificate_cbor(tree, signer, delegation).encode()
}

/// `/canister/<canister>/certified_data = certified` and `/time = time_leaf`.
pub fn tree_with_time(canister: &Principal, certified: &[u8], time_leaf: Vec<u8>) -> HashTree<Vec<u8>> {
    fork(
        label(
            b"canister".as_slice(),
            label(
                canister.as_slice(),
                label(b"certified_data".as_slice(), leaf(certified.to_vec())),
            ),
        ),
        label(b"time".as_slice(), leaf(time_leaf)),
    )
}

pub fn outer_tree(canister: &Principal, certified: &[u8], now_ns: u128) -> HashTree<Vec<u8>> {
    tree_with_time(canister, certified, leb128(u64::try_from(now_ns).unwrap()))
}

/// Test IC keys: a root key, one subnet key, and the canister and subnet ids they cover.
pub struct Ic {
    pub root_secret: PrivateKey,
    pub subnet_secret: PrivateKey,
    pub root: RootKey,
    pub canister: Principal,
    pub subnet: Principal,
}

impl Ic {
    pub fn new() -> Self {
        let root_secret = PrivateKey::deserialize(&[0x11; 32]).unwrap();
        let subnet_secret = PrivateKey::deserialize(&[0x22; 32]).unwrap();
        let root = RootKey::from_der(der_of(&root_secret)).unwrap();
        Self {
            root_secret,
            subnet_secret,
            root,
            canister: Principal::from_slice(&[0x0a, 0x0b]),
            subnet: Principal::from_slice(&[0x01, 0x02, 0x03]),
        }
    }

    /// Root-signed certificate binding `public_key` for `self.canister` at `now_ns`.
    pub fn direct(&self, public_key: &[u8], now_ns: u128) -> Vec<u8> {
        signed_tree(
            &outer_tree(&self.canister, &attestation_key_hash(public_key), now_ns),
            &self.root_secret,
            None,
        )
    }

    /// Subnet-signed certificate binding `public_key`, delegated by a root-signed `delegation_tree`.
    pub fn delegated_cbor(&self, public_key: &[u8], now_ns: u128, delegation_tree: &HashTree<Vec<u8>>) -> Cbor {
        let delegation = Cbor::Map(vec![
            (Cbor::text("subnet_id"), Cbor::bytes(self.subnet.as_slice())),
            (
                Cbor::text("certificate"),
                Cbor::Bytes(signed_tree(delegation_tree, &self.root_secret, None)),
            ),
        ]);
        certificate_cbor(
            &outer_tree(&self.canister, &attestation_key_hash(public_key), now_ns),
            &self.subnet_secret,
            Some(delegation),
        )
    }

    pub fn delegated(&self, public_key: &[u8], now_ns: u128, delegation_tree: &HashTree<Vec<u8>>) -> Vec<u8> {
        self.delegated_cbor(public_key, now_ns, delegation_tree).encode()
    }

    /// Delegation tree with `/canister_ranges/<subnet> = ranges` and the subnet public key.
    pub fn ranges_tree(&self, ranges: HashTree<Vec<u8>>) -> HashTree<Vec<u8>> {
        fork(
            label(b"canister_ranges".as_slice(), label(self.subnet.as_slice(), ranges)),
            self.subnet_key_tree(),
        )
    }

    /// Delegation tree with the legacy `/subnet/<subnet>/canister_ranges = ranges` leaf.
    pub fn legacy_tree(&self, ranges: Vec<u8>) -> HashTree<Vec<u8>> {
        label(
            b"subnet".as_slice(),
            label(
                self.subnet.as_slice(),
                fork(
                    label(b"canister_ranges".as_slice(), leaf(ranges)),
                    label(b"public_key".as_slice(), leaf(der_of(&self.subnet_secret))),
                ),
            ),
        )
    }

    /// `/subnet/<subnet>/public_key` with no range list.
    pub fn subnet_key_tree(&self) -> HashTree<Vec<u8>> {
        label(
            b"subnet".as_slice(),
            label(
                self.subnet.as_slice(),
                label(b"public_key".as_slice(), leaf(der_of(&self.subnet_secret))),
            ),
        )
    }

    /// Delegation tree whose single range shard covers exactly `self.canister`.
    pub fn covering_tree(&self) -> HashTree<Vec<u8>> {
        let canister = self.canister.as_slice();
        self.ranges_tree(label(b"0".as_slice(), leaf(ranges_bytes(&[(canister, canister)]))))
    }
}
