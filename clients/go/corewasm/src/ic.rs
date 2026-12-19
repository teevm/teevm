use std::borrow::Cow;
use std::collections::BTreeMap;

use candid::Principal;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use ic_cbor::CertificateToCbor as _;
use ic_certification::{Certificate, HashTree, LookupResult, SubtreeLookupResult};
use ic_transport_types::{
    Envelope, EnvelopeContent, QueryResponse, ReadStateResponse, RequestId, TransportCallResponse,
};
use teevm_core::{RootKey, verify_certificate};

use crate::identity::Identity;

const NODE_KEY_DER_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const NODE_KEY_DER_LEN: usize = 44;

const SELF_DESCRIBE: &[u8] = &[0xd9, 0xd9, 0xf7];

pub enum RequestStatus {
    Pending,
    Replied(Vec<u8>),
    Rejected(String),
}

pub enum CallReply {
    Accepted,
    Replied(Vec<u8>),
    Rejected(String),
}

pub fn encode_query(
    identity: &Identity,
    canister: Principal,
    method: &str,
    args: &[u8],
    expiry: u64,
    nonce: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let content = EnvelopeContent::Query {
        ingress_expiry: expiry,
        sender: identity.sender(),
        canister_id: canister,
        method_name: method.to_string(),
        arg: args.to_vec(),
        nonce: Some(nonce.to_vec()),
        sender_info: None,
    };
    envelope(identity, content)
}

pub fn encode_call(
    identity: &Identity,
    canister: Principal,
    method: &str,
    args: &[u8],
    expiry: u64,
    nonce: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let content = EnvelopeContent::Call {
        nonce: Some(nonce.to_vec()),
        ingress_expiry: expiry,
        sender: identity.sender(),
        canister_id: canister,
        method_name: method.to_string(),
        arg: args.to_vec(),
        sender_info: None,
    };
    envelope(identity, content)
}

pub fn encode_read_state(
    identity: &Identity,
    request_id: &[u8; 32],
    expiry: u64,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    encode_read_paths(
        identity,
        vec![vec![b"request_status".to_vec(), request_id.to_vec()]],
        expiry,
    )
}

pub fn encode_read_paths(
    identity: &Identity,
    paths: Vec<Vec<Vec<u8>>>,
    expiry: u64,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let content = EnvelopeContent::ReadState {
        ingress_expiry: expiry,
        sender: identity.sender(),
        paths: paths
            .into_iter()
            .map(|path| path.into_iter().map(Into::into).collect())
            .collect(),
    };
    envelope(identity, content)
}

pub fn verify_query(
    body: &[u8],
    request_id: &[u8],
    certificate: &[u8],
    canister: Principal,
    root_key: &RootKey,
    now_ns: u128,
    max_age_ns: u128,
) -> Result<Result<Vec<u8>, String>, String> {
    if request_id.len() != 32 {
        return Err("request id must be 32 bytes".to_string());
    }
    verify_certificate(certificate, &canister, root_key, now_ns, max_age_ns).map_err(|error| error.to_string())?;
    let parsed = Certificate::from_cbor(certificate).map_err(|_| "IC certificate did not verify".to_string())?;
    let subnet_id = match parsed.delegation.as_ref() {
        Some(delegation) => Principal::try_from_slice(delegation.subnet_id.as_slice())
            .map_err(|_| "IC certificate did not verify".to_string())?,
        None => Principal::self_authenticating(root_key.as_bytes()),
    };
    let node_keys = node_keys(&parsed.tree, &subnet_id)?;
    let payload = body.strip_prefix(SELF_DESCRIBE).unwrap_or(body);
    let response: QueryResponse = serde_cbor::from_slice(payload).map_err(|error| error.to_string())?;
    let signatures = response.signatures();
    if signatures.is_empty() {
        return Err("query response has no signatures".to_string());
    }
    if signatures.len() > node_keys.len() {
        return Err("query response has too many signatures".to_string());
    }
    let request_id = RequestId::new(request_id.try_into().expect("32 bytes"));
    for signature in signatures {
        let age = now_ns.saturating_sub(u128::from(signature.timestamp));
        if signature.timestamp as u128 <= now_ns && age > max_age_ns {
            return Err("query signature is too old".to_string());
        }
        let Some(node_key) = node_keys.get(signature.identity.as_slice()) else {
            return Err("query signature node is not in the subnet".to_string());
        };
        verify_node_signature(
            node_key,
            &response.signable(request_id, signature.timestamp),
            &signature.signature,
        )?;
    }
    match response {
        QueryResponse::Replied { reply, .. } => Ok(Ok(reply.arg)),
        QueryResponse::Rejected { reject, .. } => Ok(Err(reject.reject_message)),
    }
}

fn node_keys(tree: &HashTree, subnet_id: &Principal) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, String> {
    let subnet_tree = match tree.lookup_subtree([b"subnet".as_slice(), subnet_id.as_slice()]) {
        SubtreeLookupResult::Found(tree) => tree,
        _ => return Err("IC certificate did not verify".to_string()),
    };
    let node_tree = match subnet_tree.lookup_subtree([b"node".as_slice()]) {
        SubtreeLookupResult::Found(tree) => tree,
        _ => return Err("IC certificate did not verify".to_string()),
    };
    let mut keys = BTreeMap::new();
    for path in node_tree.list_paths() {
        if path.len() != 2 || path[1].as_bytes() != b"public_key" {
            continue;
        }
        let LookupResult::Found(node_key) = node_tree.lookup_path([path[0].as_bytes(), b"public_key".as_slice()])
        else {
            return Err("IC certificate did not verify".to_string());
        };
        keys.insert(path[0].as_bytes().to_vec(), node_key.to_vec());
    }
    if keys.is_empty() {
        return Err("IC certificate did not verify".to_string());
    }
    Ok(keys)
}

fn verify_node_signature(node_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    if node_key.len() != NODE_KEY_DER_LEN || &node_key[..NODE_KEY_DER_PREFIX.len()] != NODE_KEY_DER_PREFIX {
        return Err("subnet node key is not Ed25519".to_string());
    }
    let key_bytes: [u8; 32] = node_key[NODE_KEY_DER_PREFIX.len()..]
        .try_into()
        .map_err(|_| "subnet node key is not Ed25519".to_string())?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| "subnet node key is not Ed25519".to_string())?;
    let signature = Signature::from_slice(signature).map_err(|_| "query signature did not verify".to_string())?;
    key.verify(message, &signature)
        .map_err(|_| "query signature did not verify".to_string())
}

pub fn decode_query(body: &[u8]) -> Result<Result<Vec<u8>, String>, String> {
    let payload = body.strip_prefix(SELF_DESCRIBE).unwrap_or(body);
    match serde_cbor::from_slice::<QueryResponse>(payload).map_err(|error| error.to_string())? {
        QueryResponse::Replied { reply, .. } => Ok(Ok(reply.arg)),
        QueryResponse::Rejected { reject, .. } => Ok(Err(reject.reject_message)),
    }
}

pub fn decode_call(body: &[u8]) -> Result<CallReply, String> {
    match decode::<TransportCallResponse>(body)? {
        TransportCallResponse::Accepted => Ok(CallReply::Accepted),
        TransportCallResponse::Replied { certificate } => Ok(CallReply::Replied(certificate)),
        TransportCallResponse::NonReplicatedRejection(reject) => Ok(CallReply::Rejected(reject.reject_message)),
    }
}

pub fn decode_read_state(body: &[u8]) -> Result<Vec<u8>, String> {
    Ok(decode::<ReadStateResponse>(body)?.certificate)
}

pub fn request_status(
    canister: Principal,
    request_id: &[u8],
    certificate: &[u8],
    root_key: &RootKey,
    now_ns: u128,
    max_age_ns: u128,
) -> Result<RequestStatus, String> {
    verify_certificate(certificate, &canister, root_key, now_ns, max_age_ns).map_err(|error| error.to_string())?;
    let parsed = Certificate::from_cbor(certificate).map_err(|_| "IC certificate did not verify".to_string())?;
    let status_path = [b"request_status".as_slice(), request_id, b"status".as_slice()];
    let status = match parsed.tree.lookup_path(status_path) {
        LookupResult::Found(status) => status,
        LookupResult::Absent => return Ok(RequestStatus::Pending),
        LookupResult::Unknown | LookupResult::Error => {
            return Err("IC certificate did not verify".to_string());
        }
    };
    match status {
        b"replied" => {
            let reply_path = [b"request_status".as_slice(), request_id, b"reply".as_slice()];
            match parsed.tree.lookup_path(reply_path) {
                LookupResult::Found(reply) => Ok(RequestStatus::Replied(reply.to_vec())),
                _ => Err("IC certificate did not verify".to_string()),
            }
        }
        b"rejected" => {
            let message_path = [b"request_status".as_slice(), request_id, b"reject_message".as_slice()];
            let message = match parsed.tree.lookup_path(message_path) {
                LookupResult::Found(message) => String::from_utf8_lossy(message).into_owned(),
                _ => "update call rejected".to_string(),
            };
            Ok(RequestStatus::Rejected(message))
        }
        b"received" | b"processing" | b"done" => Ok(RequestStatus::Pending),
        _ => Err("IC certificate did not verify".to_string()),
    }
}

fn envelope(identity: &Identity, content: EnvelopeContent) -> Result<(Vec<u8>, [u8; 32]), String> {
    let request_id = content.to_request_id();
    let signature = identity.sign(&request_id.signable())?;
    let envelope = Envelope {
        content: Cow::Borrowed(&content),
        sender_pubkey: identity.public_key_der(),
        sender_sig: signature,
        sender_delegation: None,
    };
    Ok((envelope.encode_bytes(), *request_id))
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let payload = bytes.strip_prefix(SELF_DESCRIBE).unwrap_or(bytes);
    ciborium::from_reader(payload).map_err(|error| error.to_string())
}
