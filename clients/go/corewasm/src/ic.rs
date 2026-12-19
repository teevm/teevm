use std::borrow::Cow;

use candid::Principal;
use ic_cbor::CertificateToCbor as _;
use ic_certification::{Certificate, LookupResult};
use ic_transport_types::{
    Envelope, EnvelopeContent, ReadStateResponse, RejectResponse, ReplyResponse, TransportCallResponse,
};
use serde::Deserialize;
use teevm_core::{RootKey, verify_certificate};

use crate::identity::Identity;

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
    let content = EnvelopeContent::ReadState {
        ingress_expiry: expiry,
        sender: identity.sender(),
        paths: vec![vec![b"request_status".to_vec().into(), request_id.to_vec().into()]],
    };
    envelope(identity, content)
}

pub fn decode_query(body: &[u8]) -> Result<Result<Vec<u8>, String>, String> {
    match decode::<QueryBody>(body)? {
        QueryBody::Replied { reply } => Ok(Ok(reply.arg)),
        QueryBody::Rejected { reject } => Ok(Err(reject.reject_message)),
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

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum QueryBody {
    Replied {
        reply: ReplyResponse,
    },
    Rejected {
        #[serde(flatten)]
        reject: RejectResponse,
    },
}
