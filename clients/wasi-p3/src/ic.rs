use std::borrow::Cow;

use candid::Principal;
use ic_cbor::CertificateToCbor as _;
use ic_certification::{Certificate, LookupResult};
use ic_transport_types::{Envelope, EnvelopeContent, QueryResponse, ReadStateResponse, TransportCallResponse};
use serde::Serialize;
use teevm_core::{CERTIFICATE_MAX_AGE, RootKey, verify_certificate};

use crate::clock::unix_time_ns;
use crate::error::Error;
use crate::http::post_cbor;
use crate::identity::Identity;

const INGRESS_WINDOW_NS: u64 = 4 * 60 * 1_000_000_000;

pub struct IcHttp {
    url: String,
    identity: Identity,
    root_key: RootKey,
}

impl IcHttp {
    pub fn new(url: impl Into<String>, identity: Identity, root_key: RootKey) -> Self {
        Self {
            url: url.into().trim_end_matches('/').to_string(),
            identity,
            root_key,
        }
    }

    pub fn caller(&self) -> Principal {
        self.identity.sender()
    }

    pub async fn query(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, Error> {
        let content = EnvelopeContent::Query {
            ingress_expiry: expiry()?,
            sender: self.caller(),
            canister_id: canister,
            method_name: method.to_string(),
            arg: args.to_vec(),
            nonce: Some(nonce()?),
            sender_info: None,
        };
        let body = self.envelope(&content)?;
        let path = format!("/api/v3/canister/{}/query", canister.to_text());
        let response = self
            .post_or_fallback(&path, &format!("/api/v2/canister/{}/query", canister.to_text()), body)
            .await?;
        if response.status != 200 {
            return Err(Error::new(format!("query status {}", response.status)));
        }
        let parsed: QueryResponse = decode(&response.body)?;
        match parsed {
            QueryResponse::Replied { reply, .. } => Ok(reply.arg),
            QueryResponse::Rejected { reject, .. } => Err(Error::new(reject.reject_message)),
        }
    }

    pub async fn update(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, Error> {
        let content = EnvelopeContent::Call {
            nonce: Some(nonce()?),
            ingress_expiry: expiry()?,
            sender: self.caller(),
            canister_id: canister,
            method_name: method.to_string(),
            arg: args.to_vec(),
            sender_info: None,
        };
        let request_id = content.to_request_id();
        let body = self.envelope(&content)?;
        let v3 = format!("/api/v3/canister/{}/call", canister.to_text());
        let v2 = format!("/api/v2/canister/{}/call", canister.to_text());
        let response = self.post_or_fallback(&v3, &v2, body).await?;
        if response.status == 202 || response.body.is_empty() {
            return self.poll(canister, request_id.as_slice()).await;
        }
        if response.status != 200 {
            return Err(Error::new(format!("call status {}", response.status)));
        }
        let parsed: TransportCallResponse = decode(&response.body)?;
        match parsed {
            TransportCallResponse::Replied { certificate } => {
                self.certified_reply(canister, request_id.as_slice(), &certificate)
            }
            TransportCallResponse::Accepted => self.poll(canister, request_id.as_slice()).await,
            TransportCallResponse::NonReplicatedRejection(reject) => Err(Error::new(reject.reject_message)),
        }
    }

    async fn poll(&self, canister: Principal, request_id: &[u8]) -> Result<Vec<u8>, Error> {
        for _ in 0..60 {
            let content = EnvelopeContent::ReadState {
                ingress_expiry: expiry()?,
                sender: self.caller(),
                paths: vec![vec![b"request_status".to_vec().into(), request_id.to_vec().into()]],
            };
            let body = self.envelope(&content)?;
            let v3 = format!("/api/v3/canister/{}/read_state", canister.to_text());
            let v2 = format!("/api/v2/canister/{}/read_state", canister.to_text());
            let response = self.post_or_fallback(&v3, &v2, body).await?;
            if response.status != 200 {
                return Err(Error::new(format!("read_state status {}", response.status)));
            }
            let parsed: ReadStateResponse = decode(&response.body)?;
            match self.request_status(canister, request_id, &parsed.certificate)? {
                RequestStatus::Replied(reply) => return Ok(reply),
                RequestStatus::Rejected(message) => return Err(Error::new(message)),
                RequestStatus::Pending => crate::clock::sleep_ms(500).await,
            }
        }
        Err(Error::new("update call did not finish"))
    }

    fn certified_reply(&self, canister: Principal, request_id: &[u8], certificate: &[u8]) -> Result<Vec<u8>, Error> {
        match self.request_status(canister, request_id, certificate)? {
            RequestStatus::Replied(reply) => Ok(reply),
            RequestStatus::Rejected(message) => Err(Error::new(message)),
            RequestStatus::Pending => Err(Error::new("call certificate is not terminal")),
        }
    }

    fn request_status(
        &self,
        canister: Principal,
        request_id: &[u8],
        certificate: &[u8],
    ) -> Result<RequestStatus, Error> {
        verify_certificate(
            certificate,
            &canister,
            &self.root_key,
            unix_time_ns(),
            CERTIFICATE_MAX_AGE,
        )
        .map_err(|error| Error::new(error.to_string()))?;
        let parsed = Certificate::from_cbor(certificate).map_err(|_| Error::new("IC certificate did not verify"))?;
        let status_path = [b"request_status".as_slice(), request_id, b"status".as_slice()];
        let status = match parsed.tree.lookup_path(status_path) {
            LookupResult::Found(status) => status,
            LookupResult::Absent => return Ok(RequestStatus::Pending),
            LookupResult::Unknown | LookupResult::Error => {
                return Err(Error::new("IC certificate did not verify"));
            }
        };
        match status {
            b"replied" => {
                let reply_path = [b"request_status".as_slice(), request_id, b"reply".as_slice()];
                match parsed.tree.lookup_path(reply_path) {
                    LookupResult::Found(reply) => Ok(RequestStatus::Replied(reply.to_vec())),
                    _ => Err(Error::new("IC certificate did not verify")),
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
            _ => Err(Error::new("IC certificate did not verify")),
        }
    }

    fn envelope(&self, content: &EnvelopeContent) -> Result<Vec<u8>, Error> {
        let request_id = content.to_request_id();
        let signature = self.identity.sign(&request_id.signable())?;
        let envelope = Envelope {
            content: Cow::Borrowed(content),
            sender_pubkey: self.identity.public_key_der(),
            sender_sig: signature,
            sender_delegation: None,
        };
        let mut bytes = Vec::new();
        let mut serializer = serde_cbor::Serializer::new(&mut bytes);
        serializer
            .self_describe()
            .map_err(|error| Error::new(error.to_string()))?;
        envelope
            .serialize(&mut serializer)
            .map_err(|error| Error::new(error.to_string()))?;
        Ok(bytes)
    }

    async fn post_or_fallback(
        &self,
        primary: &str,
        fallback: &str,
        body: Vec<u8>,
    ) -> Result<crate::http::HttpResponse, Error> {
        let first = post_cbor(&format!("{}{primary}", self.url), body.clone()).await?;
        if first.status == 404 {
            post_cbor(&format!("{}{fallback}", self.url), body).await
        } else {
            Ok(first)
        }
    }
}

enum RequestStatus {
    Replied(Vec<u8>),
    Rejected(String),
    Pending,
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    serde_cbor::from_slice(bytes).map_err(|error| Error::new(error.to_string()))
}

fn expiry() -> Result<u64, Error> {
    let now = u64::try_from(unix_time_ns()).map_err(|_| Error::new("clock overflow"))?;
    now.checked_add(INGRESS_WINDOW_NS)
        .ok_or_else(|| Error::new("clock overflow"))
}

fn nonce() -> Result<Vec<u8>, Error> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|error| Error::new(error.to_string()))?;
    Ok(nonce.to_vec())
}
