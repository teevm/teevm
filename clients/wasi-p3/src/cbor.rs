//! CBOR for IC HTTP envelopes.
//!
//! Requests and replies carry semantic tag 55799. Encoding and decoding use `ciborium`.

#[cfg(any(test, all(target_os = "wasi", target_env = "p3")))]
use serde::{Serialize, de::DeserializeOwned};

#[cfg(any(test, all(target_os = "wasi", target_env = "p3")))]
use crate::error::Error;

#[cfg(any(test, all(target_os = "wasi", target_env = "p3")))]
const SELF_DESCRIBE: &[u8] = &[0xd9, 0xd9, 0xf7];

/// Encodes `value` as a self-describing CBOR item.
#[cfg(any(test, all(target_os = "wasi", target_env = "p3")))]
pub fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(SELF_DESCRIBE);
    ciborium::into_writer(value, &mut bytes).map_err(|error| Error::new(error.to_string()))?;
    Ok(bytes)
}

/// Decodes a CBOR item, accepting the self-describe tag when it is present.
#[cfg(any(test, all(target_os = "wasi", target_env = "p3")))]
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    let payload = bytes.strip_prefix(SELF_DESCRIBE).unwrap_or(bytes);
    ciborium::from_reader(payload).map_err(|error| Error::new(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct Sample {
        a: u64,
        b: String,
    }

    #[test]
    fn roundtrip_keeps_the_self_describe_tag() {
        let value = Sample {
            a: 7,
            b: "ic".to_string(),
        };
        let bytes = to_vec(&value).unwrap();
        assert!(bytes.starts_with(SELF_DESCRIBE));
        assert_eq!(from_slice::<Sample>(&bytes).unwrap(), value);
        assert_eq!(from_slice::<Sample>(&bytes[SELF_DESCRIBE.len()..]).unwrap(), value);
    }

    #[test]
    fn query_envelope_matches_the_ic_encoder() {
        use std::borrow::Cow;

        use candid::Principal;
        use ic_transport_types::{Envelope, EnvelopeContent, QueryResponse, ReplyResponse};

        let content = EnvelopeContent::Query {
            ingress_expiry: 1,
            sender: Principal::anonymous(),
            canister_id: Principal::anonymous(),
            method_name: "prices".to_string(),
            arg: vec![0x44, 0x49, 0x44, 0x4c],
            nonce: Some(vec![1, 2, 3, 4]),
            sender_info: None,
        };
        let envelope = Envelope {
            content: Cow::Owned(content),
            sender_pubkey: None,
            sender_sig: None,
            sender_delegation: None,
        };
        let encoded = to_vec(&envelope).unwrap();
        assert_eq!(encoded, envelope.encode_bytes());

        let response = QueryResponse::Replied {
            reply: ReplyResponse { arg: vec![9, 8, 7] },
            signatures: vec![ic_transport_types::NodeSignature {
                timestamp: 1,
                signature: vec![1, 2, 3],
                identity: Principal::anonymous(),
            }],
        };
        let response_bytes = to_vec(&response).unwrap();
        let decoded_response: QueryBody = from_slice(&response_bytes).unwrap();
        match decoded_response {
            QueryBody::Replied { reply } => assert_eq!(reply.arg, vec![9, 8, 7]),
            QueryBody::Rejected { .. } => panic!("query response decoded as a rejection"),
        }
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    #[allow(dead_code)]
    enum QueryBody {
        Replied {
            reply: ic_transport_types::ReplyResponse,
        },
        Rejected {
            #[serde(flatten)]
            reject: ic_transport_types::RejectResponse,
        },
    }
}
