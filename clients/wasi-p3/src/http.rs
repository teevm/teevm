use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

use http_body_util::{BodyExt, Full};
use wasip3::http::types::RequestOptions;
use wasip3::http_compat::{RequestOptionsExtension, http_from_wasi_response, http_into_wasi_request};

use crate::clock::sleep_ms;
use crate::error::Error;

pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

async fn post(url: &str, content_type: &str, body: Vec<u8>) -> Result<HttpResponse, Error> {
    let request = http::Request::builder()
        .method("POST")
        .uri(url)
        .header("content-type", content_type)
        .body(Full::new(bytes::Bytes::from(body)))
        .map_err(|error| Error::new(error.to_string()))?;
    let wasi = http_into_wasi_request(request).map_err(|error| Error::new(format!("{error:?}")))?;
    let response = wasip3::http::client::send(wasi)
        .await
        .map_err(|error| Error::new(format!("{error:?}")))?;
    let response = http_from_wasi_response(response).map_err(|error| Error::new(format!("{error:?}")))?;
    let status = response.status().as_u16();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|error| Error::new(error.to_string()))?
        .to_bytes()
        .to_vec();
    Ok(HttpResponse { status, body })
}

pub async fn post_cbor(url: &str, body: Vec<u8>) -> Result<HttpResponse, Error> {
    post(url, "application/cbor", body).await
}

pub async fn post_json_status_with_timeout(
    url: &str,
    body: Vec<u8>,
    connect_timeout_ms: u64,
    total_timeout_ms: u64,
) -> Result<u16, Error> {
    let options = RequestOptions::new();
    let _ = options.set_connect_timeout(Some(connect_timeout_ms.saturating_mul(1_000_000)));
    let _ = options.set_first_byte_timeout(Some(total_timeout_ms.saturating_mul(1_000_000)));
    let request = http::Request::builder()
        .method("POST")
        .uri(url)
        .header("content-type", "application/json")
        .extension(RequestOptionsExtension(options))
        .body(Full::new(bytes::Bytes::from(body)))
        .map_err(|error| Error::new(error.to_string()))?;
    let wasi = http_into_wasi_request(request).map_err(|error| Error::new(format!("{error:?}")))?;
    let mut send = pin!(wasip3::http::client::send(wasi));
    let mut deadline = pin!(sleep_ms(total_timeout_ms));
    let response = poll_fn(|cx| {
        if let Poll::Ready(result) = send.as_mut().poll(cx) {
            return Poll::Ready(Ok(result));
        }
        if deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Error::new("deposit watcher request timed out")));
        }
        Poll::Pending
    })
    .await?
    .map_err(|error| Error::new(format!("{error:?}")))?;
    Ok(response.get_status_code())
}
