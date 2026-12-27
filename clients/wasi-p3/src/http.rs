use http_body_util::{BodyExt, Full};
use wasip3::http_compat::{http_from_wasi_response, http_into_wasi_request};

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

pub async fn post_json(url: &str, body: Vec<u8>) -> Result<HttpResponse, Error> {
    post(url, "application/json", body).await
}
