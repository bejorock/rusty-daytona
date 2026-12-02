//! Restricted bounded toolbox JSON reads for the new status and port operations.
use crate::{filesystem::valid_stat_json_type, network_error, safe_client, Error, PreparedToolbox};
use serde_json::Value;
use std::time::Duration;

pub(crate) async fn read_toolbox_json(
    toolbox: &PreparedToolbox,
    route: &str,
    timeout: Duration,
    decode: impl FnOnce(&[u8]) -> Result<Value, Error>,
) -> Result<Value, Error> {
    read_toolbox_json_with_limit(toolbox, route, timeout, 65_536, decode).await
}

pub(crate) async fn read_toolbox_json_with_limit(
    toolbox: &PreparedToolbox,
    route: &str,
    timeout: Duration,
    limit: usize,
    decode: impl FnOnce(&[u8]) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let response = toolbox_request(toolbox, route, timeout, false, None).await?;
    decode_toolbox_response(response, limit, decode).await
}

pub(crate) async fn post_toolbox_json(
    toolbox: &PreparedToolbox,
    route: &str,
    timeout: Duration,
    body: Vec<u8>,
    decode: impl FnOnce(&[u8]) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let response = toolbox_request(toolbox, route, timeout, true, Some(body)).await?;
    decode_toolbox_response(response, 65_536, decode).await
}

pub(crate) async fn post_toolbox_json_optional_body(
    toolbox: &PreparedToolbox,
    route: &str,
    timeout: Duration,
    body: Option<Vec<u8>>,
    decode: impl FnOnce(&[u8]) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let response = toolbox_request(toolbox, route, timeout, true, body).await?;
    decode_toolbox_response(response, 65_536, decode).await
}

pub(crate) async fn post_toolbox_write_ack(
    toolbox: &PreparedToolbox,
    route: &str,
    timeout: Duration,
    body: Vec<u8>,
    #[cfg(test)] observer: Option<&tokio::sync::mpsc::UnboundedSender<usize>>,
) -> Result<(), Error> {
    let response = toolbox_request(toolbox, route, timeout, true, Some(body)).await?;
    #[cfg(test)]
    if observer.is_some() {
        return crate::filesystem::consume_write_ack_observed(response, observer).await;
    }
    crate::filesystem::consume_write_ack(response).await
}

async fn toolbox_request(
    toolbox: &PreparedToolbox,
    route: &str,
    timeout: Duration,
    post: bool,
    body: Option<Vec<u8>>,
) -> Result<reqwest::Response, Error> {
    let client = safe_client(timeout)?;
    let url = format!("{}{route}", toolbox.endpoint);
    let request = if post {
        client.post(url)
    } else {
        client.get(url)
    };
    let request = match body {
        Some(body) => request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body),
        None => request,
    };
    request
        .header("Authorization", format!("Bearer {}", toolbox.token))
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .header("X-Daytona-Source", "sdk-rust")
        .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
        .header(
            "User-Agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .await
        .map_err(network_error)
}

async fn decode_toolbox_response(
    mut response: reqwest::Response,
    limit: usize,
    decode: impl FnOnce(&[u8]) -> Result<Value, Error>,
) -> Result<Value, Error> {
    if !response.status().is_success() {
        return Err(Error::HttpStatus {
            status: response.status().as_u16(),
        });
    }
    let mut types = response
        .headers()
        .get_all(reqwest::header::CONTENT_TYPE)
        .iter();
    if !types
        .next()
        .is_some_and(|v| valid_stat_json_type(v.as_bytes()))
        || types.next().is_some()
    {
        return Err(Error::InvalidResponse);
    }
    let mut encodings = response
        .headers()
        .get_all(reqwest::header::CONTENT_ENCODING)
        .iter();
    if let Some(encoding) = encodings.next() {
        if !encoding
            .to_str()
            .is_ok_and(|v| v.trim_matches([' ', '\t']).eq_ignore_ascii_case("identity"))
            || encodings.next().is_some()
        {
            return Err(Error::InvalidResponse);
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        #[cfg(test)]
        crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|observer| {
            if let Some(sender) = observer.borrow_mut().take() {
                let _ = sender.send(());
            }
        });
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(Error::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    decode(&body)
}
