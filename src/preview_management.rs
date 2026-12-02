//! Shared, bounded transport helpers for preview management.

use crate::{
    encode_sandbox_id, filesystem, preview_endpoint_list::parse_endpoint, validate_sandbox_id,
    DaytonaClient, Error, PreviewEndpoint,
};
use serde_json::Value;

pub(crate) fn preview_sandbox_path(
    client: &DaytonaClient,
    sandbox_id: &str,
) -> Result<String, Error> {
    validate_sandbox_id(sandbox_id)?;
    Ok(format!(
        "{}/sandboxes/{}",
        client.base,
        encode_sandbox_id(sandbox_id)
    ))
}

pub(crate) fn preview_port_path(
    client: &DaytonaClient,
    sandbox_id: &str,
    port: u16,
    allow_reserved: bool,
) -> Result<String, Error> {
    if port == 0 || (!allow_reserved && matches!(port, 2280 | 2281 | 22220)) {
        return Err(Error::InvalidConfig);
    }
    Ok(format!(
        "{}/ports/{port}",
        preview_sandbox_path(client, sandbox_id)?
    ))
}

pub(crate) async fn preview_json(
    client: &DaytonaClient,
    response: reqwest::Response,
) -> Result<Value, Error> {
    if !response.status().is_success() {
        return Err(Error::HttpStatus {
            status: response.status().as_u16(),
        });
    }
    client.decode_resource_json(response).await
}

pub(crate) async fn read_preview_endpoint(
    client: &DaytonaClient,
    response: reqwest::Response,
    port: u16,
) -> Result<PreviewEndpoint, Error> {
    let endpoint = parse_endpoint(preview_json(client, response).await?)?;
    if endpoint.port() != i32::from(port) {
        return Err(Error::InvalidResponse);
    }
    Ok(endpoint)
}

pub(crate) async fn preview_ack(
    client: &DaytonaClient,
    response: reqwest::Response,
) -> Result<(), Error> {
    #[cfg(test)]
    {
        filesystem::consume_write_ack_observed(response, client.test_body_chunk_observer.as_ref())
            .await
    }
    #[cfg(not(test))]
    {
        let _ = client;
        filesystem::consume_write_ack(response).await
    }
}
