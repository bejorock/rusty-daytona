use crate::{
    encode_sandbox_id, filesystem::consume_write_ack, network_error, process::validate_process_id,
    safe_client, Error, PreparedToolbox,
};
use std::time::Duration;

/// The only routes accepted by the shared process-input transport.
pub(crate) enum ProcessInputAction {
    Stdin,
    Resize,
}

/// Submit one request, with defensive validation before client construction or I/O.
/// The caller validates options and serializes the body before invoking this seam.
pub(crate) async fn submit_process_input(
    toolbox: &PreparedToolbox,
    process_id: &str,
    action: ProcessInputAction,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<(), Error> {
    validate_process_id(process_id)?;
    if body.len() > 65_536 {
        return Err(Error::InvalidConfig);
    }
    let suffix = match action {
        ProcessInputAction::Stdin => "stdin",
        ProcessInputAction::Resize => "resize",
    };
    let client = safe_client(timeout)?;
    let response = client
        .post(format!(
            "{}/processes/{}/{suffix}",
            toolbox.endpoint,
            encode_sandbox_id(process_id)
        ))
        .header("Authorization", format!("Bearer {}", toolbox.token))
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .header("Content-Type", "application/json")
        .header("X-Daytona-Source", "sdk-rust")
        .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
        .header(
            "User-Agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
        )
        .body(body)
        .send()
        .await
        .map_err(network_error)?;
    consume_write_ack(response).await
}
