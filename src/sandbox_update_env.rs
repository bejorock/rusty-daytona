use crate::{
    filesystem::consume_write_ack, network_error, safe_client, Error, PreparedToolbox, TIMEOUT,
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io::{self, Write},
    time::Duration,
};

const MAX_REQUEST: usize = 1_048_576;

#[derive(Serialize)]
struct Envelope<'a> {
    env: &'a BTreeMap<String, String>,
    unset: &'a [String],
}

struct BoundedWriter {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("request limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty() && !key.contains(['=', '\0', '\n', '\r'])
}
fn encode(env: &BTreeMap<String, String>, unset: &[String]) -> Result<Vec<u8>, Error> {
    for (key, value) in env {
        if !valid_key(key) || value.contains('\0') {
            return Err(Error::InvalidConfig);
        }
    }
    for key in unset {
        if !valid_key(key) {
            return Err(Error::InvalidConfig);
        }
    }
    let mut writer = BoundedWriter {
        bytes: Vec::new(),
        limit: MAX_REQUEST,
    };
    serde_json::to_writer(&mut writer, &Envelope { env, unset })
        .map_err(|_| Error::ResponseTooLarge)?;
    Ok(writer.bytes)
}

impl PreparedToolbox {
    /// Submit an environment update for future processes, PTYs and sessions.
    ///
    /// This acknowledges an HTTP request only, not remote effects, authorization,
    /// persistence, atomicity, inheritance or changes to running processes. The
    /// Python and endpoint documentation differ on create-time values; no protection
    /// for those values is implied. Overlap and reserved names are sent to the server.
    /// A failure or cancellation may follow remote effects; never blindly retry.
    /// No readback, rollback or cleanup occurs. The endpoint must be trusted; HTTP
    /// is intended only for trusted local/private networks. Keys and values are sensitive.
    /// The compact request is bounded to 1 MiB, a deliberate Rust restriction.
    ///
    /// ```no_run
    /// # use rusty_daytona::{Error, PreparedToolbox};
    /// # use std::collections::BTreeMap;
    /// # async fn example(toolbox: &PreparedToolbox) -> Result<(), Error> {
    /// let env = BTreeMap::from([(String::from("EXAMPLE"), String::from("value"))]);
    /// toolbox.update_env(&env, &[]).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn update_env(
        &self,
        env: &BTreeMap<String, String>,
        unset: &[String],
    ) -> Result<(), Error> {
        self.update_env_with_timeout(env, unset, TIMEOUT).await
    }

    async fn update_env_with_timeout(
        &self,
        env: &BTreeMap<String, String>,
        unset: &[String],
        timeout: Duration,
    ) -> Result<(), Error> {
        let body = encode(env, unset)?;
        let client = safe_client(timeout)?;
        let response = client
            .post(format!("{}/env", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.token))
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
}

#[cfg(test)]
#[path = "sandbox_update_env_tests.rs"]
mod tests;
