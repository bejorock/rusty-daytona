use std::{io, time::Duration};

use super::PreparedGit;
use crate::{
    encode_sandbox_id,
    filesystem::{consume_write_ack, valid_stat_json_type},
    network_error, safe_client, Error,
};

const MAX_BODY: usize = 65_536;

// serde_json writes directly into this bounded allocation, including escaped
// bytes. A rejected write never extends the buffer beyond the limit.
struct BoundedBody(Vec<u8>);

impl io::Write for BoundedBody {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_BODY - self.0.len() {
            return Err(io::Error::other("request body limit exceeded"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl PreparedGit {
    pub(super) async fn send_git_json_mutation<T: serde::Serialize>(
        &self,
        route: &'static str,
        request: &T,
        timeout: Duration,
    ) -> Result<(), Error> {
        let response = self
            .send_git_json_request(reqwest::Method::POST, route, request, timeout)
            .await?;
        consume_write_ack(response).await
    }

    pub(super) async fn send_git_json_delete<T: serde::Serialize>(
        &self,
        route: &'static str,
        request: &T,
        timeout: Duration,
    ) -> Result<(), Error> {
        let response = self
            .send_git_json_request(reqwest::Method::DELETE, route, request, timeout)
            .await?;
        consume_write_ack(response).await
    }

    pub(super) async fn send_git_json_result<T: serde::Serialize>(
        &self,
        route: &'static str,
        request: &T,
        timeout: Duration,
    ) -> Result<Vec<u8>, Error> {
        let response = self
            .send_git_json_request(reqwest::Method::POST, route, request, timeout)
            .await?;
        consume_git_json_response(response).await
    }

    async fn send_git_json_request<T: serde::Serialize>(
        &self,
        method: reqwest::Method,
        route: &'static str,
        request: &T,
        timeout: Duration,
    ) -> Result<reqwest::Response, Error> {
        let mut body = BoundedBody(Vec::with_capacity(MAX_BODY));
        serde_json::to_writer(&mut body, request).map_err(|_| Error::InvalidConfig)?;
        let client = safe_client(timeout)?;
        client
            .request(method, format!("{}{route}", self.endpoint()))
            .header(
                "Authorization",
                format!("Bearer {}", self.expose_access_token()),
            )
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .body(body.0)
            .send()
            .await
            .map_err(network_error)
    }

    pub(super) async fn read_git_json_body(
        &self,
        route: &'static str,
        path: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>, Error> {
        self.read_git_json_with_query(route, &[("path", path)], timeout)
            .await
    }

    pub(super) async fn read_git_json_with_query(
        &self,
        route: &'static str,
        params: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Vec<u8>, Error> {
        // Call sites must supply fixed private literal keys, never dynamic keys.
        // The shared encoder emits RFC 3986 escapes. Form encoding differs only
        // for ASCII spaces; literal plus is already escaped as %2B.
        let query = params
            .iter()
            .map(|(key, value)| format!("{key}={}", encode_sandbox_id(value).replace("%20", "+")))
            .collect::<Vec<_>>()
            .join("&");
        let client = safe_client(timeout)?;
        let response = client
            .get(format!("{}{route}?{query}", self.endpoint()))
            .header(
                "Authorization",
                format!("Bearer {}", self.expose_access_token()),
            )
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
            .map_err(network_error)?;
        consume_git_json_response(response).await
    }
}

async fn consume_git_json_response(mut response: reqwest::Response) -> Result<Vec<u8>, Error> {
    if !response.status().is_success() {
        return Err(Error::HttpStatus {
            status: response.status().as_u16(),
        });
    }
    let mut types = response
        .headers()
        .get_all(reqwest::header::CONTENT_TYPE)
        .iter();
    let valid_type = types
        .next()
        .is_some_and(|v| valid_stat_json_type(v.as_bytes()))
        && types.next().is_none();
    let mut encodings = response
        .headers()
        .get_all(reqwest::header::CONTENT_ENCODING)
        .iter();
    let valid_encoding = match encodings.next() {
        None => true,
        Some(value) => {
            value
                .to_str()
                .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
                && encodings.next().is_none()
        }
    };
    if !valid_type || !valid_encoding {
        return Err(Error::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        if chunk.len() > 65_536usize.saturating_sub(body.len()) {
            return Err(Error::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
