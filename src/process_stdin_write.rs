use crate::{
    process::validate_process_id,
    process_input_transport::{submit_process_input, ProcessInputAction},
    Error, PreparedToolbox, TIMEOUT,
};
use std::fmt;

const MAX_BODY: usize = 65_536;

/// Input for a single stdin write. Contents and length are sensitive.
pub enum ProcessStdin<'a> {
    Text(&'a str),
    Bytes(&'a [u8]),
}

impl fmt::Debug for ProcessStdin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProcessStdin([REDACTED])")
    }
}

#[derive(serde::Serialize)]
struct WriteBody<'a> {
    eof: bool,
    data: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    encoding: Option<&'static str>,
}

// RFC 4648 standard alphabet, with padding. The caller checks the raw limit first.
fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(a >> 2) as usize] as char);
        out.push(ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

impl PreparedToolbox {
    /// Submit one stdin write using the prepared bearer, without attaching a stream.
    ///
    /// Acknowledgement does not prove delivery. Timeout, cancellation, or other
    /// errors can follow remote effects; do not blindly replay. No kind or local
    /// EOF state is checked, and no cleanup or follow-up is performed. Live route
    /// and grant sufficiency are unverified. Input and process ID are sensitive.
    pub async fn request_process_stdin_write(
        &self,
        process_id: &str,
        input: ProcessStdin<'_>,
    ) -> Result<(), Error> {
        validate_process_id(process_id)?;
        let len = match &input {
            ProcessStdin::Text(text) => text.len(),
            ProcessStdin::Bytes(bytes) => bytes.len(),
        };
        if len > MAX_BODY {
            return Err(Error::InvalidConfig);
        }
        let encoded;
        let (data, encoding) = match input {
            ProcessStdin::Text(text) => (text, None),
            ProcessStdin::Bytes(bytes) => {
                encoded = base64(bytes);
                (encoded.as_str(), Some("base64"))
            }
        };
        let body = serde_json::to_vec(&WriteBody {
            eof: false,
            data,
            encoding,
        })
        .map_err(|_| Error::InvalidConfig)?;
        if body.len() > MAX_BODY {
            return Err(Error::InvalidConfig);
        }
        submit_process_input(self, process_id, ProcessInputAction::Stdin, body, TIMEOUT).await
    }
}

#[cfg(test)]
#[path = "process_stdin_write_tests.rs"]
mod process_stdin_write_tests;
