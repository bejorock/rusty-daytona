//! Explicit bounded, in-memory download of opaque recording bytes.
use crate::{
    encode_sandbox_id, network_error, python_strip, safe_client, Error, PreparedComputerUse,
    TIMEOUT,
};
use std::{fmt, time::Duration};

const MAX_RECORDING_BYTES: usize = 16_777_216;

/// Sensitive, opaque bytes returned by the server. No media validity or
/// completeness beyond HTTP framing is implied.
pub struct ComputerUseRecordingBytes {
    bytes: Vec<u8>,
}

impl fmt::Debug for ComputerUseRecordingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseRecordingBytes([REDACTED])")
    }
}

impl ComputerUseRecordingBytes {
    /// Disclose the potentially sensitive bytes exactly as delivered.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl PreparedComputerUse {
    /// Download one recording into memory with an explicit inclusive byte cap.
    ///
    /// The cap must be between 1 and 16,777,216 bytes. This performs one GET
    /// with a 60-second total request/body budget; it does not refresh credentials
    /// or retry. The returned bytes are opaque and may be empty or invalid MP4.
    /// No file is created, and cancellation only stops local work. The desktop
    /// grant is not a read-only permission guarantee. Unlike Python's download,
    /// zero is not unlimited and compressed, non-MP4 or partial responses are
    /// refused. Live grant sufficiency and remote completeness are unverified.
    pub async fn download_recording(
        &self,
        id: &str,
        max_bytes: usize,
    ) -> Result<ComputerUseRecordingBytes, Error> {
        self.download_recording_with_timeout(id, max_bytes, TIMEOUT)
            .await
    }

    async fn download_recording_with_timeout(
        &self,
        id: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<ComputerUseRecordingBytes, Error> {
        if !(1..=MAX_RECORDING_BYTES).contains(&max_bytes) {
            return Err(Error::InvalidConfig);
        }
        if python_strip(id).is_empty() || id == "." || id == ".." {
            return Err(Error::InvalidConfig);
        }
        let url = format!(
            "{}/computeruse/recordings/{}/download",
            self.toolbox.endpoint,
            encode_sandbox_id(id)
        );
        let mut response = safe_client(timeout)?
            .get(url)
            .header("Authorization", format!("Bearer {}", self.toolbox.token))
            .header("Accept", "video/mp4")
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

        let status = response.status();
        if !status.is_success() {
            return Err(Error::HttpStatus {
                status: status.as_u16(),
            });
        }
        if status != reqwest::StatusCode::OK {
            return Err(Error::InvalidResponse);
        }
        let mut types = response
            .headers()
            .get_all(reqwest::header::CONTENT_TYPE)
            .iter();
        let valid_type = types
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<mime::Mime>().ok())
            .is_some_and(|value| {
                value.type_() == mime::VIDEO
                    && value.subtype().as_str().eq_ignore_ascii_case("mp4")
                    && value.suffix().is_none()
            });
        if !valid_type || types.next().is_some() {
            return Err(Error::InvalidResponse);
        }
        let mut encodings = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter();
        if let Some(encoding) = encodings.next() {
            if !encoding.to_str().is_ok_and(|value| {
                value
                    .trim_matches([' ', '\t'])
                    .eq_ignore_ascii_case("identity")
            }) || encodings.next().is_some()
            {
                return Err(Error::InvalidResponse);
            }
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > max_bytes - bytes.len() {
                return Err(Error::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
            #[cfg(test)]
            if !chunk.is_empty() {
                crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|observer| {
                    if let Some(sender) = observer.borrow_mut().take() {
                        let _ = sender.send(());
                    }
                });
            }
        }
        Ok(ComputerUseRecordingBytes { bytes })
    }
}

#[cfg(test)]
#[path = "computer_use_recording_download_bounds_tests.rs"]
mod bounds_tests;
#[cfg(test)]
#[path = "computer_use_recording_download_deadline_tests.rs"]
mod deadline_tests;
#[cfg(test)]
#[path = "computer_use_recording_download_media_tests.rs"]
mod media_tests;
#[cfg(test)]
#[path = "computer_use_recording_download_wire_tests.rs"]
mod wire_tests;
