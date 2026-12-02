//! Shared bounded capture request encoding and acknowledgement projection.

use crate::{validate_sandbox_id, DaytonaClient, Error};
use serde::Serialize;
use std::io::{self, Write};

const CAPTURE_LIMIT: usize = 65_536;

#[cfg(test)]
tokio::task_local! {
    pub(crate) static CAPTURE_JSON_WRITE_OBSERVER: std::cell::Cell<usize>;
}

#[derive(Default)]
struct BoundedWriter {
    bytes: Vec<u8>,
    overflowed: bool,
    #[cfg(test)]
    max_len: usize,
}

impl Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > CAPTURE_LIMIT - self.bytes.len() {
            self.overflowed = true;
            return Err(io::Error::other("capture body limit exceeded"));
        }
        self.bytes.extend_from_slice(buf);
        #[cfg(test)]
        {
            self.max_len = self.max_len.max(self.bytes.len());
            let _ =
                CAPTURE_JSON_WRITE_OBSERVER.try_with(|peak| peak.set(peak.get().max(self.max_len)));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn encode_capture_json<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let mut writer = BoundedWriter::default();
    let result = serde_json::to_writer(&mut writer, value);
    if writer.overflowed {
        return Err(Error::ResponseTooLarge);
    }
    result.map_err(|_| Error::InvalidConfig)?;
    Ok(writer.bytes)
}

impl DaytonaClient {
    pub(crate) async fn decode_capture_id(
        &self,
        response: reqwest::Response,
    ) -> Result<String, Error> {
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let value = self.decode_resource_json(response).await?;
        let id = value
            .as_object()
            .and_then(|object| object.get("id"))
            .and_then(serde_json::Value::as_str)
            .ok_or(Error::InvalidResponse)?;
        validate_sandbox_id(id).map_err(|_| Error::InvalidResponse)?;
        Ok(id.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serializer;

    #[test]
    fn writer_is_bounded_for_huge_and_escaped_inputs() {
        for input in ["x".repeat(2_000_000), "\u{0}".repeat(2_000_000)] {
            let mut writer = BoundedWriter::default();
            assert!(serde_json::to_writer(&mut writer, &input).is_err());
            assert!(writer.overflowed);
            assert!(writer.max_len <= CAPTURE_LIMIT);
            assert_eq!(writer.max_len, writer.bytes.len());
            assert_eq!(encode_capture_json(&input), Err(Error::ResponseTooLarge));
        }
    }

    #[test]
    fn inclusive_cap_and_other_serialization_errors() {
        assert_eq!(
            encode_capture_json(&"x".repeat(CAPTURE_LIMIT - 2))
                .unwrap()
                .len(),
            CAPTURE_LIMIT
        );
        assert_eq!(
            encode_capture_json(&"x".repeat(CAPTURE_LIMIT - 1)),
            Err(Error::ResponseTooLarge)
        );
        struct Failure;
        impl Serialize for Failure {
            fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("sensitive"))
            }
        }
        assert_eq!(encode_capture_json(&Failure), Err(Error::InvalidConfig));
    }
}
