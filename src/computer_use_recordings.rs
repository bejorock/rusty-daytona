//! Bounded recording metadata reads from a prepared computer-use endpoint.
//! Returned values are sensitive and untrusted reports, not proof of existence.
//! File paths are inert text; these methods never access files or recording media.
use crate::{
    encode_sandbox_id, filesystem::valid_file_timestamp, python_strip,
    toolbox_read_json::read_toolbox_json, Error, JsonParser, PreparedComputerUse,
};
use serde_json::{Map, Value};
use std::{fmt, time::Duration};

/// Sensitive metadata reported by the server. Accessors deliberately disclose it.
/// Timestamps retain their wire representation, and sizes are limited to i64.
/// No state, file existence, ordering, or grant sufficiency is established.
pub struct ComputerUseRecording {
    id: String,
    file_name: String,
    file_path: String,
    start_time: String,
    status: String,
    end_time: Option<String>,
    duration_seconds: Option<f64>,
    size_bytes: Option<i64>,
}

/// Sensitive ordered metadata results; no completeness guarantee is implied.
pub struct ComputerUseRecordingList {
    recordings: Vec<ComputerUseRecording>,
}

impl fmt::Debug for ComputerUseRecording {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseRecording([REDACTED])")
    }
}

impl fmt::Debug for ComputerUseRecordingList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseRecordingList([REDACTED])")
    }
}

impl ComputerUseRecording {
    /// Disclose the sensitive server-reported ID.
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    /// Disclose the sensitive server-reported file name.
    pub fn expose_file_name(&self) -> &str {
        &self.file_name
    }
    /// Disclose the sensitive, inert server-reported path; it is not validated.
    pub fn expose_file_path(&self) -> &str {
        &self.file_path
    }
    /// Disclose the sensitive raw server-reported timestamp.
    pub fn expose_start_time(&self) -> &str {
        &self.start_time
    }
    /// Disclose the sensitive server-reported status, without enumeration.
    pub fn expose_status(&self) -> &str {
        &self.status
    }
    /// Disclose the sensitive optional raw server-reported timestamp.
    pub fn expose_end_time(&self) -> Option<&str> {
        self.end_time.as_deref()
    }
    /// Disclose the sensitive optional server-reported duration.
    pub fn duration_seconds(&self) -> Option<f64> {
        self.duration_seconds
    }
    /// Disclose the sensitive optional server-reported size.
    pub fn size_bytes(&self) -> Option<i64> {
        self.size_bytes
    }
}

impl ComputerUseRecordingList {
    /// Disclose the sensitive, ordered server-reported recordings.
    pub fn expose_recordings(&self) -> &[ComputerUseRecording] {
        &self.recordings
    }
}

fn required_string(object: &Map<String, Value>, key: &str) -> Result<String, Error> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(Error::InvalidResponse)
}

pub(crate) fn project_recording(value: &Value) -> Result<ComputerUseRecording, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let start_time = required_string(object, "startTime")?;
    if !valid_file_timestamp(&start_time) {
        return Err(Error::InvalidResponse);
    }
    let end_time = match object.get("endTime") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let text = value.as_str().ok_or(Error::InvalidResponse)?;
            if !valid_file_timestamp(text) {
                return Err(Error::InvalidResponse);
            }
            Some(text.to_owned())
        }
    };
    let duration_seconds = match object.get("durationSeconds") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_f64()
                .filter(|n| n.is_finite())
                .ok_or(Error::InvalidResponse)?,
        ),
    };
    let size_bytes = match object.get("sizeBytes") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_i64().ok_or(Error::InvalidResponse)?),
    };
    Ok(ComputerUseRecording {
        id: required_string(object, "id")?,
        file_name: required_string(object, "fileName")?,
        file_path: required_string(object, "filePath")?,
        start_time,
        status: required_string(object, "status")?,
        end_time,
        duration_seconds,
        size_bytes,
    })
}

impl PreparedComputerUse {
    /// Fetch one bounded metadata list with no pagination, retries, or refresh.
    /// A prepared desktop bearer may grant more than read-only authority.
    pub async fn list_recordings(&self) -> Result<ComputerUseRecordingList, Error> {
        self.list_recordings_with_timeout(Duration::from_secs(60))
            .await
    }

    async fn list_recordings_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<ComputerUseRecordingList, Error> {
        let value = read_toolbox_json(&self.toolbox, "/computeruse/recordings", timeout, |body| {
            JsonParser::parse_computer_use_recordings(body)
        })
        .await?;
        let recordings = value
            .as_object()
            .and_then(|object| object.get("recordings"))
            .and_then(Value::as_array)
            .ok_or(Error::InvalidResponse)?;
        if recordings.len() > 256 {
            return Err(Error::ResponseTooLarge);
        }
        Ok(ComputerUseRecordingList {
            recordings: recordings
                .iter()
                .map(project_recording)
                .collect::<Result<_, _>>()?,
        })
    }

    /// Fetch one bounded metadata object. No response-ID equality is assumed.
    /// No recording control, download, or local file operation is performed.
    pub async fn get_recording(&self, id: &str) -> Result<ComputerUseRecording, Error> {
        self.get_recording_with_timeout(id, Duration::from_secs(60))
            .await
    }

    async fn get_recording_with_timeout(
        &self,
        id: &str,
        timeout: Duration,
    ) -> Result<ComputerUseRecording, Error> {
        if python_strip(id).is_empty() || id == "." || id == ".." {
            return Err(Error::InvalidConfig);
        }
        let route = format!("/computeruse/recordings/{}", encode_sandbox_id(id));
        let value = read_toolbox_json(&self.toolbox, &route, timeout, |body| {
            JsonParser::parse_computer_use_recordings(body)
        })
        .await?;
        project_recording(&value)
    }
}

#[cfg(test)]
#[path = "computer_use_recordings_detail_tests.rs"]
mod detail_tests;
#[cfg(test)]
#[path = "computer_use_recordings_list_tests.rs"]
mod list_tests;
#[cfg(test)]
#[path = "computer_use_recordings_projection_tests.rs"]
mod projection_tests;
#[cfg(test)]
#[path = "computer_use_recordings_transport_tests.rs"]
mod transport_tests;
