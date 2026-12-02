//! Strict, narrow projection of sensitive process-log SSE events.
use std::fmt;

use serde_json::Value;

use crate::{
    process::{parse_follow_process_status, parse_log_frame, ProcessLogFrame, ProcessStatus},
    sse_decoder::SseMessage,
    Error, JsonParser,
};

/// A server-reported observation, not proof of complete output or successful execution.
/// All fields may be sensitive; explicit access or destructuring exposes them.
pub enum ProcessLogEvent {
    Log(ProcessLogFrame),
    State {
        status: ProcessStatus,
        cursor: String,
    },
    Warning {
        cursor: String,
        message: String,
        first_available_cursor: String,
    },
    Eof {
        cursor: String,
    },
}

impl fmt::Debug for ProcessLogEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProcessLogEvent([REDACTED])")
    }
}

impl ProcessLogEvent {
    /// The sensitive checkpoint of this observation. Do not log it.
    pub fn expose_cursor(&self) -> &str {
        match self {
            Self::Log(frame) => frame.cursor(),
            Self::State { cursor, .. } | Self::Warning { cursor, .. } | Self::Eof { cursor } => {
                cursor
            }
        }
    }
    pub(crate) fn is_eof(&self) -> bool {
        matches!(self, Self::Eof { .. })
    }
}

/// Nonempty resume checkpoint, also safe to echo as Last-Event-ID.
pub(crate) fn validate_cursor(cursor: &str) -> bool {
    let bytes = cursor.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 4096
        && bytes[0] != b' '
        && bytes[bytes.len() - 1] != b' '
        && bytes.iter().all(|b| (0x20..=0x7e).contains(b))
}

pub(crate) fn is_deliverable(name: &str) -> bool {
    matches!(name, "log" | "state" | "warning" | "eof")
}

pub(crate) fn project_process_log_event(
    frame: SseMessage,
    id: &str,
) -> Result<Option<ProcessLogEvent>, Error> {
    if !is_deliverable(&frame.event) && frame.event != "error" {
        return Ok(None);
    }
    let data = if frame.data.is_empty() {
        b"{}".as_slice()
    } else {
        frame.data.as_bytes()
    };
    let value = match frame.event.as_str() {
        "log" => JsonParser::parse_process_log_event_frame(data)?,
        "state" => JsonParser::parse_process_status(data)?,
        _ => JsonParser::parse(data)?,
    };
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    if frame.event == "error" {
        return if object.get("message").and_then(Value::as_str).is_some() {
            Err(Error::Transport)
        } else {
            Err(Error::InvalidResponse)
        };
    }
    let cursor = match object.get("cursor") {
        Some(Value::String(cursor)) => Some(cursor.as_str()),
        Some(_) => None,
        None => frame.id.as_deref(),
    }
    .filter(|s| validate_cursor(s))
    .ok_or(Error::InvalidResponse)?
    .to_owned();
    let event = match frame.event.as_str() {
        "log" => {
            object.insert("cursor".into(), Value::String(cursor));
            ProcessLogEvent::Log(parse_log_frame(Value::Object(object))?)
        }
        "state" => ProcessLogEvent::State {
            status: parse_follow_process_status(Value::Object(object), id)?,
            cursor,
        },
        "warning" => {
            let message = object
                .remove("message")
                .and_then(|v| v.as_str().map(str::to_owned))
                .ok_or(Error::InvalidResponse)?;
            let first_available_cursor = object
                .remove("firstAvailableCursor")
                .and_then(|v| v.as_str().map(str::to_owned))
                .ok_or(Error::InvalidResponse)?;
            ProcessLogEvent::Warning {
                cursor,
                message,
                first_available_cursor,
            }
        }
        "eof" => ProcessLogEvent::Eof { cursor },
        _ => unreachable!(),
    };
    Ok(Some(event))
}
