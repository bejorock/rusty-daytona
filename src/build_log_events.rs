//! Projection of build-log wire events. Values and checkpoints may be sensitive.
use std::fmt;

use serde_json::{Map, Value};
use tokio::time::Instant;

use crate::{build_log_sse::BuildLogFrame, process::decode_log_base64, Error, JsonParser};

/// A build-log observation. All fields may contain sensitive server or log data;
/// destructuring intentionally exposes them. Debug output is redacted.
#[derive(PartialEq, Eq)]
pub enum BuildLogEvent {
    State {
        status: String,
        deadline_at: Option<String>,
        error: Option<String>,
    },
    Log {
        bytes: Vec<u8>,
        start_offset: u64,
        next_offset: u64,
    },
    Gap {
        requested_offset: u64,
        first_available_offset: u64,
        dropped_bytes: u64,
        reason: String,
    },
    Unavailable {
        reason: String,
    },
    SourceChanged {
        reason: String,
    },
    Error {
        error: String,
        code: String,
        retryable: bool,
        trace_id: Option<String>,
    },
    Done {
        status: String,
        reason: String,
        output_complete: bool,
    },
}

impl fmt::Debug for BuildLogEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BuildLogEvent([REDACTED])")
    }
}

impl BuildLogEvent {
    pub(crate) fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Done { .. } | Self::SourceChanged { .. } | Self::Error { .. }
        )
    }
}

pub(crate) fn validate_cursor(cursor: &str) -> bool {
    let mut count = 0usize;
    for ch in cursor.chars() {
        if ch <= '\u{1f}' || ch == '\u{7f}' {
            return false;
        }
        count += 1;
        if count > 2048 {
            return false;
        }
    }
    count != 0
}

pub(crate) fn is_known_event(name: &str) -> bool {
    matches!(
        name,
        "state" | "log" | "gap" | "unavailable" | "source_changed" | "error" | "done"
    )
}

fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a str, Error> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)
}
fn optional_text<'a>(object: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, Error> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => Err(Error::InvalidResponse),
    }
}
fn boolean(object: &Map<String, Value>, key: &str) -> Result<bool, Error> {
    object
        .get(key)
        .and_then(Value::as_bool)
        .ok_or(Error::InvalidResponse)
}
fn offset(object: &Map<String, Value>, key: &str) -> Result<u64, Error> {
    let s = text(object, key)?;
    let b = s.as_bytes();
    if b.is_empty() || (b.len() > 1 && b[0] == b'0') || !b.iter().all(u8::is_ascii_digit) {
        return Err(Error::InvalidResponse);
    }
    s.parse().map_err(|_| Error::InvalidResponse)
}
fn checkpoint(id: Option<&str>) -> Result<&str, Error> {
    id.filter(|s| validate_cursor(s))
        .ok_or(Error::InvalidResponse)
}

pub(crate) struct BuildLogObserver {
    cursor: Option<String>,
    offset: Option<u64>,
    gap: bool,
}

impl BuildLogObserver {
    pub(crate) fn new(cursor: Option<&str>) -> Self {
        Self {
            cursor: cursor.map(str::to_owned),
            offset: if cursor.is_some() { None } else { Some(0) },
            gap: false,
        }
    }
    pub(crate) fn expose_cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    // All proposed changes are local until the last deadline check. There is no
    // await between the commit and return to the caller.
    pub(crate) fn accept(
        &mut self,
        frame: BuildLogFrame,
        deadline: Instant,
    ) -> Result<Option<BuildLogEvent>, Error> {
        if !is_known_event(&frame.event) {
            return Ok(None);
        }
        let Value::Object(object) = JsonParser::parse(frame.data.as_bytes())? else {
            return Err(Error::InvalidResponse);
        };
        if !matches!(frame.event.as_str(), "log" | "gap" | "done") && frame.id.is_some() {
            return Err(Error::InvalidResponse);
        }
        let mut new_cursor = None;
        let mut new_offset = None;
        let mut new_gap = false;
        let event = match frame.event.as_str() {
            "state" => {
                let status = text(&object, "status")?.to_owned();
                let deadline_at = optional_text(&object, "deadline_at")?;
                if deadline_at.is_some_and(|s| !crate::valid_toolbox_expiry(s)) {
                    return Err(Error::InvalidResponse);
                }
                BuildLogEvent::State {
                    status,
                    deadline_at: deadline_at.map(str::to_owned),
                    error: optional_text(&object, "error")?.map(str::to_owned),
                }
            }
            "log" => {
                let encoded = text(&object, "data_base64")?;
                if encoded.len() > 87_384 {
                    return Err(Error::InvalidResponse);
                }
                let bytes = decode_log_base64(encoded)?;
                let start_offset = offset(&object, "start_offset")?;
                let next_offset = offset(&object, "next_offset")?;
                if bytes.is_empty()
                    || bytes.len() > 65_536
                    || next_offset.checked_sub(start_offset) != Some(bytes.len() as u64)
                    || self.offset.is_some_and(|o| o != start_offset)
                {
                    return Err(Error::InvalidResponse);
                }
                new_cursor = Some(checkpoint(frame.id.as_deref())?.to_owned());
                new_offset = Some(next_offset);
                BuildLogEvent::Log {
                    bytes,
                    start_offset,
                    next_offset,
                }
            }
            "gap" => {
                let requested_offset = offset(&object, "requested_offset")?;
                let first_available_offset = offset(&object, "first_available_offset")?;
                let dropped_bytes = offset(&object, "dropped_bytes")?;
                let reason = text(&object, "reason")?.to_owned();
                if dropped_bytes == 0
                    || first_available_offset.checked_sub(requested_offset) != Some(dropped_bytes)
                    || self.offset.is_some_and(|o| o != requested_offset)
                {
                    return Err(Error::InvalidResponse);
                }
                new_cursor = Some(checkpoint(frame.id.as_deref())?.to_owned());
                new_offset = Some(first_available_offset);
                new_gap = true;
                BuildLogEvent::Gap {
                    requested_offset,
                    first_available_offset,
                    dropped_bytes,
                    reason,
                }
            }
            "unavailable" => BuildLogEvent::Unavailable {
                reason: text(&object, "reason")?.to_owned(),
            },
            "source_changed" => BuildLogEvent::SourceChanged {
                reason: text(&object, "reason")?.to_owned(),
            },
            "error" => BuildLogEvent::Error {
                error: text(&object, "error")?.to_owned(),
                code: text(&object, "code")?.to_owned(),
                retryable: boolean(&object, "retryable")?,
                trace_id: optional_text(&object, "trace_id")?.map(str::to_owned),
            },
            "done" => {
                let status = text(&object, "status")?.to_owned();
                let reason = text(&object, "reason")?.to_owned();
                let output_complete = boolean(&object, "output_complete")? && !self.gap;
                let mut candidate = self.cursor.as_deref();
                for value in [frame.id.as_deref(), optional_text(&object, "cursor")?]
                    .into_iter()
                    .flatten()
                {
                    let value = checkpoint(Some(value))?;
                    if candidate.is_some_and(|old| old != value) {
                        return Err(Error::InvalidResponse);
                    }
                    candidate = Some(value);
                }
                if self.cursor.is_none() {
                    new_cursor = candidate.map(str::to_owned);
                }
                BuildLogEvent::Done {
                    status,
                    reason,
                    output_complete,
                }
            }
            _ => unreachable!(),
        };
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        if let Some(cursor) = new_cursor {
            self.cursor = Some(cursor);
        }
        if let Some(offset) = new_offset {
            self.offset = Some(offset);
        }
        self.gap |= new_gap;
        Ok(Some(event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    fn frame(event: &str, id: Option<&str>, data: &str) -> BuildLogFrame {
        BuildLogFrame {
            event: event.into(),
            id: id.map(str::to_owned),
            data: data.into(),
        }
    }
    fn accept(
        o: &mut BuildLogObserver,
        event: &str,
        id: Option<&str>,
        data: &str,
    ) -> Result<Option<BuildLogEvent>, Error> {
        o.accept(
            frame(event, id, data),
            Instant::now() + Duration::from_secs(60),
        )
    }
    fn log(start: &str, end: &str, bytes: &str) -> String {
        json!({"start_offset":start,"next_offset":end,"data_base64":bytes}).to_string()
    }
    fn gap(start: &str, end: &str, dropped: &str) -> String {
        json!({"requested_offset":start,"first_available_offset":end,"dropped_bytes":dropped,"reason":"sensitive-reason"}).to_string()
    }
    fn snapshot(o: &BuildLogObserver) -> (Option<String>, Option<u64>, bool) {
        (o.cursor.clone(), o.offset, o.gap)
    }
    #[test]
    fn all_variants_and_redaction() {
        let mut o = BuildLogObserver::new(None);
        let state = accept(&mut o,"state",None,r#"{"status":"future-secret","deadline_at":"2025-01-02T03:04:05Z","error":"error-secret","extra":{"a":1}}"#).unwrap().unwrap();
        assert_eq!(
            state,
            BuildLogEvent::State {
                status: "future-secret".into(),
                deadline_at: Some("2025-01-02T03:04:05Z".into()),
                error: Some("error-secret".into())
            }
        );
        assert!(!format!("{state:?}").contains("secret"));
        assert!(!state.is_terminal());
        assert_eq!(
            accept(&mut o, "log", Some("cursor-secret"), &log("0", "2", "AP8=")).unwrap(),
            Some(BuildLogEvent::Log {
                bytes: vec![0, 255],
                start_offset: 0,
                next_offset: 2
            })
        );
        assert_eq!(o.expose_cursor(), Some("cursor-secret"));
        assert_eq!(
            accept(&mut o, "gap", Some("next"), &gap("2", "5", "3")).unwrap(),
            Some(BuildLogEvent::Gap {
                requested_offset: 2,
                first_available_offset: 5,
                dropped_bytes: 3,
                reason: "sensitive-reason".into()
            })
        );
        assert_eq!(
            accept(&mut o, "unavailable", None, r#"{"reason":"future"}"#).unwrap(),
            Some(BuildLogEvent::Unavailable {
                reason: "future".into()
            })
        );
        let source = accept(
            &mut o,
            "source_changed",
            None,
            r#"{"reason":"source-secret"}"#,
        )
        .unwrap()
        .unwrap();
        assert!(source.is_terminal());
        assert!(!format!("{source:?}").contains("source-secret"));
        let error = accept(&mut o,"error",None,r#"{"error":"error-secret","code":"code-secret","retryable":true,"trace_id":"trace-secret"}"#).unwrap().unwrap();
        assert_eq!(
            error,
            BuildLogEvent::Error {
                error: "error-secret".into(),
                code: "code-secret".into(),
                retryable: true,
                trace_id: Some("trace-secret".into())
            }
        );
        assert!(error.is_terminal());
        assert!(!format!("{error:?}").contains("secret"));
        let done = accept(&mut o,"done",Some("next"),r#"{"status":"future","reason":"future-reason","output_complete":true,"cursor":"next"}"#).unwrap().unwrap();
        assert_eq!(
            done,
            BuildLogEvent::Done {
                status: "future".into(),
                reason: "future-reason".into(),
                output_complete: false
            }
        );
        assert!(done.is_terminal());
    }
    #[test]
    fn cursor_and_unknown_rules() {
        assert!(!validate_cursor(""));
        assert!(validate_cursor(&"💖".repeat(2048)));
        assert!(!validate_cursor(&"💖".repeat(2049)));
        for c in ['\0', '\n', '\u{1f}', '\u{7f}'] {
            assert!(!validate_cursor(&format!("a{c}")));
        }
        assert!(validate_cursor("opaque /?&=💖"));
        let mut o = BuildLogObserver::new(Some("initial"));
        let before = snapshot(&o);
        assert_eq!(accept(&mut o, "future", Some("\0"), "{bad"), Ok(None));
        assert_eq!(snapshot(&o), before);
        for event in ["state", "unavailable", "source_changed", "error"] {
            assert_eq!(
                accept(&mut o, event, Some("valid"), "{}"),
                Err(Error::InvalidResponse)
            );
            assert_eq!(snapshot(&o), before);
        }
        assert!(!is_known_event("message"));
        assert!(is_known_event("source_changed"));
    }
    #[test]
    fn strict_json_and_projected_fields() {
        let mut o = BuildLogObserver::new(None);
        for data in [
            "[]",
            "{} trailing",
            r#"{"status":"x","status":"y"}"#,
            r#"{"status":"x","extra":{"v":1,"v":2}}"#,
            r#"{"status":null}"#,
            r#"{"status":4}"#,
            r#"{"status":"x","deadline_at":5}"#,
            r#"{"status":"x","deadline_at":"2025-02-30T00:00:00Z"}"#,
            r#"{"status":"x","error":false}"#,
        ] {
            assert_eq!(
                accept(&mut o, "state", None, data),
                Err(Error::InvalidResponse),
                "{data}"
            );
        }
        assert!(accept(
            &mut o,
            "state",
            None,
            r#"{"status":"x","deadline_at":null,"error":null,"extra":[true,{}]}"#
        )
        .is_ok());
        for (event, data) in [
            ("unavailable", r#"{"reason":null}"#),
            ("source_changed", r#"{"reason":1}"#),
            ("error", r#"{"error":"e","code":"c","retryable":1}"#),
            (
                "error",
                r#"{"error":"e","code":"c","retryable":false,"trace_id":true}"#,
            ),
            (
                "done",
                r#"{"status":"s","reason":"r","output_complete":null}"#,
            ),
            (
                "done",
                r#"{"status":"s","reason":"r","output_complete":true,"cursor":4}"#,
            ),
        ] {
            assert_eq!(
                accept(&mut o, event, None, data),
                Err(Error::InvalidResponse)
            );
        }
        assert!(accept(
            &mut o,
            "error",
            None,
            r#"{"error":"e","code":"c","retryable":false,"trace_id":null}"#
        )
        .is_ok());
    }
    #[test]
    fn offsets_base64_and_transactionality() {
        let mut o = BuildLogObserver::new(None);
        for (start, end, data) in [
            ("00", "1", "YQ=="),
            ("+0", "1", "YQ=="),
            ("0", "01", "YQ=="),
            ("0", "18446744073709551616", "YQ=="),
            ("0", "2", "YQ=="),
            ("1", "2", "YQ=="),
            ("0", "0", ""),
            ("0", "1", "YR=="),
            ("0", "1", "YQ="),
            ("0", "1", "YQ==AAAA"),
        ] {
            let before = snapshot(&o);
            assert_eq!(
                accept(&mut o, "log", Some("a"), &log(start, end, data)),
                Err(Error::InvalidResponse)
            );
            assert_eq!(snapshot(&o), before);
        }
        assert_eq!(
            accept(&mut o, "log", None, &log("0", "1", "YQ==")),
            Err(Error::InvalidResponse)
        );
        assert_eq!(
            accept(&mut o, "log", Some(""), &log("0", "1", "YQ==")),
            Err(Error::InvalidResponse)
        );
        let encoded = format!("{}AA==", "AAAA".repeat(21_845));
        let event = accept(&mut o, "log", Some("large"), &log("0", "65536", &encoded))
            .unwrap()
            .unwrap();
        assert!(matches!(event,BuildLogEvent::Log {bytes,..} if bytes.len()==65536));
        let before = snapshot(&o);
        let oversized = format!("{}AAA=", "AAAA".repeat(21_845));
        assert_eq!(
            accept(
                &mut o,
                "log",
                Some("large2"),
                &log("65536", "131073", &oversized)
            ),
            Err(Error::InvalidResponse)
        );
        assert_eq!(snapshot(&o), before);
        for (start, end, dropped) in [
            ("65536", "65536", "0"),
            ("65536", "65538", "1"),
            ("0", "1", "1"),
            ("65536", "18446744073709551616", "1"),
        ] {
            assert_eq!(
                accept(&mut o, "gap", Some("bad"), &gap(start, end, dropped)),
                Err(Error::InvalidResponse)
            );
            assert_eq!(snapshot(&o), before);
        }
        let mut resumed = BuildLogObserver::new(Some("resume"));
        assert!(accept(
            &mut resumed,
            "log",
            Some("max"),
            &log("18446744073709551614", "18446744073709551615", "YQ==")
        )
        .is_ok());
        assert_eq!(resumed.offset, Some(u64::MAX));
        let mut resumed_gap = BuildLogObserver::new(Some("resume"));
        assert!(accept(
            &mut resumed_gap,
            "gap",
            Some("g"),
            &gap("18446744073709551614", "18446744073709551615", "1")
        )
        .is_ok());
        assert!(resumed_gap.gap);
    }
    #[test]
    fn required_fields_and_debug_for_every_variant() {
        let mut o = BuildLogObserver::new(None);
        for event in [
            "state",
            "log",
            "gap",
            "unavailable",
            "source_changed",
            "error",
            "done",
        ] {
            let before = snapshot(&o);
            assert_eq!(
                accept(&mut o, event, None, "{}"),
                Err(Error::InvalidResponse)
            );
            assert_eq!(snapshot(&o), before);
        }
        let events = [
            BuildLogEvent::State {
                status: "secret".into(),
                deadline_at: None,
                error: None,
            },
            BuildLogEvent::Log {
                bytes: b"secret".to_vec(),
                start_offset: 0,
                next_offset: 6,
            },
            BuildLogEvent::Gap {
                requested_offset: 0,
                first_available_offset: 1,
                dropped_bytes: 1,
                reason: "secret".into(),
            },
            BuildLogEvent::Unavailable {
                reason: "secret".into(),
            },
            BuildLogEvent::SourceChanged {
                reason: "secret".into(),
            },
            BuildLogEvent::Error {
                error: "secret".into(),
                code: "secret".into(),
                retryable: true,
                trace_id: Some("secret".into()),
            },
            BuildLogEvent::Done {
                status: "secret".into(),
                reason: "secret".into(),
                output_complete: true,
            },
        ];
        for event in events {
            assert!(!format!("{event:?}").contains("secret"));
        }
    }
    #[test]
    fn done_checkpoint_agreement_and_rollback() {
        let done = |cursor: &str| {
            format!(r#"{{"status":"s","reason":"r","output_complete":true,"cursor":{cursor}}}"#)
        };
        let mut o = BuildLogObserver::new(None);
        let before = snapshot(&o);
        assert_eq!(
            accept(&mut o, "done", Some("a"), &done("\"b\"")),
            Err(Error::InvalidResponse)
        );
        assert_eq!(snapshot(&o), before);
        assert_eq!(
            accept(&mut o, "done", Some("\n"), &done("null")),
            Err(Error::InvalidResponse)
        );
        assert_eq!(snapshot(&o), before);
        assert!(accept(&mut o, "done", None, &done("\"a\"")).is_ok());
        assert_eq!(o.expose_cursor(), Some("a"));
        let before = snapshot(&o);
        assert_eq!(
            accept(&mut o, "done", Some("b"), &done("null")),
            Err(Error::InvalidResponse)
        );
        assert_eq!(snapshot(&o), before);
        assert_eq!(
            accept(&mut o, "done", None, &done("\"b\"")),
            Err(Error::InvalidResponse)
        );
        assert_eq!(snapshot(&o), before);
        assert!(accept(&mut o, "done", Some("a"), &done("\"a\"")).is_ok());
        let mut initial_id = BuildLogObserver::new(None);
        assert!(accept(&mut initial_id, "done", Some("first"), &done("null")).is_ok());
        assert_eq!(initial_id.expose_cursor(), Some("first"));
    }
    #[tokio::test(start_paused = true)]
    async fn deadline_at_commit_is_transactional() {
        let mut o = BuildLogObserver::new(None);
        let before = snapshot(&o);
        let now = Instant::now();
        assert_eq!(
            o.accept(frame("log", Some("new"), &log("0", "1", "YQ==")), now),
            Err(Error::Timeout)
        );
        assert_eq!(snapshot(&o), before);
        assert_eq!(
            o.accept(frame("gap", Some("new"), &gap("0", "1", "1")), now),
            Err(Error::Timeout)
        );
        assert_eq!(snapshot(&o), before);
        assert_eq!(
            o.accept(
                frame(
                    "done",
                    Some("new"),
                    r#"{"status":"s","reason":"r","output_complete":true}"#
                ),
                now
            ),
            Err(Error::Timeout)
        );
        assert_eq!(snapshot(&o), before);
    }
}
