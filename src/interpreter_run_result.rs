use crate::{process::ProcessExecutionResult, CollectedProcessLogs, JsonParser, ProcessStatus};
use serde_json::{Map, Value};
use std::fmt;

/// A strict, untrusted projection of retained logs, not a completeness guarantee.
/// Decoded-byte limits are not a heap ceiling; lossy UTF-8 can expand bytes.
pub struct InterpreterRunResult {
    execution: ProcessExecutionResult,
    stdout: String,
    stderr: String,
    outputs: Vec<InterpreterDisplayOutput>,
    error: Option<InterpreterCodeError>,
}
impl fmt::Debug for InterpreterRunResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InterpreterRunResult([REDACTED])")
    }
}
impl InterpreterRunResult {
    pub(crate) fn project(execution: ProcessExecutionResult) -> Self {
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut outputs = Vec::new();
        let mut error = None;
        for page in execution.logs().pages() {
            for frame in page.frames() {
                match frame.channel() {
                    "stdout" => stdout.push_str(&String::from_utf8_lossy(frame.data())),
                    "stderr" => stderr.push_str(&String::from_utf8_lossy(frame.data())),
                    "display" | "execute_result" => {
                        if let Ok(Value::Object(mut object)) = JsonParser::parse(frame.data()) {
                            let data = match object.remove("data") {
                                None => Some(object),
                                Some(Value::Object(data)) => Some(data),
                                Some(value) => match object.remove("mime") {
                                    Some(Value::String(mime)) => {
                                        let mut data = Map::new();
                                        data.insert(mime, value);
                                        Some(data)
                                    }
                                    _ => None,
                                },
                            };
                            if let Some(data) = data {
                                outputs.push(InterpreterDisplayOutput {
                                    main_result: frame.channel() == "execute_result",
                                    data,
                                });
                            }
                        }
                    }
                    "error" => {
                        if let Ok(Value::Object(mut object)) = JsonParser::parse(frame.data()) {
                            let name = match object.remove("ename") {
                                Some(Value::String(s)) => s,
                                _ => String::new(),
                            };
                            let value = match object.remove("evalue") {
                                Some(Value::String(s)) => s,
                                _ => String::new(),
                            };
                            let traceback = match object.remove("traceback") {
                                Some(Value::Array(items)) => items
                                    .into_iter()
                                    .filter_map(|v| match v {
                                        Value::String(s) => Some(s),
                                        _ => None,
                                    })
                                    .collect(),
                                _ => Vec::new(),
                            };
                            error = Some(InterpreterCodeError {
                                name,
                                value,
                                traceback,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        Self {
            execution,
            stdout,
            stderr,
            outputs,
            error,
        }
    }
    pub(crate) fn into_execution(self) -> ProcessExecutionResult {
        self.execution
    }
    /// The fresh terminal snapshot.
    pub fn status(&self) -> &ProcessStatus {
        self.execution.status()
    }
    /// Retained raw pages and collector metadata; may be incomplete.
    pub fn raw_logs(&self) -> &CollectedProcessLogs {
        self.execution.logs()
    }
    /// Sensitive projected stdout.
    pub fn expose_stdout(&self) -> &str {
        &self.stdout
    }
    /// Sensitive projected stderr.
    pub fn expose_stderr(&self) -> &str {
        &self.stderr
    }
    /// Sensitive, opaque and untrusted display data; never rendered or decoded.
    pub fn expose_outputs(&self) -> &[InterpreterDisplayOutput] {
        &self.outputs
    }
    /// Last valid structured error frame, if any.
    pub fn expose_error(&self) -> Option<&InterpreterCodeError> {
        self.error.as_ref()
    }
}

/// An opaque MIME map supplied by the remote process; do not trust or render it.
pub struct InterpreterDisplayOutput {
    main_result: bool,
    data: Map<String, Value>,
}
impl fmt::Debug for InterpreterDisplayOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InterpreterDisplayOutput([REDACTED])")
    }
}
impl InterpreterDisplayOutput {
    /// True only for execute_result frames.
    pub fn is_main_result(&self) -> bool {
        self.main_result
    }
    /// Sensitive arbitrary JSON MIME values.
    pub fn expose_data(&self) -> &Map<String, Value> {
        &self.data
    }
}

/// Strict string-only projection of the last valid error object.
pub struct InterpreterCodeError {
    name: String,
    value: String,
    traceback: Vec<String>,
}
impl fmt::Debug for InterpreterCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InterpreterCodeError([REDACTED])")
    }
}
impl InterpreterCodeError {
    /// Sensitive error name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    /// Sensitive error value.
    pub fn expose_value(&self) -> &str {
        &self.value
    }
    /// Sensitive traceback lines.
    pub fn expose_traceback(&self) -> &[String] {
        &self.traceback
    }
}
