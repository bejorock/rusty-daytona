//! Read-only, bounded observations of computer-use add-on process state.
use crate::{toolbox_read_json::read_toolbox_json, Error, JsonParser, PreparedComputerUse};
use serde_json::Value;
use std::{collections::BTreeMap, fmt, time::Duration};

/// A sorted snapshot of server-supplied process names and statuses.
/// Names and statuses may be sensitive; the observation may be stale.
pub struct ComputerUseProcessStatusMap {
    items: BTreeMap<String, ComputerUseProcessStatus>,
}

/// One server-supplied add-on process status, not a readiness guarantee.
pub struct ComputerUseProcessStatus {
    running: bool,
    priority: i32,
    auto_restart: bool,
    pid: Option<i32>,
    failed: bool,
    restart_attempts: u32,
    restart_backoff_ms: u64,
    status: String,
}

impl ComputerUseProcessStatusMap {
    /// Expose exact, potentially sensitive names in sorted order.
    pub fn expose_items(&self) -> &BTreeMap<String, ComputerUseProcessStatus> {
        &self.items
    }
}
impl ComputerUseProcessStatus {
    /// Server-reported running flag.
    pub fn running(&self) -> bool {
        self.running
    }
    /// Server-reported priority.
    pub fn priority(&self) -> i32 {
        self.priority
    }
    /// Server-reported automatic restart flag.
    pub fn auto_restart(&self) -> bool {
        self.auto_restart
    }
    /// Optional server-reported PID.
    pub fn pid(&self) -> Option<i32> {
        self.pid
    }
    /// Server-reported failure flag.
    pub fn failed(&self) -> bool {
        self.failed
    }
    /// Number of restart attempts.
    pub fn restart_attempts(&self) -> u32 {
        self.restart_attempts
    }
    /// Exact integer backoff in milliseconds.
    pub fn restart_backoff_ms(&self) -> u64 {
        self.restart_backoff_ms
    }
    /// Expose the exact, potentially sensitive status string.
    pub fn expose_status(&self) -> &str {
        &self.status
    }
}
impl fmt::Debug for ComputerUseProcessStatusMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComputerUseProcessStatusMap")
            .field("count", &self.items.len())
            .finish()
    }
}
impl fmt::Debug for ComputerUseProcessStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseProcessStatus([REDACTED])")
    }
}

pub(crate) fn project(value: Value) -> Result<ComputerUseProcessStatusMap, Error> {
    let entries = value.as_object().ok_or(Error::InvalidResponse)?;
    if entries.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    let mut items = BTreeMap::new();
    for (name, value) in entries {
        let obj = value.as_object().ok_or(Error::InvalidResponse)?;
        let boolean = |key: &str| {
            obj.get(key)
                .and_then(Value::as_bool)
                .ok_or(Error::InvalidResponse)
        };
        let integer = |key: &str| {
            obj.get(key)
                .and_then(Value::as_i64)
                .ok_or(Error::InvalidResponse)
        };
        let pid = match obj.get("Pid") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_i64()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or(Error::InvalidResponse)?,
            ),
        };
        let attempts = integer("RestartAttempts")?;
        let backoff = integer("RestartBackoffMs")?;
        items.insert(
            name.clone(),
            ComputerUseProcessStatus {
                running: boolean("Running")?,
                priority: i32::try_from(integer("Priority")?)
                    .map_err(|_| Error::InvalidResponse)?,
                auto_restart: boolean("AutoRestart")?,
                pid,
                failed: boolean("Failed")?,
                restart_attempts: u32::try_from(
                    i32::try_from(attempts).map_err(|_| Error::InvalidResponse)?,
                )
                .map_err(|_| Error::InvalidResponse)?,
                restart_backoff_ms: u64::try_from(backoff)
                    .ok()
                    .filter(|n| *n <= 9_007_199_254_740_991)
                    .ok_or(Error::InvalidResponse)?,
                status: obj
                    .get("Status")
                    .and_then(Value::as_str)
                    .ok_or(Error::InvalidResponse)?
                    .to_owned(),
            },
        );
    }
    Ok(ComputerUseProcessStatusMap { items })
}

impl PreparedComputerUse {
    /// Fetch one bounded status map using the prepared bearer, without retries.
    ///
    /// Python returns insertion-ordered entries, exposes extra fields and converts
    /// backoff milliseconds to float seconds. This partial projection sorts names,
    /// drops extras and retains exact integer milliseconds, with strict JSON and
    /// size limits. State may be stale; the desktop grant is not proof of access.
    pub async fn get_process_status_map(&self) -> Result<ComputerUseProcessStatusMap, Error> {
        self.get_process_status_map_with_timeout(Duration::from_secs(60))
            .await
    }
    async fn get_process_status_map_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<ComputerUseProcessStatusMap, Error> {
        let value = read_toolbox_json(
            &self.toolbox,
            "/computeruse/process-status",
            timeout,
            |body| JsonParser::parse_computer_use_process_map(body),
        )
        .await?;
        project(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DaytonaClient, DaytonaConfig, PreparedToolbox};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    const WATCH: Duration = Duration::from_secs(5);
    const QUIET: Duration = Duration::from_millis(60);
    const ENTRY: &str = r#"{"Running":true,"Priority":-2147483648,"AutoRestart":false,"Pid":2147483647,"Failed":true,"RestartAttempts":2147483647,"RestartBackoffMs":9007199254740991,"Status":"status-secret ☃","extra":{"nested":[1,true]}}"#;

    fn decode(body: &str) -> Result<ComputerUseProcessStatusMap, Error> {
        project(JsonParser::parse_computer_use_process_map(body.as_bytes())?)
    }
    fn wrapped(entry: &str) -> String {
        format!("{{\"name-secret\":{entry}}}")
    }
    fn prepared(url: String) -> PreparedComputerUse {
        PreparedComputerUse {
            toolbox: PreparedToolbox {
                endpoint: url,
                token: "token-secret".into(),
                expires_at: "expiry".into(),
            },
        }
    }
    async fn listen() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u = format!("http://{}", l.local_addr().unwrap());
        (l, u)
    }
    async fn request(s: &mut TcpStream) -> String {
        let mut data = Vec::new();
        loop {
            let mut buf = [0; 1024];
            let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            if data.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(data).unwrap()
    }
    async fn quiet(l: &TcpListener) {
        assert!(timeout(QUIET, l.accept()).await.is_err());
    }
    fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut bytes = format!(
            "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }
    async fn exchange(wire: Vec<u8>) -> Result<ComputerUseProcessStatusMap, Error> {
        let (l, url) = listen().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            assert!(req.starts_with("GET /prefix/computeruse/process-status HTTP/1.1\r\n"));
            assert!(req.ends_with("\r\n\r\n"));
            s.write_all(&wire).await.unwrap();
            quiet(&l).await;
        });
        let result = timeout(
            WATCH,
            prepared(format!("{url}/prefix")).get_process_status_map(),
        )
        .await
        .unwrap();
        if let Err(e) = &result {
            for text in [format!("{e:?}"), e.to_string()] {
                for secret in [
                    "token-secret",
                    "name-secret",
                    "status-secret",
                    "body-secret",
                    &url,
                ] {
                    assert!(!text.contains(secret));
                }
            }
        }
        timeout(WATCH, server).await.unwrap().unwrap();
        result
    }
    async fn json(body: &[u8]) -> Result<ComputerUseProcessStatusMap, Error> {
        exchange(response(200, "Content-Type: application/json\r\n", body)).await
    }
    #[tokio::test]
    async fn projection_and_sensitive_debug() {
        assert!(json(b"{}").await.unwrap().expose_items().is_empty());
        let absent = ENTRY.replace(",\"Pid\":2147483647", "");
        let null = ENTRY
            .replace("\"Pid\":2147483647", "\"Pid\":null")
            .replace("status-secret ☃", "");
        let body = format!("{{\"z/☃\":{ENTRY},\".\":{absent},\"\":{null}}}");
        let result = json(body.as_bytes()).await.unwrap();
        assert_eq!(
            result
                .expose_items()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["", ".", "z/☃"]
        );
        assert_eq!(result.expose_items()[""].pid(), None);
        assert_eq!(result.expose_items()[""].expose_status(), "");
        assert_eq!(result.expose_items()["."].pid(), None);
        let item = &result.expose_items()["z/☃"];
        assert!(item.running());
        assert_eq!(item.priority(), i32::MIN);
        assert!(!item.auto_restart());
        assert_eq!(item.pid(), Some(i32::MAX));
        assert!(item.failed());
        assert_eq!(item.restart_attempts(), i32::MAX as u32);
        assert_eq!(item.restart_backoff_ms(), 9_007_199_254_740_991);
        assert_eq!(item.expose_status(), "status-secret ☃");
        let debug = format!("{result:?} {item:?}");
        assert!(!debug.contains("status-secret"));
        assert!(!debug.contains("z/☃"));
    }
    #[test]
    fn numeric_boundaries_and_invalid_tokens() {
        for (key, original, good, bad) in [
            (
                "Priority",
                "-2147483648",
                vec!["-2147483648", "2147483647", "-0", "0"],
                vec!["-2147483649", "2147483648"],
            ),
            (
                "Pid",
                "2147483647",
                vec!["-2147483648", "2147483647", "-0", "null"],
                vec!["-2147483649", "2147483648"],
            ),
            (
                "RestartAttempts",
                "2147483647",
                vec!["0", "-0", "2147483647"],
                vec!["-1", "2147483648"],
            ),
            (
                "RestartBackoffMs",
                "9007199254740991",
                vec!["0", "-0", "9007199254740991"],
                vec!["-1", "9007199254740992"],
            ),
        ] {
            let old = format!("\"{key}\":{original}");
            for token in good {
                let entry = ENTRY.replace(&old, &format!("\"{key}\":{token}"));
                assert!(decode(&wrapped(&entry)).is_ok(), "{key}: {token}");
            }
            for token in bad.into_iter().chain([
                "1.0",
                "1e0",
                "1e400",
                "9223372036854775808",
                "true",
                "\"1\"",
            ]) {
                let entry = ENTRY.replace(&old, &format!("\"{key}\":{token}"));
                assert_eq!(
                    decode(&wrapped(&entry)).unwrap_err(),
                    Error::InvalidResponse,
                    "{key}: {token}"
                );
            }
        }
    }
    #[test]
    fn strict_fields_and_complete_parse() {
        for (key, original) in [
            ("Running", "true"),
            ("Priority", "-2147483648"),
            ("AutoRestart", "false"),
            ("Failed", "true"),
            ("RestartAttempts", "2147483647"),
            ("RestartBackoffMs", "9007199254740991"),
            ("Status", "\"status-secret ☃\""),
        ] {
            let field = format!("\"{key}\":{original}");
            for replacement in [
                format!("\"wrong{key}\":{original}"),
                format!("\"{key}\":null"),
                format!("\"{key}\":[]"),
            ] {
                assert_eq!(
                    decode(&wrapped(&ENTRY.replace(&field, &replacement))).unwrap_err(),
                    Error::InvalidResponse
                );
            }
        }
        for body in [
            "[]",
            "null",
            "{\"a\":null}",
            "{\"a\":{}} trailing",
            "{\"a\":{},\"a\":{}}",
            "{\"a\":{\"x\":1,\"x\":2}}",
            "{\"a\":{\"extra\":{\"x\":1,\"x\":2}}}",
            "{\"a\":{\"Priority\":01}}",
            "{\"a\":{\"extra\":1e400}}",
        ] {
            assert_eq!(decode(body).unwrap_err(), Error::InvalidResponse, "{body}");
        }
        let deep = format!(
            "{{\"a\":{{\"extra\":{}0{}}}}}",
            "[".repeat(128),
            "]".repeat(128)
        );
        assert_eq!(decode(&deep).unwrap_err(), Error::InvalidResponse);
        assert_eq!(
            JsonParser::parse_computer_use_process_map(b"{\"x\":\"\xff\"}").unwrap_err(),
            Error::InvalidResponse
        );
    }
    #[test]
    fn count_precedes_projection_but_not_parsing() {
        let map = |n: usize, first: &str, last: &str| {
            let entries: Vec<String> = (0..n)
                .map(|i| {
                    format!(
                        "\"{i:03}\":{}",
                        if i == 0 {
                            first
                        } else if i == n - 1 {
                            last
                        } else {
                            ENTRY
                        }
                    )
                })
                .collect();
            format!("{{{}}}", entries.join(","))
        };
        assert_eq!(
            decode(&map(256, ENTRY, ENTRY))
                .unwrap()
                .expose_items()
                .len(),
            256
        );
        let bad = ENTRY.replace("\"Pid\":2147483647", "\"Pid\":1e400");
        assert_eq!(
            decode(&map(256, &bad, ENTRY)).unwrap_err(),
            Error::InvalidResponse
        );
        for (first, last) in [
            (&bad[..], ENTRY),
            (ENTRY, &bad[..]),
            ("null", ENTRY),
            (ENTRY, "{}"),
        ] {
            assert_eq!(
                decode(&map(257, first, last)).unwrap_err(),
                Error::ResponseTooLarge
            );
        }
        assert_eq!(
            decode(&map(257, "{\"x\":1,\"x\":2}", ENTRY)).unwrap_err(),
            Error::InvalidResponse
        );
        assert_eq!(
            decode(&map(257, "{\"Pid\":01}", ENTRY)).unwrap_err(),
            Error::InvalidResponse
        );
    }
    #[tokio::test]
    async fn public_count_and_numeric_precedence() {
        let map = |n: usize, first: &str, last: &str| {
            format!(
                "{{{}}}",
                (0..n)
                    .map(|i| {
                        let value = if i == 0 {
                            first
                        } else if i == n - 1 {
                            last
                        } else {
                            ENTRY
                        };
                        format!("\"{i:03}\":{value}")
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        let bad = ENTRY.replace("\"Pid\":2147483647", "\"Pid\":1e400");
        assert_eq!(
            json(map(256, ENTRY, ENTRY).as_bytes())
                .await
                .unwrap()
                .expose_items()
                .len(),
            256
        );
        for (n, first, last, expected) in [
            (256, bad.as_str(), ENTRY, Error::InvalidResponse),
            (257, bad.as_str(), ENTRY, Error::ResponseTooLarge),
            (257, ENTRY, bad.as_str(), Error::ResponseTooLarge),
            (257, "null", ENTRY, Error::ResponseTooLarge),
            (257, ENTRY, "{}", Error::ResponseTooLarge),
            (257, "{\"x\":1,\"x\":2}", ENTRY, Error::InvalidResponse),
            (257, "{\"Pid\":01}", ENTRY, Error::InvalidResponse),
        ] {
            assert_eq!(
                json(map(n, first, last).as_bytes()).await.unwrap_err(),
                expected
            );
        }
        for (key, original, good, bad) in [
            (
                "Priority",
                "-2147483648",
                vec!["-2147483648", "2147483647", "-0"],
                vec!["-2147483649", "2147483648"],
            ),
            (
                "Pid",
                "2147483647",
                vec!["-2147483648", "2147483647", "-0", "null"],
                vec!["-2147483649", "2147483648"],
            ),
            (
                "RestartAttempts",
                "2147483647",
                vec!["0", "-0", "2147483647"],
                vec!["-1", "2147483648"],
            ),
            (
                "RestartBackoffMs",
                "9007199254740991",
                vec!["0", "-0", "9007199254740991"],
                vec!["-1", "9007199254740992"],
            ),
        ] {
            let old = format!("\"{key}\":{original}");
            for token in good {
                let body = wrapped(&ENTRY.replace(&old, &format!("\"{key}\":{token}")));
                assert!(json(body.as_bytes()).await.is_ok(), "{key}: {token}");
            }
            for token in bad.into_iter().chain([
                "1.0",
                "1e0",
                "1e400",
                "9223372036854775808",
                "true",
                "\"1\"",
            ]) {
                let body = wrapped(&ENTRY.replace(&old, &format!("\"{key}\":{token}")));
                assert_eq!(
                    json(body.as_bytes()).await.unwrap_err(),
                    Error::InvalidResponse,
                    "{key}: {token}"
                );
            }
        }
    }

    #[tokio::test]
    async fn public_redirect_and_stalled_error_are_status_first() {
        for status in [302, 503] {
            let (source, url) = listen().await;
            let (destination, target) = listen().await;
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, source.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                assert!(req.starts_with("GET /computeruse/process-status HTTP/1.1\r\n"));
                s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {target}/redirect\r\nContent-Type: invalid\r\nContent-Length: 100\r\n\r\n").as_bytes()).await.unwrap();
                // Hold the body and listeners open until the public call completes.
                timeout(WATCH, released).await.unwrap().unwrap();
                quiet(&source).await;
                quiet(&destination).await;
            });
            let error = timeout(
                Duration::from_secs(1),
                prepared(url).get_process_status_map(),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(error, Error::HttpStatus { status });
            release.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn wire_headers_and_isolated_bearers() {
        let mut clients = Vec::new();
        let mut platform_tasks = Vec::new();
        let mut toolbox_tasks = Vec::new();
        let mut releases = Vec::new();
        for (id, prefix, key, bearer, other_key, other_bearer) in [
            (
                "id-one",
                "one",
                "platform-one-secret",
                "first-token",
                "platform-two-secret",
                "second-token",
            ),
            (
                "id-two",
                "two",
                "platform-two-secret",
                "second-token",
                "platform-one-secret",
                "first-token",
            ),
        ] {
            let (platform, platform_url) = listen().await;
            let (toolbox, toolbox_url) = listen().await;
            let (release, released) = tokio::sync::oneshot::channel();
            releases.push(release);
            platform_tasks.push(tokio::spawn(async move {
                for step in 0..2 {
                    let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                    // Read the whole grant request, even when its body arrives separately.
                    let mut bytes = Vec::new();
                    loop {
                        let mut buf = [0; 4096];
                        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
                        assert!(n > 0);
                        bytes.extend_from_slice(&buf[..n]);
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                            let len = headers.lines().filter_map(|l| l.split_once(':'))
                                .find_map(|(k, v)| k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().unwrap()))
                                .unwrap_or(0);
                            if bytes.len() < end + 4 + len { continue; }
                            assert_eq!(bytes.len(), end + 4 + len);
                            assert!(headers.lines().filter_map(|l| l.split_once(':')).any(|(name, value)| name.eq_ignore_ascii_case("authorization") && value.trim() == format!("Bearer {key}")));
                            assert!(!headers.contains(other_key));
                            let body = if step == 0 {
                                assert!(headers.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                                assert_eq!(len, 0);
                                serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":format!("{toolbox_url}/{prefix}")})
                            } else {
                                assert!(headers.starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n")));
                                assert_eq!(&bytes[end + 4..], br#"{"operations":["desktop"],"ports":[]}"#);
                                serde_json::json!({"access_token":bearer,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                            };
                            s.write_all(&response(200, "Content-Type: application/json\r\n", body.to_string().as_bytes())).await.unwrap();
                            break;
                        }
                    }
                }
                timeout(WATCH, released).await.unwrap().unwrap();
                quiet(&platform).await;
            }));
            let client = DaytonaClient::new(DaytonaConfig {
                api_key: Some(key.into()),
                api_url: Some(platform_url),
            })
            .unwrap();
            clients.push(client.prepare_computer_use(id).await.unwrap());
            toolbox_tasks.push(tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, toolbox.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                assert!(req.starts_with(&format!(
                    "GET /{prefix}/{id}/computeruse/process-status HTTP/1.1\r\n"
                )));
                assert!(req.ends_with("\r\n\r\n"));
                let lower = req.to_ascii_lowercase();
                for header in [
                    format!("authorization: bearer {bearer}"),
                    "accept: application/json".into(),
                    "accept-encoding: identity".into(),
                    "x-daytona-source: sdk-rust".into(),
                    format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
                    format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
                ] {
                    assert!(lower.lines().any(|line| line == header), "missing header");
                }
                for secret in [key, other_key, other_bearer] {
                    assert!(!req.contains(secret));
                }
                s.write_all(&response(200, "Content-Type: application/json\r\n", b"{}"))
                    .await
                    .unwrap();
                quiet(&toolbox).await;
            }));
        }
        for client in clients {
            assert!(client
                .get_process_status_map()
                .await
                .unwrap()
                .expose_items()
                .is_empty());
        }
        for task in toolbox_tasks {
            timeout(WATCH, task).await.unwrap().unwrap();
        }
        for release in releases {
            release.send(()).unwrap();
        }
        for task in platform_tasks {
            timeout(WATCH, task).await.unwrap().unwrap();
        }
    }
    #[tokio::test]
    async fn media_and_status_errors() {
        for headers in ["Content-Type: application/json\r\n", "Content-Type: application/vendor+json; charset=utf-8\r\nContent-Encoding: identity\r\n"] {
            assert!(exchange(response(200, headers, b"{}")).await.is_ok());
        }
        for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
            assert_eq!(exchange(response(200, headers, b"body-secret")).await.unwrap_err(), Error::InvalidResponse);
        }
        assert_eq!(
            json(b"{\"name-secret\":\xff}").await.unwrap_err(),
            Error::InvalidResponse
        );
        for status in [302, 403, 503] {
            assert_eq!(
                exchange(response(
                    status,
                    "Content-Type: invalid\r\n",
                    b"body-secret"
                ))
                .await
                .unwrap_err(),
                Error::HttpStatus { status }
            );
        }
    }
    #[tokio::test]
    async fn body_bound_actual_chunked_bytes() {
        for size in [65_536, 65_537] {
            let (l, url) = listen().await;
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
                let body = format!("{{}}{}", " ".repeat(size - 2));
                for part in body.as_bytes().chunks(4096) {
                    s.write_all(format!("{:x}\r\n", part.len()).as_bytes())
                        .await
                        .unwrap();
                    s.write_all(part).await.unwrap();
                    s.write_all(b"\r\n").await.unwrap();
                }
                let _ = s.write_all(b"0\r\n\r\n").await;
                quiet(&l).await;
            });
            let result = timeout(WATCH, prepared(url).get_process_status_map())
                .await
                .unwrap();
            if size == 65_536 {
                assert!(result.is_ok());
            } else {
                assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
    #[tokio::test]
    async fn stalled_response_timeout_and_cancellation_close_peer() {
        for cancel in [false, true] {
            let (l, url) = listen().await;
            let (sent, seen) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                sent.send(()).unwrap();
                let mut b = [0];
                assert!(matches!(
                    timeout(WATCH, s.read(&mut b)).await.unwrap(),
                    Ok(0) | Err(_)
                ));
                quiet(&l).await;
            });
            let p = prepared(url);
            let mut call = Box::pin(p.get_process_status_map_with_timeout(if cancel {
                WATCH
            } else {
                Duration::from_millis(200)
            }));
            tokio::select! { _ = seen => {}, r = &mut call => panic!("early response: {r:?}") }
            if cancel {
                drop(call);
            } else {
                assert_eq!(
                    timeout(WATCH, &mut call).await.unwrap().unwrap_err(),
                    Error::Timeout
                );
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}
