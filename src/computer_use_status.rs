//! Bounded, read-only computer-use status observation.
use crate::{
    computer_use::PreparedComputerUse, toolbox_read_json::read_toolbox_json, Error, JsonParser,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// Classification of an exact status/desktop pair, not a readiness guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputerUseStatusKind {
    NotStarted,
    Starting,
    Ready,
    Failed,
    Unknown,
}

/// One observation; raw strings may contain sensitive server data.
pub struct ComputerUseStatus {
    kind: ComputerUseStatusKind,
    status: String,
    desktop: String,
    cause: Option<ComputerUseFailure>,
}

/// Server-supplied failure details, explicitly exposed only via accessors.
pub struct ComputerUseFailure {
    code: String,
    message: String,
}

impl ComputerUseStatus {
    /// Exact-pair classification; an unknown pair retains its raw values.
    pub fn kind(&self) -> ComputerUseStatusKind {
        self.kind
    }
    /// Potentially sensitive exact server status string.
    pub fn expose_status(&self) -> &str {
        &self.status
    }
    /// Potentially sensitive exact server desktop string.
    pub fn expose_desktop(&self) -> &str {
        &self.desktop
    }
    /// Failure information when supplied and valid.
    pub fn cause(&self) -> Option<&ComputerUseFailure> {
        self.cause.as_ref()
    }
}
impl ComputerUseFailure {
    /// Potentially sensitive, unnormalized server code.
    pub fn expose_code(&self) -> &str {
        &self.code
    }
    /// Potentially sensitive server message.
    pub fn expose_message(&self) -> &str {
        &self.message
    }
}
impl fmt::Debug for ComputerUseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComputerUseStatus")
            .field("kind", &self.kind)
            .field("details", &"[REDACTED]")
            .finish()
    }
}
impl fmt::Debug for ComputerUseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseFailure([REDACTED])")
    }
}

fn project(value: Value) -> Result<ComputerUseStatus, Error> {
    let obj = value.as_object().ok_or(Error::InvalidResponse)?;
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)?;
    let desktop = obj
        .get("desktop")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)?;
    let cause = match obj.get("cause") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let cause = value.as_object().ok_or(Error::InvalidResponse)?;
            Some(ComputerUseFailure {
                code: cause
                    .get("code")
                    .and_then(Value::as_str)
                    .ok_or(Error::InvalidResponse)?
                    .to_owned(),
                message: cause
                    .get("message")
                    .and_then(Value::as_str)
                    .ok_or(Error::InvalidResponse)?
                    .to_owned(),
            })
        }
    };
    let kind = match (status, desktop) {
        ("inactive", "not_started") if cause.is_none() => ComputerUseStatusKind::NotStarted,
        ("inactive", "starting") if cause.is_none() => ComputerUseStatusKind::Starting,
        ("active", "ready") if cause.is_none() => ComputerUseStatusKind::Ready,
        ("inactive", "failed") if cause.is_some() => ComputerUseStatusKind::Failed,
        ("inactive", "not_started" | "starting" | "failed") | ("active", "ready") => {
            return Err(Error::InvalidResponse)
        }
        _ => ComputerUseStatusKind::Unknown,
    };
    Ok(ComputerUseStatus {
        kind,
        status: status.to_owned(),
        desktop: desktop.to_owned(),
        cause,
    })
}

impl PreparedComputerUse {
    /// Read one status using only the prepared bearer; no waiting, retries or refresh.
    ///
    /// This observation proves neither readiness nor live grant sufficiency. The
    /// endpoint must be trusted; HTTP is for trusted local/private networks only.
    /// Strict bounded decoding intentionally narrows Python behavior.
    pub async fn get_status(&self) -> Result<ComputerUseStatus, Error> {
        self.get_status_with_timeout(Duration::from_secs(60)).await
    }
    async fn get_status_with_timeout(&self, timeout: Duration) -> Result<ComputerUseStatus, Error> {
        let value = read_toolbox_json(&self.toolbox, "/computeruse/status", timeout, |body| {
            JsonParser::parse(body)
        })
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
    const WATCH: Duration = Duration::from_secs(10);
    const QUIET: Duration = Duration::from_millis(80);
    const BASE: &[u8] = br#"{"status":"active","desktop":"ready"}"#;
    const TOKEN: &str = "bearer-secret";
    const PLATFORM: &str = "platform-secret";
    async fn listener() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u = format!("http://{}", l.local_addr().unwrap());
        (l, u)
    }
    fn prepared(endpoint: String) -> PreparedComputerUse {
        PreparedComputerUse {
            toolbox: PreparedToolbox {
                endpoint,
                token: TOKEN.into(),
                expires_at: "expiry".into(),
            },
        }
    }
    async fn request(s: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut b = [0; 4096];
        loop {
            let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
            assert!(n > 0);
            data.extend_from_slice(&b[..n]);
            if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let h = std::str::from_utf8(&data[..i]).unwrap();
                let len = header(h, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
                if data.len() >= i + 4 + len {
                    assert_eq!(data.len(), i + 4 + len);
                    return data;
                }
            }
        }
    }
    fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
        h.lines()
            .filter_map(|s| s.split_once(':'))
            .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
    }
    fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut v = format!(
            "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        v.extend_from_slice(body);
        v
    }
    async fn quiet(l: &TcpListener) {
        assert!(timeout(QUIET, l.accept()).await.is_err());
    }
    fn private(e: &Error, url: &str) {
        for text in [format!("{e:?}"), e.to_string()] {
            for secret in [TOKEN, PLATFORM, "response-secret", url] {
                assert!(!text.contains(secret));
            }
        }
    }
    async fn exchange(wire: Vec<u8>) -> Result<ComputerUseStatus, Error> {
        let (l, url) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(&wire).await.unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let r = timeout(WATCH, prepared(format!("{url}/prefix")).get_status())
            .await
            .unwrap();
        if let Err(e) = &r {
            private(e, &url);
        }
        release.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
        r
    }
    async fn json(body: &[u8]) -> Result<ComputerUseStatus, Error> {
        exchange(reply(200, "Content-Type: application/json\r\n", body)).await
    }
    #[tokio::test]
    async fn preparation_and_wire_isolation() {
        let (platform, platform_url) = listener().await;
        let (one, u1) = listener().await;
        let (two, u2) = listener().await;
        let urls = [format!("{u1}/prefix-one"), format!("{u2}/prefix-two")];
        let (release_platform, platform_released) = tokio::sync::oneshot::channel();
        let pt = tokio::spawn(async move {
            for (index, url) in urls.iter().enumerate() {
                let id = if index == 0 { "id-one" } else { "id-two" };
                for step in 0..2 {
                    let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                    let req = request(&mut s).await;
                    let h = std::str::from_utf8(&req).unwrap();
                    assert_eq!(header(h, "authorization"), Some("Bearer platform-secret"));
                    let value = if step == 0 {
                        assert!(h.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                        serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                    } else {
                        assert!(h.starts_with(&format!(
                            "POST /sandboxes/{id}/access-token HTTP/1.1\r\n"
                        )));
                        let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        assert_eq!(&req[i..], br#"{"operations":["desktop"],"ports":[]}"#);
                        serde_json::json!({"access_token":if index==0{"token-one"}else{"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                    };
                    s.write_all(&reply(
                        200,
                        "Content-Type: application/json\r\n",
                        value.to_string().as_bytes(),
                    ))
                    .await
                    .unwrap();
                }
            }
            timeout(WATCH, platform_released).await.unwrap().unwrap();
            quiet(&platform).await;
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(PLATFORM.into()),
            api_url: Some(platform_url),
        })
        .unwrap();
        let a = client.prepare_computer_use("id-one").await.unwrap();
        let b = client.prepare_computer_use("id-two").await.unwrap();
        let serve = |l: TcpListener, path: &'static str, token: &'static str| {
            tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                let text = std::str::from_utf8(&req).unwrap();
                assert!(text.starts_with(path));
                assert_eq!(header(text, "authorization"), Some(token));
                assert_eq!(header(text, "accept"), Some("application/json"));
                assert_eq!(header(text, "accept-encoding"), Some("identity"));
                assert_eq!(header(text, "x-daytona-source"), Some("sdk-rust"));
                assert_eq!(
                    header(text, "x-daytona-sdk-version"),
                    Some(env!("CARGO_PKG_VERSION"))
                );
                assert_eq!(
                    header(text, "user-agent"),
                    Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
                );
                assert!(!text.contains(PLATFORM));
                assert!(text.ends_with("\r\n\r\n"));
                s.write_all(&reply(200, "Content-Type: application/json\r\n", BASE))
                    .await
                    .unwrap();
                quiet(&l).await;
            })
        };
        let ta = serve(
            one,
            "GET /prefix-one/id-one/computeruse/status HTTP/1.1\r\n",
            "Bearer token-one",
        );
        let tb = serve(
            two,
            "GET /prefix-two/id-two/computeruse/status HTTP/1.1\r\n",
            "Bearer token-two",
        );
        assert_eq!(
            a.get_status().await.unwrap().kind(),
            ComputerUseStatusKind::Ready
        );
        assert_eq!(
            b.get_status().await.unwrap().kind(),
            ComputerUseStatusKind::Ready
        );
        timeout(WATCH, ta).await.unwrap().unwrap();
        timeout(WATCH, tb).await.unwrap().unwrap();
        release_platform.send(()).unwrap();
        timeout(WATCH, pt).await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn prepared_failures_do_not_remint_or_leak_sensitive_data() {
        for status in [200, 401, 403, 404] {
            let (platform, platform_url) = listener().await;
            let (toolbox, toolbox_url) = listener().await;
            let (release_platform, platform_released) = tokio::sync::oneshot::channel();
            let endpoint = format!("{toolbox_url}/sensitive-endpoint");
            let endpoint_for_server = endpoint.clone();
            let pt = tokio::spawn(async move {
                for step in 0..2 {
                    let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                    let req = request(&mut s).await;
                    let h = std::str::from_utf8(&req).unwrap();
                    assert_eq!(header(h, "authorization"), Some("Bearer platform-secret"));
                    let body = if step == 0 {
                        assert!(h.starts_with("GET /sandboxes/id HTTP/1.1\r\n"));
                        serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint_for_server})
                    } else {
                        assert!(h.starts_with("POST /sandboxes/id/access-token HTTP/1.1\r\n"));
                        let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        assert_eq!(&req[i..], br#"{"operations":["desktop"],"ports":[]}"#);
                        serde_json::json!({"access_token":"prepared-token-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                    };
                    s.write_all(&reply(
                        200,
                        "Content-Type: application/json\r\n",
                        body.to_string().as_bytes(),
                    ))
                    .await
                    .unwrap();
                }
                timeout(WATCH, platform_released).await.unwrap().unwrap();
                quiet(&platform).await;
            });
            let (release_toolbox, toolbox_released) = tokio::sync::oneshot::channel();
            let tt = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, toolbox.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                let text = std::str::from_utf8(&req).unwrap();
                assert!(
                    text.starts_with("GET /sensitive-endpoint/id/computeruse/status HTTP/1.1\r\n")
                );
                assert_eq!(
                    header(text, "authorization"),
                    Some("Bearer prepared-token-secret")
                );
                assert!(!text.contains(PLATFORM));
                let body =
                    br#"{"owner":"daemon","state":"ready","extra":"response-secret","broken":}"#;
                if status == 403 {
                    s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\n\r\n").await.unwrap();
                } else {
                    s.write_all(&reply(status, "Content-Type: application/json\r\n", body))
                        .await
                        .unwrap();
                }
                timeout(WATCH, toolbox_released).await.unwrap().unwrap();
                quiet(&toolbox).await;
            });
            let client = DaytonaClient::new(DaytonaConfig {
                api_key: Some(PLATFORM.into()),
                api_url: Some(platform_url.clone()),
            })
            .unwrap();
            let p = client.prepare_computer_use("id").await.unwrap();
            let error = timeout(WATCH, p.get_status()).await.unwrap().unwrap_err();
            assert_eq!(
                error,
                if status == 200 {
                    Error::InvalidResponse
                } else {
                    Error::HttpStatus { status }
                }
            );
            for formatted in [format!("{error:?}"), error.to_string()] {
                for secret in [
                    "prepared-token-secret",
                    PLATFORM,
                    "response-secret",
                    &endpoint,
                    &toolbox_url,
                    &platform_url,
                ] {
                    assert!(!formatted.contains(secret), "error leaked a sentinel");
                }
            }
            release_toolbox.send(()).unwrap();
            release_platform.send(()).unwrap();
            timeout(WATCH, tt).await.unwrap().unwrap();
            timeout(WATCH, pt).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn success_header_validation_and_compression() {
        for headers in ["Content-Type: application/json\r\n", "Content-Type: application/vnd.example+JSON; p=\"a\\\"b\"\r\nContent-Encoding: Identity\r\n"] {
        assert!(exchange(reply(200, headers, BASE)).await.is_ok());
    }
        for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/+json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n"] {
        assert_eq!(exchange(reply(200, headers, BASE)).await.unwrap_err(), Error::InvalidResponse);
    }
        let mut compressed = Vec::new();
        {
            use std::io::Write;
            let mut gz =
                flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::default());
            gz.write_all(BASE).unwrap();
            gz.finish().unwrap();
        }
        assert_eq!(
            exchange(reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &compressed
            ))
            .await
            .unwrap_err(),
            Error::InvalidResponse
        );
    }

    #[tokio::test]
    async fn status_and_invalid_headers_precede_held_body_and_redirect() {
        for status in [302, 401, 403, 404, 500, 200] {
            let (l, url) = listener().await;
            let (destination, dest) = listener().await;
            let (sent, received) = tokio::sync::oneshot::channel();
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                let h=format!("HTTP/1.1 {status} X\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nLocation: {dest}/redirect\r\nContent-Length: 999\r\n\r\n");
                s.write_all(h.as_bytes()).await.unwrap();
                sent.send(()).unwrap();
                timeout(WATCH, released).await.unwrap().unwrap();
                let mut b = [0; 1];
                match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                    Ok(0) | Err(_) => {}
                    other => panic!("expected closed peer: {other:?}"),
                };
                quiet(&l).await;
                quiet(&destination).await;
            });
            let p = prepared(url.clone());
            let call = p.get_status();
            tokio::pin!(call);
            tokio::select! { r=&mut call => { let e=r.unwrap_err(); if status==200 {assert_eq!(e,Error::InvalidResponse);} else {assert_eq!(e,Error::HttpStatus{status});} private(&e,&url); }, _=timeout(WATCH, async {received.await.unwrap(); std::future::pending::<()>().await}) => panic!("body was read before error") }
            release.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn inclusive_streamed_boundaries() {
        for length in [65_536, 65_537] {
            let (l, url) = listener().await;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
                assert!(slot.borrow_mut().replace(seen_tx).is_none());
            });
            let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
                s.write_all(BASE).await.unwrap();
                timeout(WATCH, continue_rx).await.unwrap().unwrap();
                s.write_all(&vec![b' '; length - BASE.len()]).await.unwrap();
                s.shutdown().await.unwrap();
                quiet(&l).await;
            });
            let operation = tokio::spawn(async move { prepared(url).get_status().await });
            timeout(WATCH, seen_rx).await.unwrap().unwrap();
            continue_tx.send(()).unwrap();
            let result = timeout(WATCH, operation).await.unwrap().unwrap();
            if length == 65_536 {
                assert_eq!(result.unwrap().kind(), ComputerUseStatusKind::Ready);
            } else {
                assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn status_pair_and_cause_projection() {
        for (status, desktop, kind) in [
            ("inactive", "not_started", ComputerUseStatusKind::NotStarted),
            ("inactive", "starting", ComputerUseStatusKind::Starting),
            ("active", "ready", ComputerUseStatusKind::Ready),
        ] {
            for cause in [None, Some(serde_json::Value::Null)] {
                let mut obj = serde_json::json!({"status":status,"desktop":desktop});
                if let Some(cause) = cause {
                    obj["cause"] = cause;
                }
                let result = json(obj.to_string().as_bytes()).await.unwrap();
                assert_eq!(result.kind(), kind);
                assert_eq!(
                    (result.expose_status(), result.expose_desktop()),
                    (status, desktop)
                );
                assert!(result.cause().is_none());
            }
            let obj = serde_json::json!({"status":status,"desktop":desktop,"cause":{"code":"c","message":"m"}});
            assert_eq!(
                json(obj.to_string().as_bytes()).await.unwrap_err(),
                Error::InvalidResponse
            );
        }
        for cause in [None, Some(serde_json::Value::Null)] {
            let mut obj = serde_json::json!({"status":"inactive","desktop":"failed"});
            if let Some(cause) = cause {
                obj["cause"] = cause;
            }
            assert_eq!(
                json(obj.to_string().as_bytes()).await.unwrap_err(),
                Error::InvalidResponse
            );
        }
        for code in ["", "code-secret"] {
            let obj = serde_json::json!({"status":"inactive","desktop":"failed","extra":{"x":true},"cause":{"code":code,"message":"message-secret ☃","extra":[1]}});
            let result = json(obj.to_string().as_bytes()).await.unwrap();
            assert_eq!(result.kind(), ComputerUseStatusKind::Failed);
            let cause = result.cause().unwrap();
            assert_eq!(cause.expose_code(), code);
            assert_eq!(cause.expose_message(), "message-secret ☃");
            assert!(!format!("{result:?} {cause:?}").contains("message-secret"));
            assert!(!format!("{result:?} {cause:?}").contains("code-secret"));
        }
        for (status, desktop) in [
            ("active", "failed"),
            ("inactive", "ready"),
            ("", ""),
            ("Active", "ready"),
            ("future-status-secret", "future-desktop-secret"),
        ] {
            for cause in [
                None,
                Some(serde_json::Value::Null),
                Some(serde_json::json!({"code":"unknown-code-secret","message":"message-secret"})),
            ] {
                let mut obj = serde_json::json!({"status":status,"desktop":desktop});
                if let Some(cause) = cause.clone() {
                    obj["cause"] = cause;
                }
                let result = json(obj.to_string().as_bytes()).await.unwrap();
                assert_eq!(result.kind(), ComputerUseStatusKind::Unknown);
                assert_eq!(
                    (result.expose_status(), result.expose_desktop()),
                    (status, desktop)
                );
                assert_eq!(
                    result.cause().map(ComputerUseFailure::expose_code),
                    if cause.as_ref().is_some_and(serde_json::Value::is_object) {
                        Some("unknown-code-secret")
                    } else {
                        None
                    }
                );
                for secret in [
                    "future-status-secret",
                    "future-desktop-secret",
                    "unknown-code-secret",
                    "message-secret",
                ] {
                    assert!(!format!("{result:?}").contains(secret));
                }
            }
        }
    }

    #[tokio::test]
    async fn invalid_fields_and_strict_json() {
        for field in ["status", "desktop"] {
            for value in [
                None,
                Some(serde_json::Value::Null),
                Some(serde_json::json!(123)),
                Some(serde_json::json!({})),
                Some(serde_json::json!(false)),
            ] {
                let mut obj = serde_json::json!({"status":"active","desktop":"ready"});
                if let Some(value) = value {
                    obj[field] = value;
                } else {
                    obj.as_object_mut().unwrap().remove(field);
                }
                assert_eq!(
                    json(obj.to_string().as_bytes()).await.unwrap_err(),
                    Error::InvalidResponse
                );
            }
        }
        for value in [
            serde_json::json!(1),
            serde_json::json!("bad"),
            serde_json::json!([]),
            serde_json::json!(false),
        ] {
            let obj = serde_json::json!({"status":"future","desktop":"future","cause":value});
            assert_eq!(
                json(obj.to_string().as_bytes()).await.unwrap_err(),
                Error::InvalidResponse
            );
        }
        for field in ["code", "message"] {
            for value in [
                None,
                Some(serde_json::Value::Null),
                Some(serde_json::json!(123)),
                Some(serde_json::json!({})),
                Some(serde_json::json!(false)),
            ] {
                let mut obj = serde_json::json!({"status":"future","desktop":"future","cause":{"code":"c","message":"m"}});
                if let Some(value) = value {
                    obj["cause"][field] = value;
                } else {
                    obj["cause"].as_object_mut().unwrap().remove(field);
                }
                assert_eq!(
                    json(obj.to_string().as_bytes()).await.unwrap_err(),
                    Error::InvalidResponse
                );
            }
        }
        for body in [
            b"[]".as_slice(),
            b"null",
            b"",
            b"{\"status\":\"active\",\"desktop\":\"ready\"} trailing",
            b"{\"status\":\"active\",\"desktop\":\"ready\",}",
            b"{\"status\":\"active\",\"desktop\":\"ready\",\"extra\":\"\xff\"}",
            b"{\"status\":\"active\",\"desktop\":\"ready\",\"extra\":{\"x\":1,\"x\":2}}",
            b"{\"status\":\"active\",\"status\":\"inactive\",\"desktop\":\"ready\"}",
            b"{\"status\":\"active\",\"desktop\":\"ready\",\"extra\":1e999}",
        ] {
            assert_eq!(json(body).await.unwrap_err(), Error::InvalidResponse);
        }
        let deep = format!(
            "{{\"status\":\"active\",\"desktop\":\"ready\",\"extra\":{}0{}}}",
            "[".repeat(128),
            "]".repeat(128)
        );
        assert_eq!(
            json(deep.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn observed_stalled_body_times_out_and_closes() {
        let (l, url) = listener().await;
        let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
            assert!(slot.borrow_mut().replace(chunk_tx).is_none());
        });
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"status\":").await.unwrap();
            let mut b = [0; 1];
            match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                Ok(0) => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                other => panic!("expected peer closure: {other:?}"),
            }
            quiet(&l).await;
        });
        let p = prepared(url.clone());
        let call = p.get_status_with_timeout(Duration::from_millis(500));
        tokio::pin!(call);
        tokio::select! {
            _ = &mut call => panic!("operation completed before observed chunk"),
            result = timeout(WATCH, chunk_rx) => result.unwrap().unwrap(),
        }
        let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
        assert_eq!(error, Error::Timeout);
        private(&error, &url);
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
