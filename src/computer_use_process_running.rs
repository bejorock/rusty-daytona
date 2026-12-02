//! One read-only named computer-use add-on process observation.
use crate::{
    encode_sandbox_id, toolbox_read_json::read_toolbox_json, validate_sandbox_id, Error,
    JsonParser, PreparedComputerUse,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// A server-reported running flag and name, not proof of process identity or readiness.
/// The name is sensitive and is exposed only through the explicit accessor.
pub struct ComputerUseProcessRunningStatus {
    process_name: String,
    running: bool,
}

impl ComputerUseProcessRunningStatus {
    /// The exact server-reported name, which need not match the requested name.
    pub fn expose_process_name(&self) -> &str {
        &self.process_name
    }

    /// The exact server-reported running flag, not a freshness guarantee.
    pub fn running(&self) -> bool {
        self.running
    }
}

impl fmt::Debug for ComputerUseProcessRunningStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseProcessRunningStatus([REDACTED])")
    }
}

/// `suffix` must be one of the internal literals `status`, `logs`, `errors`, or `restart`.
pub(crate) fn named_process_route(name: &str, suffix: &str) -> Result<String, Error> {
    validate_sandbox_id(name).map_err(|_| Error::InvalidConfig)?;
    Ok(format!(
        "/computeruse/process/{}/{suffix}",
        encode_sandbox_id(name)
    ))
}

fn project(value: Value) -> Result<ComputerUseProcessRunningStatus, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let process_name = object
        .get("processName")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)?
        .to_owned();
    let running = object
        .get("running")
        .and_then(Value::as_bool)
        .ok_or(Error::InvalidResponse)?;
    Ok(ComputerUseProcessRunningStatus {
        process_name,
        running,
    })
}

impl PreparedComputerUse {
    /// Read a named add-on's status once using the prepared desktop bearer.
    ///
    /// Like Python, this preserves the returned name even if empty or mismatched.
    /// Unlike Python, the response is strictly parsed and bounded to 65,536 bytes;
    /// unknown properties are discarded and errors are sanitized. The 60-second
    /// request/body timeout is not a hard-realtime bound on synchronous parsing.
    /// No retry, redirect, refresh, grant widening, or follow-up is performed.
    /// The bearer is not a read-only permission boundary, and endpoint validation
    /// is not SSRF protection. Neither live authorization nor freshness is proven.
    pub async fn get_process_running_status(
        &self,
        name: &str,
    ) -> Result<ComputerUseProcessRunningStatus, Error> {
        self.get_process_running_status_with_timeout(name, Duration::from_secs(60))
            .await
    }

    async fn get_process_running_status_with_timeout(
        &self,
        name: &str,
        timeout: Duration,
    ) -> Result<ComputerUseProcessRunningStatus, Error> {
        let route = named_process_route(name, "status")?;
        let value = read_toolbox_json(&self.toolbox, &route, timeout, |body| {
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
    const QUIET: Duration = Duration::from_millis(60);
    const TOKEN: &str = "running-token-secret";
    const KEY: &str = "running-platform-secret";
    const BODY: &[u8] = br#"{"processName":"response-secret","running":true}"#;

    async fn listener() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        (listener, url)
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
        let mut buf = [0; 4096];
        loop {
            let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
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
            .filter_map(|line| line.split_once(':'))
            .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
    }
    fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut result = format!(
            "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        result.extend_from_slice(body);
        result
    }
    async fn quiet(listener: &TcpListener) {
        assert!(timeout(QUIET, listener.accept()).await.is_err());
    }
    fn private(error: &Error, url: &str) {
        for text in [format!("{error:?}"), error.to_string()] {
            for secret in [TOKEN, KEY, "response-secret", "input-secret", url] {
                assert!(!text.contains(secret));
            }
        }
    }
    async fn exchange(wire: Vec<u8>) -> Result<ComputerUseProcessRunningStatus, Error> {
        let (listener, url) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let req = request(&mut stream).await;
            assert!(req
                .starts_with(b"GET /prefix/computeruse/process/input-secret/status HTTP/1.1\r\n"));
            stream.write_all(&wire).await.unwrap();
            stream.shutdown().await.unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&listener).await;
        });
        let result = timeout(
            WATCH,
            prepared(format!("{url}/prefix")).get_process_running_status("input-secret"),
        )
        .await
        .unwrap();
        if let Err(e) = &result {
            private(e, &url);
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
        result
    }
    async fn json(body: &[u8]) -> Result<ComputerUseProcessRunningStatus, Error> {
        exchange(reply(200, "Content-Type: application/json\r\n", body)).await
    }

    #[tokio::test]
    async fn preflight_is_first_poll_no_io() {
        let (listener, url) = listener().await;
        let p = prepared(url.clone());
        for name in ["", " \t\n", "\u{1c}\u{1d}\u{1e}\u{1f}\u{85}", ".", ".."] {
            let e = timeout(WATCH, p.get_process_running_status(name))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(e, Error::InvalidConfig);
            private(&e, &url);
        }
        quiet(&listener).await;
        assert_eq!(
            named_process_route(" . ", "logs").unwrap(),
            "/computeruse/process/%20.%20/logs"
        );
        assert_eq!(
            named_process_route("...", "errors").unwrap(),
            "/computeruse/process/.../errors"
        );
    }

    #[tokio::test]
    async fn independently_prepared_wire_pairs() {
        let (platform, platform_url) = listener().await;
        let (one, url1) = listener().await;
        let (two, url2) = listener().await;
        let urls = [format!("{url1}/prefix-one"), format!("{url2}/prefix-two")];
        let (release, released) = tokio::sync::oneshot::channel();
        let pt = tokio::spawn(async move {
            for (i, url) in urls.iter().enumerate() {
                let id = if i == 0 { "id-one" } else { "id-two" };
                for step in 0..2 {
                    let (mut stream, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                    let req = request(&mut stream).await;
                    let text = std::str::from_utf8(&req).unwrap();
                    assert_eq!(
                        header(text, "authorization"),
                        Some("Bearer running-platform-secret")
                    );
                    let body = if step == 0 {
                        assert!(text.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                        serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                    } else {
                        assert!(text.starts_with(&format!(
                            "POST /sandboxes/{id}/access-token HTTP/1.1\r\n"
                        )));
                        let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        assert_eq!(&req[pos..], br#"{"operations":["desktop"],"ports":[]}"#);
                        serde_json::json!({"access_token":if i == 0 {"token-one"} else {"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                    };
                    stream
                        .write_all(&reply(
                            200,
                            "Content-Type: application/json\r\n",
                            body.to_string().as_bytes(),
                        ))
                        .await
                        .unwrap();
                }
            }
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&platform).await;
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(platform_url),
        })
        .unwrap();
        let a = timeout(WATCH, client.prepare_computer_use("id-one"))
            .await
            .unwrap()
            .unwrap();
        let b = timeout(WATCH, client.prepare_computer_use("id-two"))
            .await
            .unwrap()
            .unwrap();
        let serve = |listener: TcpListener,
                     prefix: &'static str,
                     token: &'static str,
                     other: &'static str| {
            tokio::spawn(async move {
                let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
                let req = request(&mut stream).await;
                let text = std::str::from_utf8(&req).unwrap();
                assert!(text.starts_with(prefix));
                assert!(text.ends_with("\r\n\r\n"));
                assert_eq!(header(text, "authorization"), Some(token));
                assert!(!text.contains(KEY));
                assert!(!text.contains(other));
                for (name, value) in [
                    ("accept", "application/json"),
                    ("accept-encoding", "identity"),
                    ("x-daytona-source", "sdk-rust"),
                    ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
                    (
                        "user-agent",
                        concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
                    ),
                ] {
                    assert_eq!(header(text, name), Some(value));
                }
                stream
                    .write_all(&reply(200, "Content-Type: application/json\r\n", BODY))
                    .await
                    .unwrap();
                quiet(&listener).await;
            })
        };
        let ta = serve(one, "GET /prefix-one/id-one/computeruse/process/%20%25%2F%3F%23%1C%E9%9B%AA%20/status HTTP/1.1\r\n", "Bearer token-one", "token-two");
        let tb = serve(
            two,
            "GET /prefix-two/id-two/computeruse/process/%20.%20/status HTTP/1.1\r\n",
            "Bearer token-two",
            "token-one",
        );
        assert!(
            timeout(WATCH, a.get_process_running_status(" %/?#\u{1c}雪 "))
                .await
                .unwrap()
                .unwrap()
                .running()
        );
        assert!(timeout(WATCH, b.get_process_running_status(" . "))
            .await
            .unwrap()
            .unwrap()
            .running());
        timeout(WATCH, ta).await.unwrap().unwrap();
        timeout(WATCH, tb).await.unwrap().unwrap();
        release.send(()).unwrap();
        timeout(WATCH, pt).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn projection_and_strict_json() {
        for (name, running) in [("", false), ("雪 🪟", true), ("mismatched-secret", false)] {
            let body = serde_json::json!({"processName":name,"running":running,"extra":{"ok":[1,true,null]}}).to_string();
            let result = json(body.as_bytes()).await.unwrap();
            assert_eq!(result.expose_process_name(), name);
            assert_eq!(result.running(), running);
            let debug = format!("{result:?}");
            assert!(!debug.contains("mismatched-secret"));
            assert!(!debug.contains("true"));
            assert!(!debug.contains("false"));
        }
        for body in [
            b"[]".as_slice(),
            b"null",
            b"{}",
            br#"{"processName":"a"}"#,
            br#"{"running":true}"#,
            br#"{"processName":null,"running":true}"#,
            br#"{"processName":1,"running":true}"#,
            br#"{"processName":false,"running":true}"#,
            br#"{"processName":{},"running":true}"#,
            br#"{"processName":"a","running":null}"#,
            br#"{"processName":"a","running":1}"#,
            br#"{"processName":"a","running":"true"}"#,
            br#"{"processName":"a","running":[]}"#,
            br#"{"ProcessName":"a","running":true}"#,
            br#"{"processName":"a","Running":true}"#,
            br#"{"processName":"a","running":true,"extra":[1,]}"#,
            br#"{"processName":"a","running":true,"extra":{"x":1,"x":2}}"#,
            br#"{"processName":"a","processName":"b","running":true}"#,
            br#"{"processName":"a","running":true,"running":false}"#,
            b"{\"processName\":\"a\",\"running\":true,\"extra\":\"\xff\"}",
            br#"{"processName":"a","running":true} trailing"#,
            br#"{"processName":"a","running":true,"extra":1e999}"#,
        ] {
            assert_eq!(json(body).await.unwrap_err(), Error::InvalidResponse);
        }
    }

    #[tokio::test]
    async fn media_encoding_and_actual_body_caps() {
        for headers in ["Content-Type: application/json\r\n", "Content-Type: application/vnd.test+JSON; p=\"a\\\"b\"\r\nContent-Encoding: Identity\r\n"] {
            assert!(exchange(reply(200, headers, BODY)).await.is_ok());
        }
        for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
            assert_eq!(exchange(reply(200, headers, BODY)).await.unwrap_err(), Error::InvalidResponse);
        }
        for size in [65_536, 65_537] {
            let mut body = BODY.to_vec();
            body.resize(size, b' ');
            // Close-delimited framing: no Content-Length is advertised.
            let mut wire =
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
                    .to_vec();
            wire.extend(body);
            let result = exchange(wire).await;
            if size == 65_536 {
                assert!(result.unwrap().running());
            } else {
                assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            }
        }
    }

    #[tokio::test]
    async fn status_first_stalled_body_and_no_redirect() {
        for status in [302, 401, 403, 404, 503] {
            let (destination, dest) = listener().await;
            let (listener, url) = listener().await;
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
                request(&mut stream).await;
                stream.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {dest}/secret\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\n\r\n").as_bytes()).await.unwrap();
                timeout(WATCH, released).await.unwrap().unwrap();
                quiet(&listener).await;
                quiet(&destination).await;
            });
            let error = timeout(
                WATCH,
                prepared(url.clone()).get_process_running_status("input-secret"),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(error, Error::HttpStatus { status });
            private(&error, &url);
            release.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn observed_timeout_and_cancellation_close_peer() {
        {
            let (listener, url) = listener().await;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
            let server = tokio::spawn(async move {
                let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
                request(&mut stream).await;
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"processName\":").await.unwrap();
                let mut buf = [0; 1];
                match timeout(WATCH, stream.read(&mut buf)).await.unwrap() {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) => {}
                    other => panic!("expected peer closure: {other:?}"),
                }
                quiet(&listener).await;
            });
            let p = prepared(url.clone());
            let call = p.get_process_running_status_with_timeout(
                "input-secret",
                Duration::from_millis(500),
            );
            tokio::pin!(call);
            tokio::select! {
                _ = &mut call => panic!("completed before observed body"),
                result = timeout(WATCH, seen_rx) => result.unwrap().unwrap(),
            }
            let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
            assert_eq!(error, Error::Timeout);
            private(&error, &url);
            timeout(WATCH, server).await.unwrap().unwrap();
        }
        let (listener, url) = listener().await;
        let (accepted, seen) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            accepted.send(()).unwrap();
            let mut buf = [0; 1];
            match timeout(WATCH, stream.read(&mut buf)).await.unwrap() {
                Ok(0) => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                other => panic!("expected peer closure: {other:?}"),
            }
            quiet(&listener).await;
        });
        let p = prepared(url);
        let mut call = Box::pin(p.get_process_running_status("input-secret"));
        tokio::select! { _ = &mut call => panic!("unexpected completion"), result = timeout(WATCH, seen) => result.unwrap().unwrap() }
        drop(call);
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
