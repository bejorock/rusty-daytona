//! Bounded retained stdout from a prepared computer-use endpoint.
use crate::{
    computer_use_process_running::named_process_route, toolbox_read_json::read_toolbox_json, Error,
    JsonParser, PreparedComputerUse,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// One server-provided retained stdout response. The echoed name is not an
/// identity proof, and the logs are not necessarily a complete history.
pub struct ComputerUseProcessLogs {
    process_name: String,
    logs: String,
}

impl ComputerUseProcessLogs {
    /// Disclose the exact server-provided process name.
    pub fn expose_process_name(&self) -> &str {
        &self.process_name
    }
    /// Disclose the exact server-provided retained stdout.
    pub fn expose_logs(&self) -> &str {
        &self.logs
    }
}

impl fmt::Debug for ComputerUseProcessLogs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseProcessLogs([REDACTED])")
    }
}

fn project(value: Value) -> Result<ComputerUseProcessLogs, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let string = |key| {
        object
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(Error::InvalidResponse)
    };
    Ok(ComputerUseProcessLogs {
        process_name: string("processName")?,
        logs: string("logs")?,
    })
}

impl PreparedComputerUse {
    /// Fetch one bounded retained stdout response using the existing desktop bearer.
    ///
    /// Like Python, the echoed name and logs are preserved without comparing the
    /// name to the request. Unlike Python, strict JSON and a 65,536-byte streamed
    /// bound apply. Unknown properties are discarded. No pagination or retry is
    /// performed. This does not establish grant sufficiency or complete history;
    /// the caller must trust the endpoint and protect disclosed strings.
    pub async fn get_process_logs(&self, name: &str) -> Result<ComputerUseProcessLogs, Error> {
        self.get_process_logs_with_timeout(name, Duration::from_secs(60))
            .await
    }

    async fn get_process_logs_with_timeout(
        &self,
        name: &str,
        timeout: Duration,
    ) -> Result<ComputerUseProcessLogs, Error> {
        let route = named_process_route(name, "logs")?;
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
    use crate::PreparedToolbox;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    const WATCH: Duration = Duration::from_secs(10);
    const QUIET: Duration = Duration::from_millis(50);
    const TOKEN: &str = "bearer-secret";
    const BASE: &[u8] = br#"{"processName":"echo-secret","logs":"log-secret"}"#;

    async fn listener() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        (l, url)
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
    async fn request(s: &mut TcpStream) -> String {
        let mut data = Vec::new();
        let mut b = [0; 2048];
        loop {
            let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
            assert_ne!(n, 0);
            data.extend_from_slice(&b[..n]);
            if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let h = std::str::from_utf8(&data[..i]).unwrap();
                let len = header(h, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
                if data.len() >= i + 4 + len {
                    assert_eq!(data.len(), i + 4 + len);
                    return String::from_utf8(data).unwrap();
                }
            }
        }
    }
    fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
        h.lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
    }
    async fn quiet(l: &TcpListener) {
        assert!(timeout(QUIET, l.accept()).await.is_err());
    }
    fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut wire = format!(
            "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(body);
        wire
    }
    fn private(error: &Error, url: &str) {
        for formatted in [format!("{error:?}"), error.to_string()] {
            for secret in [TOKEN, "name-secret", "log-secret", "response-secret", url] {
                assert!(!formatted.contains(secret));
            }
        }
    }
    async fn exchange(wire: Vec<u8>) -> Result<ComputerUseProcessLogs, Error> {
        let (l, url) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(&wire).await.unwrap();
            drop(s);
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let result = timeout(
            WATCH,
            prepared(format!("{url}/prefix")).get_process_logs("name-secret"),
        )
        .await
        .unwrap();
        if let Err(error) = &result {
            private(error, &url);
        }
        release.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
        result
    }
    async fn json(body: &[u8]) -> Result<ComputerUseProcessLogs, Error> {
        exchange(reply(200, "Content-Type: application/json\r\n", body)).await
    }

    #[tokio::test]
    async fn independent_preparation_and_wire_isolation() {
        use crate::{DaytonaClient, DaytonaConfig};
        let (platform, platform_url) = listener().await;
        let (one, u1) = listener().await;
        let (two, u2) = listener().await;
        let urls = [format!("{u1}/one"), format!("{u2}/two")];
        let (release, released) = tokio::sync::oneshot::channel();
        let platform_task = tokio::spawn(async move {
            for (index, url) in urls.iter().enumerate() {
                let id = if index == 0 { "id-one" } else { "id-two" };
                for step in 0..2 {
                    let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                    let req = request(&mut s).await;
                    assert_eq!(
                        header(&req, "authorization"),
                        Some("Bearer platform-secret")
                    );
                    let body = if step == 0 {
                        assert!(req.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                        serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                    } else {
                        assert!(req.starts_with(&format!(
                            "POST /sandboxes/{id}/access-token HTTP/1.1\r\n"
                        )));
                        assert!(req.ends_with("{\"operations\":[\"desktop\"],\"ports\":[]}"));
                        serde_json::json!({"access_token":if index == 0 {"token-one"} else {"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                    };
                    s.write_all(&reply(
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
            api_key: Some("platform-secret".into()),
            api_url: Some(platform_url),
        })
        .unwrap();
        let a = client.prepare_computer_use("id-one").await.unwrap();
        let b = client.prepare_computer_use("id-two").await.unwrap();
        let serve =
            |l: TcpListener, path: &'static str, token: &'static str, other: &'static str| {
                tokio::spawn(async move {
                    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                    let req = request(&mut s).await;
                    assert!(req.starts_with(path));
                    assert_eq!(header(&req, "authorization"), Some(token));
                    assert!(!req.contains(other) && !req.contains("platform-secret"));
                    assert_eq!(header(&req, "accept"), Some("application/json"));
                    assert_eq!(header(&req, "accept-encoding"), Some("identity"));
                    assert_eq!(header(&req, "x-daytona-source"), Some("sdk-rust"));
                    assert_eq!(
                        header(&req, "x-daytona-sdk-version"),
                        Some(env!("CARGO_PKG_VERSION"))
                    );
                    assert_eq!(
                        header(&req, "user-agent"),
                        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
                    );
                    assert!(req.ends_with("\r\n\r\n"));
                    s.write_all(&reply(200, "Content-Type: application/json\r\n", BASE))
                        .await
                        .unwrap();
                    quiet(&l).await;
                })
            };
        let t1 = serve(
            one,
            "GET /one/id-one/computeruse/process/a%2Fb/logs HTTP/1.1\r\n",
            "Bearer token-one",
            "token-two",
        );
        let t2 = serve(
            two,
            "GET /two/id-two/computeruse/process/%20b%20/logs HTTP/1.1\r\n",
            "Bearer token-two",
            "token-one",
        );
        assert_eq!(
            a.get_process_logs("a/b").await.unwrap().expose_logs(),
            "log-secret"
        );
        assert_eq!(
            b.get_process_logs(" b ").await.unwrap().expose_logs(),
            "log-secret"
        );
        timeout(WATCH, t1).await.unwrap().unwrap();
        timeout(WATCH, t2).await.unwrap().unwrap();
        release.send(()).unwrap();
        timeout(WATCH, platform_task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn projection_and_strict_json() {
        for (name, logs) in [("", ""), ("different☃\0", "line\n☃\0")] {
            let body =
                serde_json::json!({"processName":name,"logs":logs,"extra":{"nested":[true,null]}})
                    .to_string();
            let value = json(body.as_bytes()).await.unwrap();
            assert_eq!(value.expose_process_name(), name);
            assert_eq!(value.expose_logs(), logs);
        }
        let value = json(BASE).await.unwrap();
        let debug = format!("{value:?}");
        assert!(!debug.contains("echo-secret") && !debug.contains("log-secret"));
        for field in ["processName", "logs"] {
            for invalid in [
                None,
                Some(serde_json::Value::Null),
                Some(serde_json::json!(1)),
                Some(serde_json::json!([])),
                Some(serde_json::json!(false)),
            ] {
                let mut body = serde_json::json!({"processName":"a","logs":"b"});
                if let Some(value) = invalid {
                    body[field] = value;
                } else {
                    body.as_object_mut().unwrap().remove(field);
                }
                assert_eq!(
                    json(body.to_string().as_bytes()).await.unwrap_err(),
                    Error::InvalidResponse
                );
            }
        }
        for body in [
            b"[]".as_slice(),
            b"null",
            b"{\"process_name\":\"a\",\"logs\":\"b\"}",
            b"{\"processName\":\"a\",\"Logs\":\"b\"}",
            b"{\"processName\":\"a\",\"logs\":\"b\"} x",
            b"{\"processName\":\"a\",\"logs\":\"b\",\"x\":\"\xff\"}",
            b"{\"processName\":\"a\",\"processName\":\"b\",\"logs\":\"b\"}",
            b"{\"processName\":\"a\",\"logs\":\"b\",\"x\":{\"a\":1,\"a\":2}}",
            b"{\"processName\":\"a\",\"logs\":\"b\",\"x\":}",
            b"{\"processName\":\"a\",\"logs\":\"b\",\"x\":1e999}",
        ] {
            assert_eq!(json(body).await.unwrap_err(), Error::InvalidResponse);
        }
        let deep = format!(
            "{{\"processName\":\"a\",\"logs\":\"b\",\"x\":{}0{}}}",
            "[".repeat(128),
            "]".repeat(128)
        );
        assert_eq!(
            json(deep.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }

    #[tokio::test]
    async fn encoded_route_headers_and_invalid_names() {
        let (l, url) = listener().await;
        let p = prepared(format!("{url}/prefix"));
        for name in ["", ".", "..", " \t\n", "\u{1c}\u{85}\u{2003}"] {
            let error = p.get_process_logs(name).await.unwrap_err();
            assert!(matches!(error, Error::InvalidConfig));
            private(&error, &url);
        }
        quiet(&l).await;
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let h = request(&mut s).await;
            assert!(h.starts_with(
                "GET /prefix/computeruse/process/%20a%2F%25%E2%98%83%00%20/logs HTTP/1.1\r\n"
            ));
            for (key, value) in [
                ("authorization", "Bearer bearer-secret"),
                ("accept", "application/json"),
                ("accept-encoding", "identity"),
                ("x-daytona-source", "sdk-rust"),
                ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
                (
                    "user-agent",
                    concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
                ),
            ] {
                assert_eq!(header(&h, key), Some(value));
            }
            assert!(header(&h, "content-length").is_none());
            s.write_all(&reply(200, "Content-Type: application/json\r\n", BASE))
                .await
                .unwrap();
            quiet(&l).await;
        });
        assert_eq!(
            p.get_process_logs(" a/%☃\0 ").await.unwrap().expose_logs(),
            "log-secret"
        );
        timeout(WATCH, task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn response_media() {
        for headers in ["Content-Type: application/json\r\n", "Content-Type: application/vnd.test+json; charset=utf-8\r\nContent-Encoding: Identity\r\n"] {
            assert!(exchange(reply(200, headers, BASE)).await.is_ok());
        }
        for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
            assert_eq!(exchange(reply(200,headers,BASE)).await.unwrap_err(), Error::InvalidResponse);
        }
    }

    #[tokio::test]
    async fn status_first_no_redirect_or_body_wait() {
        for status in [302, 403, 404, 503] {
            let (l, url) = listener().await;
            let (destination, dest) = listener().await;
            let (release, released) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nLocation: {dest}/redirect\r\nContent-Length: 999\r\n\r\n").as_bytes()).await.unwrap();
                timeout(WATCH, released).await.unwrap().unwrap();
                let mut b = [0; 1];
                assert!(matches!(
                    timeout(WATCH, s.read(&mut b)).await.unwrap(),
                    Ok(0) | Err(_)
                ));
                quiet(&l).await;
                quiet(&destination).await;
            });
            let error = timeout(WATCH, prepared(url.clone()).get_process_logs("name-secret"))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error, Error::HttpStatus { status });
            private(&error, &url);
            release.send(()).unwrap();
            timeout(WATCH, task).await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn streamed_actual_body_limits() {
        for length in [65_536, 65_537] {
            let (l, url) = listener().await;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
            let (resume, resumed) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n").await.unwrap();
                s.write_all(BASE).await.unwrap();
                timeout(WATCH, resumed).await.unwrap().unwrap();
                s.write_all(&vec![b' '; length - BASE.len()]).await.unwrap();
                s.shutdown().await.unwrap();
                quiet(&l).await;
            });
            let operation = tokio::spawn(async move { prepared(url).get_process_logs("a").await });
            timeout(WATCH, seen_rx).await.unwrap().unwrap();
            resume.send(()).unwrap();
            let result = timeout(WATCH, operation).await.unwrap().unwrap();
            if length == 65_536 {
                assert_eq!(result.unwrap().expose_logs(), "log-secret");
            } else {
                let e = result.unwrap_err();
                assert_eq!(e, Error::ResponseTooLarge);
                private(&e, "http://secret-endpoint");
            }
            timeout(WATCH, task).await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn timeout_and_cancellation_close_peer() {
        for cancel in [false, true] {
            let (l, url) = listener().await;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
            let task = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"logs\":").await.unwrap();
                let mut b = [0; 1];
                assert!(matches!(
                    timeout(WATCH, s.read(&mut b)).await.unwrap(),
                    Ok(0) | Err(_)
                ));
                quiet(&l).await;
            });
            let p = prepared(url.clone());
            let mut call = Box::pin(
                p.get_process_logs_with_timeout("name-secret", Duration::from_millis(500)),
            );
            tokio::select! { _ = &mut call => panic!("completed before chunk"), r = timeout(WATCH,seen_rx) => r.unwrap().unwrap() }
            if cancel {
                drop(call);
            } else {
                let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
                assert_eq!(error, Error::Timeout);
                private(&error, &url);
            }
            timeout(WATCH, task).await.unwrap().unwrap();
        }
    }
}
