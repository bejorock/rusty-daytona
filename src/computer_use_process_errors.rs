//! Read-only add-on process stderr observation.
use crate::{
    computer_use::PreparedComputerUse, computer_use_process_running::named_process_route,
    toolbox_read_json::read_toolbox_json, Error, JsonParser,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// One server-reported add-on process errors response. Values can be sensitive.
pub struct ComputerUseProcessErrors {
    process_name: String,
    errors: String,
}

impl ComputerUseProcessErrors {
    /// Exact server echo, not an identity proof or a URL.
    pub fn expose_process_name(&self) -> &str {
        &self.process_name
    }
    /// Exact server-reported errors; potentially sensitive.
    pub fn expose_errors(&self) -> &str {
        &self.errors
    }
}
impl fmt::Debug for ComputerUseProcessErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseProcessErrors([REDACTED])")
    }
}

fn project(value: Value) -> Result<ComputerUseProcessErrors, Error> {
    let obj = value.as_object().ok_or(Error::InvalidResponse)?;
    Ok(ComputerUseProcessErrors {
        process_name: obj
            .get("processName")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?
            .to_owned(),
        errors: obj
            .get("errors")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?
            .to_owned(),
    })
}

impl PreparedComputerUse {
    /// Read one server-reported stderr/errors value with the prepared desktop bearer.
    ///
    /// The report is not proof of process identity or completeness, and desktop
    /// grant sufficiency is unverified. Python retains generated-model extras;
    /// this projection drops them after strict JSON validation. Unlike Python,
    /// this read has a 65,536-byte cap and a 60-second request/body timeout;
    /// synchronous decoding is not a hard-realtime operation. No retries,
    /// refresh, pagination, follow-up requests or grant widening are performed.
    pub async fn get_process_errors(&self, name: &str) -> Result<ComputerUseProcessErrors, Error> {
        self.get_process_errors_with_timeout(name, Duration::from_secs(60))
            .await
    }

    async fn get_process_errors_with_timeout(
        &self,
        name: &str,
        timeout: Duration,
    ) -> Result<ComputerUseProcessErrors, Error> {
        let route = named_process_route(name, "errors")?;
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
    const BODY: &[u8] = br#"{"processName":"echo-secret","errors":"errors-secret"}"#;
    const KEY1: &str = "platform-key-one-secret";
    const KEY2: &str = "platform-key-two-secret";
    const TOKEN1: &str = "desktop-token-one-secret";
    const TOKEN2: &str = "desktop-token-two-secret";

    async fn listener() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        (l, url)
    }
    fn prepared(endpoint: String) -> PreparedComputerUse {
        PreparedComputerUse {
            toolbox: PreparedToolbox {
                endpoint,
                token: TOKEN1.into(),
                expires_at: "expiry".into(),
            },
        }
    }
    fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
        h.lines()
            .filter_map(|s| s.split_once(':'))
            .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
    }
    async fn request(s: &mut TcpStream) -> Vec<u8> {
        let mut result = Vec::new();
        let mut b = [0; 4096];
        loop {
            let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
            assert!(n > 0);
            result.extend_from_slice(&b[..n]);
            assert!(result.len() < 65536);
            if let Some(i) = result.windows(4).position(|w| w == b"\r\n\r\n") {
                let h = std::str::from_utf8(&result[..i]).unwrap();
                let len = header(h, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
                if result.len() >= i + 4 + len {
                    assert_eq!(result.len(), i + 4 + len);
                    return result;
                }
            }
        }
    }
    fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }
    async fn quiet(l: &TcpListener) {
        assert!(timeout(QUIET, l.accept()).await.is_err());
    }
    fn redacted(e: &Error, endpoint: &str) {
        for text in [format!("{e:?}"), e.to_string()] {
            for secret in [
                KEY1,
                KEY2,
                TOKEN1,
                TOKEN2,
                "name-secret",
                "echo-secret",
                "errors-secret",
                "body-secret",
                endpoint,
            ] {
                assert!(!text.contains(secret), "error leaked a sentinel");
            }
        }
    }
    async fn exchange(wire: Vec<u8>) -> Result<ComputerUseProcessErrors, Error> {
        let (l, url) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            assert!(
                req.starts_with(b"GET /prefix/computeruse/process/name-secret/errors HTTP/1.1\r\n")
            );
            s.write_all(&wire).await.unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let result = timeout(
            WATCH,
            prepared(format!("{url}/prefix")).get_process_errors("name-secret"),
        )
        .await
        .unwrap();
        if let Err(e) = &result {
            redacted(e, &url);
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
        result
    }
    async fn json(body: &[u8]) -> Result<ComputerUseProcessErrors, Error> {
        exchange(reply(200, "Content-Type: application/json\r\n", body)).await
    }

    #[tokio::test]
    async fn projection_and_strict_json() {
        for (name, errors) in [
            ("", ""),
            ("mismatch-雪\0", "line one\nline two\0 errors-secret"),
        ] {
            let body =
                serde_json::json!({"processName":name,"errors":errors,"extra":{"nested":[true,1]}})
                    .to_string();
            let value = json(body.as_bytes()).await.unwrap();
            assert_eq!(value.expose_process_name(), name);
            assert_eq!(value.expose_errors(), errors);
            let debug = format!("{value:?}");
            assert_eq!(debug, "ComputerUseProcessErrors([REDACTED])");
        }
        for field in ["processName", "errors"] {
            for bad in [
                None,
                Some(serde_json::json!(null)),
                Some(serde_json::json!(1)),
                Some(serde_json::json!([])),
                Some(serde_json::json!({})),
                Some(serde_json::json!(false)),
            ] {
                let mut obj =
                    serde_json::json!({"processName":"echo-secret","errors":"errors-secret"});
                if let Some(v) = bad {
                    obj[field] = v;
                } else {
                    obj.as_object_mut().unwrap().remove(field);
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
            b"42",
            b"",
            br#"{"process_name":"x","errors":"y"}"#,
            br#"{"processName":"x","errors":"y"} trailing"#,
            br#"{"processName":"x","errors":"y",}"#,
            b"{\"processName\":\"x\",\"errors\":\"y\",\"extra\":\"\xff\"}",
            br#"{"processName":"x","errors":"y","extra":{"x":1,"x":2}}"#,
            br#"{"processName":"x","processName":"z","errors":"y"}"#,
            br#"{"processName":"x","errors":"y","extra":1e999}"#,
        ] {
            assert_eq!(json(body).await.unwrap_err(), Error::InvalidResponse);
        }
        let deep = format!(
            "{{\"processName\":\"x\",\"errors\":\"y\",\"extra\":{}0{}}}",
            "[".repeat(128),
            "]".repeat(128)
        );
        assert_eq!(
            json(deep.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }

    #[tokio::test]
    async fn raw_names_and_preflight() {
        let (l, url) = listener().await;
        let p = prepared(url.clone());
        for name in ["", " ", "\t\n\u{1c}\u{85}\u{a0}", ".", ".."] {
            let e = timeout(WATCH, p.get_process_errors(name))
                .await
                .unwrap()
                .unwrap_err();
            assert!(matches!(e, Error::InvalidConfig));
            redacted(&e, &url);
        }
        quiet(&l).await;
        for (name, encoded) in [
            (" x ", "%20x%20"),
            (" . ", "%20.%20"),
            (" .. ", "%20..%20"),
            ("a/b%?#雪", "a%2Fb%25%3F%23%E9%9B%AA"),
            ("%2F", "%252F"),
        ] {
            let (l, url) = listener().await;
            let expected = format!("GET /pre/computeruse/process/{encoded}/errors HTTP/1.1\r\n");
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                assert!(req.starts_with(expected.as_bytes()));
                s.write_all(&reply(200, "Content-Type: application/json\r\n", BODY))
                    .await
                    .unwrap();
                quiet(&l).await;
            });
            let result = timeout(
                WATCH,
                prepared(format!("{url}/pre")).get_process_errors(name),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(result.expose_process_name(), "echo-secret");
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn separately_prepared_credentials_and_wire() {
        let (platform, platform_url) = listener().await;
        let (one, u1) = listener().await;
        let (two, u2) = listener().await;
        let urls = [format!("{u1}/prefix-one"), format!("{u2}/prefix-two")];
        let (release, released) = tokio::sync::oneshot::channel();
        let pt = tokio::spawn(async move {
            for (index, url) in urls.iter().enumerate() {
                let id = if index == 0 { "id-one" } else { "id-two" };
                let key = if index == 0 { KEY1 } else { KEY2 };
                let token = if index == 0 { TOKEN1 } else { TOKEN2 };
                for step in 0..2 {
                    let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                    let req = request(&mut s).await;
                    let text = std::str::from_utf8(&req).unwrap();
                    assert_eq!(
                        header(text, "authorization"),
                        Some(format!("Bearer {key}").as_str())
                    );
                    let value = if step == 0 {
                        assert!(text.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                        serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                    } else {
                        assert!(text.starts_with(&format!(
                            "POST /sandboxes/{id}/access-token HTTP/1.1\r\n"
                        )));
                        let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        assert_eq!(&req[i..], br#"{"operations":["desktop"],"ports":[]}"#);
                        serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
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
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&platform).await;
        });
        let client = |key: &str| {
            DaytonaClient::new(DaytonaConfig {
                api_key: Some(key.into()),
                api_url: Some(platform_url.clone()),
            })
            .unwrap()
        };
        let a = timeout(WATCH, client(KEY1).prepare_computer_use("id-one"))
            .await
            .unwrap()
            .unwrap();
        let b = timeout(WATCH, client(KEY2).prepare_computer_use("id-two"))
            .await
            .unwrap()
            .unwrap();
        let (release_toolboxes, released_toolboxes) = tokio::sync::watch::channel(false);
        let serve = |l: TcpListener,
                     expected: &'static str,
                     token: &'static str,
                     other: &'static str,
                     status: u16,
                     mut release: tokio::sync::watch::Receiver<bool>| {
            tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                let text = std::str::from_utf8(&req).unwrap();
                assert!(text.starts_with(expected));
                assert!(text.ends_with("\r\n\r\n"));
                assert_eq!(
                    header(text, "authorization"),
                    Some(format!("Bearer {token}").as_str())
                );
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
                for secret in [KEY1, KEY2, other] {
                    assert!(!text.contains(secret));
                }
                s.write_all(&reply(status, "Content-Type: application/json\r\n", BODY))
                    .await
                    .unwrap();
                if !*release.borrow() {
                    timeout(WATCH, release.changed()).await.unwrap().unwrap();
                }
                quiet(&l).await;
            })
        };
        let ta = serve(
            one,
            "GET /prefix-one/id-one/computeruse/process/a%2Fb/errors HTTP/1.1\r\n",
            TOKEN1,
            TOKEN2,
            200,
            released_toolboxes.clone(),
        );
        let tb = serve(
            two,
            "GET /prefix-two/id-two/computeruse/process/%252F/errors HTTP/1.1\r\n",
            TOKEN2,
            TOKEN1,
            403,
            released_toolboxes,
        );
        assert_eq!(
            timeout(WATCH, a.get_process_errors("a/b"))
                .await
                .unwrap()
                .unwrap()
                .expose_errors(),
            "errors-secret"
        );
        let e = timeout(WATCH, b.get_process_errors("%2F"))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status: 403 });
        redacted(&e, &u2);
        let e = a.get_process_errors(".").await.unwrap_err();
        assert!(matches!(e, Error::InvalidConfig));
        release_toolboxes.send(true).unwrap();
        release.send(()).unwrap();
        timeout(WATCH, ta).await.unwrap().unwrap();
        timeout(WATCH, tb).await.unwrap().unwrap();
        timeout(WATCH, pt).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn media_and_encodings() {
        for headers in ["Content-Type: application/json\r\n", "Content-Type: application/vnd.example+JSON; p=\"a\\\"b\"\r\nContent-Encoding: Identity\r\n"] {
            assert!(exchange(reply(200, headers, BODY)).await.is_ok());
        }
        for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/+json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: \r\n"] {
            assert_eq!(exchange(reply(200, headers, BODY)).await.unwrap_err(), Error::InvalidResponse);
        }
    }

    #[tokio::test]
    async fn status_first_and_redirect_not_followed() {
        for status in [302, 403, 404, 503] {
            let (l, url) = listener().await;
            let (destination, dest) = listener().await;
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nLocation: {dest}/redirect\r\nContent-Length: 999\r\n\r\nbody-secret").as_bytes()).await.unwrap();
                timeout(WATCH, released).await.unwrap().unwrap();
                let mut b = [0; 1];
                match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                    Ok(0) | Err(_) => {}
                    x => panic!("expected closed peer: {x:?}"),
                }
                quiet(&l).await;
                quiet(&destination).await;
            });
            let e = timeout(
                WATCH,
                prepared(url.clone()).get_process_errors("name-secret"),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(e, Error::HttpStatus { status });
            redacted(&e, &url);
            release.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn actual_streamed_inclusive_limit() {
        for length in [65_536, 65_537] {
            let (l, url) = listener().await;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
            let (cont_tx, cont_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n").await.unwrap();
                s.write_all(BODY).await.unwrap();
                timeout(WATCH, cont_rx).await.unwrap().unwrap();
                s.write_all(&vec![b' '; length - BODY.len()]).await.unwrap();
                s.shutdown().await.unwrap();
                quiet(&l).await;
            });
            let operation =
                tokio::spawn(async move { prepared(url).get_process_errors("name-secret").await });
            timeout(WATCH, seen_rx).await.unwrap().unwrap();
            cont_tx.send(()).unwrap();
            let result = timeout(WATCH, operation).await.unwrap().unwrap();
            if length == 65_536 {
                assert_eq!(result.unwrap().expose_errors(), "errors-secret");
            } else {
                assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn observed_body_cancellation_and_timeout() {
        for cancel in [true, false] {
            let (l, url) = listener().await;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"errors\":").await.unwrap();
                let mut b = [0; 1];
                match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) => {}
                    x => panic!("expected closed peer: {x:?}"),
                }
                quiet(&l).await;
            });
            let p = prepared(url.clone());
            let mut call = Box::pin(p.get_process_errors_with_timeout(
                "name-secret",
                if cancel {
                    Duration::from_secs(60)
                } else {
                    Duration::from_millis(500)
                },
            ));
            tokio::select! { _ = &mut call => panic!("completed before chunk"), result = timeout(WATCH, seen_rx) => result.unwrap().unwrap() }
            if cancel {
                drop(call);
            } else {
                let e = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
                assert_eq!(e, Error::Timeout);
                redacted(&e, &url);
                drop(call);
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}
