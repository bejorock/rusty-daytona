//! Bounded, read-only display metadata from a prepared computer-use endpoint.
use crate::{toolbox_read_json::read_toolbox_json, Error, JsonParser, PreparedComputerUse};
use serde_json::Value;
use std::{fmt, time::Duration};

/// Display metadata from one observation. Accessors expose server-provided values.
/// This is not a completeness, readiness, or authorization guarantee.
pub struct ComputerUseDisplay {
    id: u64,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    is_active: bool,
}

impl ComputerUseDisplay {
    /// Server-provided display ID.
    pub fn id(&self) -> u64 {
        self.id
    }
    /// Horizontal coordinate.
    pub fn x(&self) -> i32 {
        self.x
    }
    /// Vertical coordinate.
    pub fn y(&self) -> i32 {
        self.y
    }
    /// Width in pixels.
    pub fn width(&self) -> u32 {
        self.width
    }
    /// Height in pixels.
    pub fn height(&self) -> u32 {
        self.height
    }
    /// Whether the server marked this display active.
    pub fn is_active(&self) -> bool {
        self.is_active
    }
}

impl fmt::Debug for ComputerUseDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseDisplay([REDACTED])")
    }
}

pub(crate) fn project_display(value: &Value, max_id: u64) -> Result<ComputerUseDisplay, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let id = object
        .get("id")
        .and_then(Value::as_u64)
        .filter(|id| *id <= max_id)
        .ok_or(Error::InvalidResponse)?;
    let coordinate = |name: &str| -> Result<i32, Error> {
        object
            .get(name)
            .and_then(Value::as_i64)
            .and_then(|n| i32::try_from(n).ok())
            .ok_or(Error::InvalidResponse)
    };
    let dimension = |name: &str| -> Result<u32, Error> {
        u32::try_from(coordinate(name)?).map_err(|_| Error::InvalidResponse)
    };
    Ok(ComputerUseDisplay {
        id,
        x: coordinate("x")?,
        y: coordinate("y")?,
        width: dimension("width")?,
        height: dimension("height")?,
        is_active: object
            .get("isActive")
            .and_then(Value::as_bool)
            .ok_or(Error::InvalidResponse)?,
    })
}

impl PreparedComputerUse {
    /// Fetch one bounded display list, without waiting, retries or refresh.
    /// The bearer may permit more than this operation; no live grant sufficiency
    /// or complete snapshot is implied. The endpoint must be trusted.
    pub async fn list_displays(&self) -> Result<Vec<ComputerUseDisplay>, Error> {
        self.list_displays_with_timeout(Duration::from_secs(60))
            .await
    }

    async fn list_displays_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Vec<ComputerUseDisplay>, Error> {
        let value = read_toolbox_json(
            &self.toolbox,
            "/computeruse/display/info",
            timeout,
            |body| JsonParser::parse_computer_use_displays(body),
        )
        .await?;
        let displays = value
            .as_object()
            .and_then(|o| o.get("displays"))
            .and_then(Value::as_array)
            .ok_or(Error::InvalidResponse)?;
        if displays.len() > 256 {
            return Err(Error::ResponseTooLarge);
        }
        displays
            .iter()
            .map(|item| project_display(item, u64::MAX))
            .collect()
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
    const QUIET: Duration = Duration::from_millis(50);
    const TOKEN: &str = "synthetic-bearer-secret";
    const PLATFORM: &str = "synthetic-platform-secret";
    const ITEM: &str = r#"{"id":1,"x":0,"y":0,"width":0,"height":0,"isActive":true}"#;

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
    fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
        h.lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
    }
    async fn request(s: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut b = [0; 4096];
        loop {
            let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
            assert_ne!(n, 0);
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
    fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut wire = format!(
            "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(body);
        wire
    }
    async fn quiet(l: &TcpListener) {
        assert!(timeout(QUIET, l.accept()).await.is_err());
    }
    async fn exchange(wire: Vec<u8>) -> Result<Vec<ComputerUseDisplay>, Error> {
        let (l, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(&wire).await.unwrap();
            drop(s);
            timeout(WATCH, rx).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let result = timeout(WATCH, prepared(format!("{url}/prefix")).list_displays())
            .await
            .unwrap();
        if let Err(e) = &result {
            for text in [format!("{e:?}"), e.to_string()] {
                for secret in [TOKEN, PLATFORM, "response-secret", &url] {
                    assert!(!text.contains(secret));
                }
            }
        }
        tx.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
        result
    }
    async fn json(body: &[u8]) -> Result<Vec<ComputerUseDisplay>, Error> {
        exchange(reply(200, "Content-Type: application/json\r\n", body)).await
    }
    fn invalid(r: Result<Vec<ComputerUseDisplay>, Error>) {
        assert!(matches!(r, Err(Error::InvalidResponse)));
    }
    fn large(r: Result<Vec<ComputerUseDisplay>, Error>) {
        assert!(matches!(r, Err(Error::ResponseTooLarge)));
    }

    #[tokio::test]
    async fn preparation_and_wire_isolation() {
        let (platform, platform_url) = listener().await;
        let (one, u1) = listener().await;
        let (two, u2) = listener().await;
        let urls = [format!("{u1}/one"), format!("{u2}/two")];
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            for (index, url) in urls.iter().enumerate() {
                let id = if index == 0 { "id-one" } else { "id-two" };
                for step in 0..2 {
                    let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                    let req = request(&mut s).await;
                    let h = std::str::from_utf8(&req).unwrap();
                    assert_eq!(
                        header(h, "authorization"),
                        Some("Bearer synthetic-platform-secret")
                    );
                    let value = if step == 0 {
                        assert!(h.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                        serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                    } else {
                        assert!(h.starts_with(&format!(
                            "POST /sandboxes/{id}/access-token HTTP/1.1\r\n"
                        )));
                        let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        assert_eq!(&req[i..], br#"{"operations":["desktop"],"ports":[]}"#);
                        serde_json::json!({"access_token":if index==0 {"token-one"} else {"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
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
            timeout(WATCH, rx).await.unwrap().unwrap();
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
                s.write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    br#"{"displays":[]}"#,
                ))
                .await
                .unwrap();
                quiet(&l).await;
            })
        };
        let t1 = serve(
            one,
            "GET /one/id-one/computeruse/display/info HTTP/1.1\r\n",
            "Bearer token-one",
        );
        let t2 = serve(
            two,
            "GET /two/id-two/computeruse/display/info HTTP/1.1\r\n",
            "Bearer token-two",
        );
        assert!(a.list_displays().await.unwrap().is_empty());
        assert!(b.list_displays().await.unwrap().is_empty());
        tx.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
        timeout(WATCH, t1).await.unwrap().unwrap();
        timeout(WATCH, t2).await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn boundaries_order_and_count() {
        assert!(json(br#"{"displays":[]}"#).await.unwrap().is_empty());
        let item = r#"{"id":18446744073709551615,"x":-2147483648,"y":2147483647,"width":2147483647,"height":0,"isActive":true,"extra":{"id":1.0,"x":1e2}}"#;
        let zero = r#"{"id":-0,"x":-0,"y":-0,"width":-0,"height":-0,"isActive":false}"#;
        let body = format!("{{\"displays\":[{item},{zero},{item}],\"extra\":{{\"id\":1.0}}}}");
        let values = json(body.as_bytes()).await.unwrap();
        assert_eq!(values.len(), 3);
        for i in [0, 2] {
            let d = &values[i];
            assert_eq!(
                (d.id(), d.x(), d.y(), d.width(), d.height(), d.is_active()),
                (u64::MAX, i32::MIN, i32::MAX, i32::MAX as u32, 0, true)
            );
            let debug = format!("{d:?}");
            for sensitive in ["18446744073709551615", "2147483647", "true"] {
                assert!(!debug.contains(sensitive));
            }
        }
        let d = &values[1];
        assert_eq!(
            (d.id(), d.x(), d.y(), d.width(), d.height(), d.is_active()),
            (0, 0, 0, 0, 0, false)
        );
        let reverse = r#"{"id":1,"x":2147483647,"y":-2147483648,"width":0,"height":2147483647,"isActive":false}"#;
        let d = json(format!("{{\"displays\":[{reverse}]}}").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            (d[0].x(), d[0].y(), d[0].height()),
            (i32::MAX, i32::MIN, i32::MAX as u32)
        );
        let many = vec![ITEM; 256].join(",");
        assert_eq!(
            json(format!("{{\"displays\":[{many}]}}").as_bytes())
                .await
                .unwrap()
                .len(),
            256
        );
        large(json(format!("{{\"displays\":[null,{many}]}}").as_bytes()).await);
        invalid(
            json(
                format!("{{\"displays\":[null,{many}],\"extra\":{{\"k\":1,\"k\":2}}}}").as_bytes(),
            )
            .await,
        );
        let val = serde_json::json!({"id":9007199254740991_u64,"x":0,"y":0,"width":0,"height":0,"isActive":false});
        assert!(project_display(&val, 9007199254740991).is_ok());
        assert!(matches!(
            project_display(&val, 9007199254740990),
            Err(Error::InvalidResponse)
        ));
    }

    #[tokio::test]
    async fn invalid_shapes_and_integer_spellings() {
        for body in [
            "[]",
            "null",
            "{}",
            r#"{"displays":null}"#,
            r#"{"Displays":[]}"#,
            r#"{"displays":{}}"#,
            r#"{"displays":[null]}"#,
            r#"{"displays":[[]]}"#,
            r#"{"displays":[{}]}"#,
            r#"{"displays":[{"id":1,"x":0,"y":0,"width":0,"height":0,"is_active":true}]}"#,
        ] {
            invalid(json(body.as_bytes()).await);
        }
        for field in ["id", "x", "y", "width", "height", "isActive"] {
            let mut value: Value = serde_json::from_str(ITEM).unwrap();
            value.as_object_mut().unwrap().remove(field);
            invalid(json(format!("{{\"displays\":[{value}]}}").as_bytes()).await);
        }
        for field in ["id", "x", "y", "width", "height"] {
            for bad in [
                "null", "true", "\"1\"", "{}", "[]", "1.0", "-0.0", "1e0", "-0e0",
            ] {
                let item = ITEM.replace(
                    &format!("\"{field}\":{}", if field == "id" { "1" } else { "0" }),
                    &format!("\"{field}\":{bad}"),
                );
                invalid(json(format!("{{\"displays\":[{item}]}}").as_bytes()).await);
            }
        }
        for (field, bad) in [
            ("id", "-1"),
            ("id", "18446744073709551616"),
            ("x", "-2147483649"),
            ("x", "2147483648"),
            ("y", "-2147483649"),
            ("y", "2147483648"),
            ("width", "-1"),
            ("width", "2147483648"),
            ("height", "-1"),
            ("height", "2147483648"),
        ] {
            let item = ITEM.replace(
                &format!("\"{field}\":{}", if field == "id" { "1" } else { "0" }),
                &format!("\"{field}\":{bad}"),
            );
            invalid(json(format!("{{\"displays\":[{item}]}}").as_bytes()).await);
        }
        for bad in ["null", "0", "\"true\"", "{}"] {
            invalid(
                json(
                    format!(
                        "{{\"displays\":[{}]}}",
                        ITEM.replace("\"isActive\":true", &format!("\"isActive\":{bad}"))
                    )
                    .as_bytes(),
                )
                .await,
            );
        }
    }

    #[tokio::test]
    async fn strict_json_and_transport() {
        for body in [
            r#"{"displays":[]} {}"#,
            r#"{"displays":[}"#,
            r#"{"displays":[],"displays":[]}"#,
            r#"{"displays":[{"id":1,"id":1}]}"#,
            r#"{"displays":[],"extra":{"a":1,"a":2}}"#,
        ] {
            invalid(json(body.as_bytes()).await);
        }
        invalid(json(b"{\"displays\":[],\"extra\":\"\xff\"}").await);
        let deep = format!(
            "{{\"displays\":[],\"extra\":{}0{}}}",
            "[".repeat(150),
            "]".repeat(150)
        );
        invalid(json(deep.as_bytes()).await);
        for status in [403, 409, 503] {
            assert!(
                matches!(exchange(reply(status,"Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",b"response-secret")).await,Err(Error::HttpStatus { status: s }) if s==status)
            );
        }
        for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; bad\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
            invalid(exchange(reply(200,headers,br#"{"displays":[]}"#)).await);
        }
        assert!(exchange(reply(
            200,
            "Content-Type: application/json; charset=utf-8\r\nContent-Encoding: identity\r\n",
            br#"{"displays":[]}"#
        ))
        .await
        .unwrap()
        .is_empty());
        let mut body = br#"{"displays":[],"extra":""#.to_vec();
        body.extend(vec![b'a'; 65536 - body.len() - 2]);
        body.extend_from_slice(b"\"}");
        assert_eq!(body.len(), 65536);
        assert!(json(&body).await.unwrap().is_empty());
        body.insert(body.len() - 2, b'a');
        large(json(&body).await);
        let mut unframed =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
                .to_vec();
        unframed.extend_from_slice(br#"{"displays":[]}"#);
        assert!(exchange(unframed).await.unwrap().is_empty());
        // Valid gzip member, refused before decompression.
        let gzip: &[u8] = &[
            31, 139, 8, 0, 0, 0, 0, 0, 0, 3, 171, 174, 5, 0, 67, 191, 166, 163, 2, 0, 0, 0,
        ];
        invalid(
            exchange(reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                gzip,
            ))
            .await,
        );
        let mut chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        chunked.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        chunked.extend_from_slice(&body);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        large(exchange(chunked).await);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn aggregate_chunked_body_boundaries() {
        for length in [65_536, 65_537] {
            let mut body = br#"{"displays":[],"extra":""#.to_vec();
            body.extend(vec![b'a'; length - body.len() - 2]);
            body.extend_from_slice(b"\"}");
            assert_eq!(body.len(), length);
            let (l, url) = listener().await;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
                assert!(slot.borrow_mut().replace(seen_tx).is_none());
            });
            let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
                let (first, second) = body.split_at(32_768);
                assert!(first.len() < 65_536 && second.len() < 65_536);
                let mut frame = format!("{:x}\r\n", first.len()).into_bytes();
                frame.extend_from_slice(first);
                frame.extend_from_slice(b"\r\n");
                s.write_all(&frame).await.unwrap();
                // Wait until the reader has consumed bytes before sending the rest,
                // so neither an HTTP chunk nor a delivered batch can be the whole body.
                timeout(WATCH, continue_rx).await.unwrap().unwrap();
                let mut frame = format!("{:x}\r\n", second.len()).into_bytes();
                frame.extend_from_slice(second);
                frame.extend_from_slice(b"\r\n0\r\n\r\n");
                s.write_all(&frame).await.unwrap();
                s.shutdown().await.unwrap();
                quiet(&l).await;
            });
            let operation = tokio::spawn(async move { prepared(url).list_displays().await });
            timeout(WATCH, seen_rx).await.unwrap().unwrap();
            continue_tx.send(()).unwrap();
            let result = timeout(WATCH, operation).await.unwrap().unwrap();
            if length == 65_536 {
                assert!(result.unwrap().is_empty());
            } else {
                large(result);
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn misleading_content_length_truncated_at_eof_is_transport_error() {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            let body = br#"{"displays":[]}"#;
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len() + 1
            );
            s.write_all(headers.as_bytes()).await.unwrap();
            s.write_all(body).await.unwrap();
            s.shutdown().await.unwrap();
            quiet(&l).await;
        });
        let result = timeout(WATCH, prepared(url).list_displays()).await.unwrap();
        assert!(matches!(result, Err(Error::Transport)));
        timeout(WATCH, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn cancellation_and_body_timeout_close_connection() {
        for cancel in [false, true] {
            let (l, url) = listener().await;
            let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
            let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                observed_tx.send(()).unwrap();
                let mut b = [0; 1];
                let result = timeout(WATCH, s.read(&mut b)).await.unwrap();
                assert!(matches!(result, Ok(0) | Err(_)));
                closed_tx.send(()).unwrap();
                quiet(&l).await;
            });
            let p = prepared(format!("{url}/prefix"));
            let mut fut = Box::pin(p.list_displays_with_timeout(if cancel {
                WATCH
            } else {
                Duration::from_millis(150)
            }));
            tokio::select! { _ = observed_rx => {}, r = &mut fut => panic!("unexpected early result: {r:?}") }
            if cancel {
                drop(fut);
            } else {
                assert!(matches!(
                    timeout(WATCH, &mut fut).await.unwrap(),
                    Err(Error::Timeout)
                ));
            }
            timeout(WATCH, closed_rx).await.unwrap().unwrap();
            timeout(WATCH, task).await.unwrap().unwrap();
        }
    }
}
