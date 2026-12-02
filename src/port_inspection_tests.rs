use super::*;
use crate::{DaytonaClient, DaytonaConfig};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
const TOKEN: &str = "bearer-sentinel";
const PLATFORM: &str = "platform-sentinel";
const RESPONSE: &str = "response-sentinel";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: TOKEN.into(),
        expires_at: "expiry".into(),
    }
}

async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|s| s == b"\r\n\r\n") {
            let head = std::str::from_utf8(&data[..i]).unwrap();
            let len = header(head, "content-length").map_or(0, |v| v.parse().unwrap());
            if data.len() >= i + 4 + len {
                assert_eq!(data.len(), i + 4 + len);
                return (head.to_owned(), data[i + 4..].to_vec());
            }
        }
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}

fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

fn assert_private(error: &Error, endpoint: &str) {
    for rendered in [format!("{error:?}"), error.to_string()] {
        for secret in [TOKEN, PLATFORM, RESPONSE, endpoint] {
            assert!(!rendered.contains(secret));
        }
    }
}

async fn exchange(body: &[u8], is_list: bool) -> Result<Value, Error> {
    let (listener, endpoint) = listener().await;
    let wire = reply(200, "Content-Type: application/json\r\n", body);
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream).await;
        stream.write_all(&wire).await.unwrap();
    });
    let toolbox = prepared(endpoint.clone());
    let result = if is_list {
        toolbox.list_ports().await.map(|v| serde_json::json!(v))
    } else {
        toolbox.is_port_in_use(80).await.map(Value::Bool)
    };
    if let Err(error) = &result {
        assert_private(error, &endpoint);
    }
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn list_projection_strict_numbers_shapes_and_bounds() {
    assert_eq!(
        exchange(br#"{"ports":[]}"#, true).await.unwrap(),
        serde_json::json!([])
    );
    assert_eq!(exchange(br#"{"ports":[3,-0,0,-1,-2147483648,2147483647,3],"next_cursor":"ignored","extra":{"x":-0}}"#, true).await.unwrap(), serde_json::json!([3,0,0,-1,-2147483648_i64,2147483647_i64,3]));
    for item in [
        "-2147483649",
        "2147483648",
        "true",
        "null",
        "\"1\"",
        "1.0",
        "-0.0",
        "0e0",
        "-0e0",
        "[]",
        "{}",
    ] {
        let body = format!("{{\"ports\":[{item}]}}");
        assert_eq!(
            exchange(body.as_bytes(), true).await,
            Err(Error::InvalidResponse),
            "{item}"
        );
    }
    for body in [
        "[]",
        "null",
        "1",
        "{}",
        r#"{"ports":null}"#,
        r#"{"ports":{}}"#,
        r#"{"ports":"x"}"#,
    ] {
        assert_eq!(
            exchange(body.as_bytes(), true).await,
            Err(Error::InvalidResponse),
            "{body}"
        );
    }
    let good = vec!["1"; 256].join(",");
    let too_many = vec!["1"; 257].join(",");
    assert_eq!(
        exchange(format!("{{\"ports\":[{good}]}}").as_bytes(), true)
            .await
            .unwrap(),
        serde_json::json!(vec![1; 256])
    );
    assert_eq!(
        exchange(format!("{{\"ports\":[{too_many}]}}").as_bytes(), true).await,
        Err(Error::ResponseTooLarge)
    );
    assert_eq!(
        exchange(format!("{{\"ports\":[{good},true]}}").as_bytes(), true).await,
        Err(Error::ResponseTooLarge)
    );
    let bad = format!("{},true", vec!["1"; 255].join(","));
    assert_eq!(
        exchange(format!("{{\"ports\":[{bad}]}}").as_bytes(), true).await,
        Err(Error::InvalidResponse)
    );
    assert_eq!(
        exchange(
            format!("{{\"ports\":[{too_many}],\"bad\":{{\"a\":1,\"a\":2}}}}").as_bytes(),
            true
        )
        .await,
        Err(Error::InvalidResponse)
    );
}

#[tokio::test]
async fn in_use_projection_and_whole_document_strictness() {
    for value in [true, false] {
        let body = format!("{{\"extra\":{{\"x\":[1,2]}},\"isInUse\":{value}}}");
        assert_eq!(
            exchange(body.as_bytes(), false).await.unwrap(),
            Value::Bool(value)
        );
    }
    for body in [
        "null",
        "[]",
        "{}",
        r#"{"is_in_use":true}"#,
        r#"{"isInUse":null}"#,
        r#"{"isInUse":1}"#,
        r#"{"isInUse":"true"}"#,
        r#"{"isInUse":[]}"#,
        r#"{"isInUse":{}}"#,
        r#"{"isInUse":true,"isInUse":false}"#,
        r#"{"isInUse":true,"extra":{"x":1,"x":2}}"#,
        r#"{"isInUse":true} false"#,
        r#"{"isInUse":true,"extra":1e9999}"#,
    ] {
        assert_eq!(
            exchange(body.as_bytes(), false).await,
            Err(Error::InvalidResponse),
            "{body}"
        );
    }
    let invalid_utf8 = b"{\"isInUse\":true,\"extra\":\"\xff\"}";
    assert_eq!(
        exchange(invalid_utf8, false).await,
        Err(Error::InvalidResponse)
    );
    let depth = format!(
        "{{\"isInUse\":true,\"extra\":{}0{}}}",
        "[".repeat(129),
        "]".repeat(129)
    );
    assert_eq!(
        exchange(depth.as_bytes(), false).await,
        Err(Error::InvalidResponse)
    );
}

#[tokio::test]
async fn decimal_paths_zero_preflight_and_statuses() {
    let (listener, endpoint) = listener().await;
    let toolbox = prepared(endpoint);
    assert_eq!(toolbox.is_port_in_use(0).await, Err(Error::InvalidConfig));
    quiet(&listener).await;
    let server = tokio::spawn(async move {
        for port in [1, 80, 2999, 3000, 9999, 10000, 65535] {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let (head, body) = request(&mut stream).await;
            assert_eq!(
                head.lines().next().unwrap(),
                format!("GET /prefix/port/{port}/in-use HTTP/1.1")
            );
            assert!(body.is_empty());
            let status = if port == 1 { 400 } else { 200 };
            stream
                .write_all(&reply(
                    status,
                    "Content-Type: application/json\r\n",
                    br#"{"isInUse":true}"#,
                ))
                .await
                .unwrap();
        }
        quiet(&listener).await;
    });
    for port in [1, 80, 2999, 3000, 9999, 10000, 65535] {
        let result = toolbox.is_port_in_use(port).await;
        if port == 1 {
            assert_eq!(result, Err(Error::HttpStatus { status: 400 }));
        } else {
            assert_eq!(result, Ok(true));
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

async fn prepare_via_platform(endpoint: &str, token: &str) -> PreparedToolbox {
    let (platform, platform_url) = listener().await;
    let endpoint = endpoint.to_owned();
    let token = token.to_owned();
    let task = tokio::spawn(async move {
        let (mut first, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        let (head, _) = request(&mut first).await;
        assert_eq!(
            head.lines().next().unwrap(),
            "GET /prefix/sandboxes/id HTTP/1.1"
        );
        let detail = serde_json::json!({"id":"id","name":"name","status":"future","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint});
        first
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                detail.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        let (mut second, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut second).await;
        assert_eq!(
            head.lines().next().unwrap(),
            "POST /prefix/sandboxes/id/access-token HTTP/1.1"
        );
        assert_eq!(
            header(&head, "authorization"),
            Some("Bearer platform-sentinel")
        );
        assert_eq!(body, br#"{"operations":["toolbox:exec"],"ports":[]}"#);
        let grant = serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-02-28T12:34:56+01:00","operations":["toolbox:exec"],"ports":[]});
        second
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                grant.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        quiet(&platform).await;
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(PLATFORM.into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let result = client.prepare_toolbox("id").await.unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}

fn assert_wire(head: &str, body: &[u8], path: &str, token: &str) {
    assert_eq!(head.lines().next().unwrap(), format!("GET {path} HTTP/1.1"));
    assert!(body.is_empty());
    assert_eq!(
        header(head, "authorization"),
        Some(format!("Bearer {token}").as_str())
    );
    assert_eq!(header(head, "accept"), Some("application/json"));
    assert_eq!(header(head, "accept-encoding"), Some("identity"));
    assert_eq!(header(head, "x-daytona-source"), Some("sdk-rust"));
    assert_eq!(
        header(head, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header(head, "user-agent"),
        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
    );
    assert!(!head.contains(PLATFORM));
}

#[tokio::test]
async fn real_preparation_two_pairs_and_wire_isolation() {
    let (first, first_url) = listener().await;
    let (second, second_url) = listener().await;
    let a = prepare_via_platform(&first_url, "bearer-a-sentinel").await;
    let b = prepare_via_platform(&second_url, "bearer-b-sentinel").await;
    for (toolbox, url, token) in [
        (&a, &first_url, "bearer-a-sentinel"),
        (&b, &second_url, "bearer-b-sentinel"),
    ] {
        let debug = format!("{toolbox:?}");
        for secret in [url.as_str(), token, PLATFORM] {
            assert!(!debug.contains(secret));
        }
    }
    let s1 = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, first.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut stream).await;
        assert_wire(&head, &body, "/prefix/id/port", "bearer-a-sentinel");
        assert!(!head.contains("bearer-b-sentinel"));
        stream
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"ports":[3,2,3]}"#,
            ))
            .await
            .unwrap();
        quiet(&first).await;
    });
    let s2 = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, second.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut stream).await;
        assert_wire(
            &head,
            &body,
            "/prefix/id/port/80/in-use",
            "bearer-b-sentinel",
        );
        assert!(!head.contains("bearer-a-sentinel"));
        stream.write_all(&reply(200, "Content-Type: application/vnd.test+json; charset=\"utf-8\"\r\nContent-Encoding: Identity\r\n", br#"{"isInUse":false}"#)).await.unwrap();
        quiet(&second).await;
    });
    assert_eq!(a.list_ports().await.unwrap(), vec![3, 2, 3]);
    assert!(!b.is_port_in_use(80).await.unwrap());
    timeout(WATCH, s1).await.unwrap().unwrap();
    timeout(WATCH, s2).await.unwrap().unwrap();
}

#[tokio::test]
async fn status_wins_without_consuming_stalled_body_or_following_redirect() {
    for status in [302, 400, 401, 403, 404, 500] {
        let (listener, endpoint) = listener().await;
        let (redirect, redirect_url) = self::listener().await;
        let (done, wait_done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nLocation: {redirect_url}/leak\r\nContent-Length: 500\r\n\r\n");
            stream.write_all(response.as_bytes()).await.unwrap();
            timeout(WATCH, wait_done).await.unwrap().unwrap();
            quiet(&listener).await;
            quiet(&redirect).await;
        });
        let toolbox = prepared(endpoint.clone());
        let error = timeout(WATCH, toolbox.is_port_in_use(80))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_private(&error, &endpoint);
        done.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn header_policy_is_applied_before_body() {
    for headers in [
        "", "Content-Type: text/plain\r\n", "Content-Type: application/json, application/json\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json; =bad\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        let (listener, endpoint) = listener().await;
        let (done, released) = tokio::sync::oneshot::channel();
        let wire = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 999\r\n\r\n");
        let task = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            stream.write_all(wire.as_bytes()).await.unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&listener).await;
        });
        let error = timeout(WATCH, prepared(endpoint.clone()).list_ports()).await.unwrap().unwrap_err();
        assert_eq!(error, Error::InvalidResponse, "{headers}");
        assert_private(&error, &endpoint);
        done.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
    }
    // A real gzip representation is refused, not transparently decompressed.
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(br#"{"isInUse":true}"#).unwrap();
    let compressed = encoder.finish().unwrap();
    let (listener, endpoint) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream).await;
        stream
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &compressed,
            ))
            .await
            .unwrap();
    });
    assert_eq!(
        prepared(endpoint).is_port_in_use(80).await,
        Err(Error::InvalidResponse)
    );
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn aggregate_limit_counts_observed_separate_chunks() {
    for size in [65_536, 65_537] {
        let (listener, endpoint) = listener().await;
        let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
            assert!(slot.borrow_mut().replace(first_seen_tx).is_none());
        });
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            // Close-delimited framing has no Content-Length. The second write is
            // held until the first chunk has actually been consumed by the SDK.
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ports\":[1]}").await.unwrap();
            timeout(WATCH, continue_rx).await.unwrap().unwrap();
            stream
                .write_all(&vec![b' '; size - br#"{"ports":[1]}"#.len()])
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
            quiet(&listener).await;
        });
        let operation = tokio::spawn(async move { prepared(endpoint).list_ports().await });
        timeout(WATCH, first_seen_rx).await.unwrap().unwrap();
        continue_tx.send(()).unwrap();
        let result = timeout(WATCH, operation).await.unwrap().unwrap();
        if size == 65_536 {
            assert_eq!(result, Ok(vec![1]));
        } else {
            assert_eq!(result, Err(Error::ResponseTooLarge));
        }
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn observed_inflight_drop_before_headers_and_during_body() {
    for body_phase in [false, true] {
        let (listener, endpoint) = listener().await;
        let (request_tx, request_rx) = tokio::sync::oneshot::channel();
        let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
        if body_phase {
            crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
                assert!(slot.borrow_mut().replace(chunk_tx).is_none());
            });
        } else {
            drop(chunk_tx);
        }
        let task = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            if body_phase {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"ports\":[").await.unwrap();
            }
            request_tx.send(()).unwrap();
            let mut buffer = [0; 8];
            match timeout(WATCH, stream.read(&mut buffer)).await.unwrap() {
                Ok(0) => (),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                result => panic!("expected peer closure: {result:?}"),
            }
            quiet(&listener).await;
        });
        let operation = tokio::spawn(async move { prepared(endpoint).list_ports().await });
        timeout(WATCH, request_rx).await.unwrap().unwrap();
        if body_phase {
            timeout(WATCH, chunk_rx).await.unwrap().unwrap();
        }
        operation.abort();
        assert!(timeout(WATCH, operation)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled());
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[test]
fn list_parser_normalization_is_scoped_to_direct_entries() {
    let input = br#"{"ports":[-0,{"x":-0},[-0]],"extra":{"ports":[-0]},"other":-0}"#;
    let parsed = JsonParser::parse_port_inspection(input).unwrap();
    let ordinary = JsonParser::parse(input).unwrap();
    assert_eq!(parsed["ports"][0].as_i64(), Some(0));
    assert_eq!(parsed["ports"][1], ordinary["ports"][1]);
    assert_eq!(parsed["ports"][2], ordinary["ports"][2]);
    assert_eq!(parsed["extra"], ordinary["extra"]);
    assert_eq!(parsed["other"], ordinary["other"]);
    assert_eq!(JsonParser::parse_process_status(input).unwrap(), ordinary);
    assert_eq!(JsonParser::parse_system_metrics(input).unwrap(), ordinary);
}

#[tokio::test]
async fn list_status_and_sensitive_malformed_body_are_redacted() {
    for status in [302, 403, 404] {
        let (listener, endpoint) = listener().await;
        let task = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            stream
                .write_all(&reply(
                    status,
                    "Content-Type: application/json\r\n",
                    RESPONSE.as_bytes(),
                ))
                .await
                .unwrap();
            quiet(&listener).await;
        });
        let error = prepared(endpoint.clone()).list_ports().await.unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_private(&error, &endpoint);
        timeout(WATCH, task).await.unwrap().unwrap();
    }
    assert_eq!(
        exchange(br#"{"ports":["response-sentinel"]}"#, true).await,
        Err(Error::InvalidResponse)
    );
}
