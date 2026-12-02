use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-audit-key-sentinel";
const JSON: &str = "Content-Type: application/json\r\n";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
async fn request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(bytes).unwrap()
}
async fn no_more(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(80), listener.accept())
        .await
        .is_err());
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}
async fn one(wire: Vec<u8>, limit: usize) -> Result<AuditActionList, Error> {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(request(&mut stream)
            .await
            .starts_with("GET /audit/actions HTTP/1.1\r\n"));
        let _ = stream.write_all(&wire).await;
        no_more(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), limit).unwrap();
    let result = client.list_audit_actions().await;
    server.await.unwrap();
    result
}
async fn body(bytes: &[u8]) -> Result<AuditActionList, Error> {
    one(response(200, JSON, bytes), 1_000_000).await
}
async fn value(value: Value) -> Result<AuditActionList, Error> {
    body(value.to_string().as_bytes()).await
}
fn group(target: &str, actions: Vec<Value>) -> Value {
    json!({"target_type":target,"actions":actions})
}
fn envelope(groups: Vec<Value>) -> Value {
    json!({"targets":groups})
}
fn assert_redacted(e: &Error, url: &str) {
    let text = format!("{e:?} {e}");
    for secret in [
        KEY,
        url,
        "selected-sentinel",
        "unknown-sentinel",
        "header-sentinel",
    ] {
        assert!(!text.contains(secret), "leaked sentinel");
    }
}

#[tokio::test]
async fn exact_request_headers_and_client_isolation() {
    let (a, ua) = listener().await;
    let (b, ub) = listener().await;
    let server_a = tokio::spawn(async move {
        let (mut s, _) = a.accept().await.unwrap();
        let req = request(&mut s).await;
        assert!(req.starts_with("GET /prefix/audit/actions HTTP/1.1\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
        let lower = req.to_ascii_lowercase();
        for h in [
            "authorization: bearer first-synthetic-key\r\n",
            "accept: application/json\r\n",
            "accept-encoding: identity\r\n",
            "x-daytona-source: sdk-rust\r\n",
        ] {
            assert!(lower.contains(h), "missing {h}");
        }
        assert!(lower.contains(&format!(
            "x-daytona-sdk-version: {}\r\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(lower.contains(&format!(
            "user-agent: sdk-rust/{}\r\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(!lower.contains("content-length:"));
        s.write_all(&response(200, JSON, br#"{"targets":[]}"#))
            .await
            .unwrap();
        no_more(&a).await;
    });
    let server_b = tokio::spawn(async move {
        let (mut s, _) = b.accept().await.unwrap();
        let req = request(&mut s).await;
        assert!(req.starts_with("GET /other/audit/actions HTTP/1.1\r\n"));
        assert!(req
            .to_ascii_lowercase()
            .contains("authorization: bearer second-synthetic-key\r\n"));
        s.write_all(&response(
            200,
            JSON,
            br#"{"targets":[{"target_type":"empty","actions":[]}]}"#,
        ))
        .await
        .unwrap();
        no_more(&b).await;
    });
    let ca = DaytonaClient::build(
        config(&format!("{ua}/prefix/"), "first-synthetic-key"),
        Duration::from_secs(3),
        65536,
    )
    .unwrap();
    let cb = DaytonaClient::build(
        config(&format!("{ub}/other"), "second-synthetic-key"),
        Duration::from_secs(3),
        65536,
    )
    .unwrap();
    assert!(ca
        .list_audit_actions()
        .await
        .unwrap()
        .expose_targets()
        .is_empty());
    let b = cb.list_audit_actions().await.unwrap();
    assert_eq!(b.expose_targets()[0].expose_target_type(), "empty");
    assert!(b.expose_targets()[0].expose_actions().is_empty());
    server_a.await.unwrap();
    server_b.await.unwrap();
}

#[tokio::test]
async fn projection_preserves_full_order_and_debug_is_constant() {
    let result = value(json!({"targets":[
        {"target_type":"雪", "actions":["z", "", "z", "unknown☃"], "ignored":"unknown-sentinel"},
        {"target_type":"", "actions":[]},
        {"target_type":"雪", "actions":["z", "", "z", "unknown☃"]},
        {"target_type":"selected-sentinel", "actions":["unknown-sentinel"]}
    ], "extra":{"secret":"unknown-sentinel"}}))
    .await
    .unwrap();
    let actual: Vec<_> = result
        .expose_targets()
        .iter()
        .map(|g| {
            (
                g.expose_target_type(),
                g.expose_actions()
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        vec![
            ("雪", vec!["z", "", "z", "unknown☃"]),
            ("", vec![]),
            ("雪", vec!["z", "", "z", "unknown☃"]),
            ("selected-sentinel", vec!["unknown-sentinel"])
        ]
    );
    let empty = value(json!({"targets":[]})).await.unwrap();
    assert_eq!(format!("{result:?}"), format!("{empty:?}"));
    assert_eq!(
        format!("{:?}", result.expose_targets()[0]),
        format!("{:?}", result.expose_targets()[1])
    );
    assert_eq!(format!("{result:?}"), "AuditActionList([REDACTED])");
    assert_eq!(
        format!("{:?}", result.expose_targets()[3]),
        "AuditActionGroup([REDACTED])"
    );
}

#[tokio::test]
async fn malformed_shapes_and_strings_fail_whole_call() {
    for root in [
        json!(null),
        json!([]),
        json!(42),
        json!("x"),
        json!({}),
        json!({"targets":null}),
        json!({"targets":{}}),
        json!({"targets":"x"}),
    ] {
        assert_eq!(value(root).await.unwrap_err(), Error::InvalidResponse);
    }
    let valid = group("good", vec![json!("action")]);
    for bad in [
        json!(null),
        json!([]),
        json!(42),
        json!({"target_type":"x"}),
        json!({"target_type":"x","actions":null}),
        json!({"target_type":"x","actions":{}}),
        json!({"actions":[]}),
        json!({"target_type":null,"actions":[]}),
        json!({"target_type":42,"actions":[]}),
        json!({"target_type":"x","actions":[null]}),
        json!({"target_type":"x","actions":[true]}),
    ] {
        let e = value(envelope(vec![valid.clone(), bad, valid.clone()]))
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidResponse);
        assert_redacted(&e, "http://unused-sentinel");
    }
}

#[tokio::test]
async fn count_limits_and_ordered_validation_precedence() {
    let groups: Vec<_> = (0..200).map(|n| group(&format!("g{n}"), vec![])).collect();
    let got = value(envelope(groups.clone())).await.unwrap();
    let actual: Vec<_> = got
        .expose_targets()
        .iter()
        .map(|g| g.expose_target_type().to_owned())
        .collect();
    assert_eq!(
        actual,
        (0..200).map(|n| format!("g{n}")).collect::<Vec<_>>()
    );
    let mut overflow = groups.clone();
    overflow.push(group("last", vec![]));
    assert!(envelope(overflow.clone()).to_string().len() < 65536);
    assert_eq!(
        value(envelope(overflow.clone())).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    overflow[0] = Value::Null;
    assert_eq!(
        value(envelope(overflow)).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    let a: Vec<_> = (0..512).map(|n| json!(format!("a{n}"))).collect();
    let b: Vec<_> = (0..512).map(|n| json!(format!("b{n}"))).collect();
    let payload = envelope(vec![group("a", a.clone()), group("b", b.clone())]);
    let got = value(payload).await.unwrap();
    for (g, expected) in got.expose_targets().iter().zip([&a, &b]) {
        assert_eq!(
            g.expose_actions(),
            expected
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        );
    }
    assert_eq!(
        got.expose_targets()
            .iter()
            .map(|g| g.expose_target_type())
            .collect::<Vec<_>>(),
        vec!["a", "b"]
    );
    let mut b_over = b.clone();
    b_over.push(json!("last"));
    let payload = envelope(vec![group("a", a.clone()), group("b", b_over.clone())]);
    assert!(payload.to_string().len() < 65536);
    assert_eq!(value(payload).await.unwrap_err(), Error::ResponseTooLarge);
    b_over[0] = Value::Null;
    let mut invalid = group("b", b_over.clone());
    invalid["target_type"] = Value::Null;
    assert_eq!(
        value(envelope(vec![group("a", a.clone()), invalid]))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    let mut valid_over = b.clone();
    valid_over.push(json!("last"));
    assert_eq!(
        value(envelope(vec![
            group("a", a),
            group("b", valid_over),
            json!({"target_type":"c","actions":null})
        ]))
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn strict_media_encoding_and_json() {
    for headers in [
        JSON,
        "Content-Type: application/problem+json; charset=utf-8\r\n",
        "Content-Type: application/json\r\nContent-Encoding:  IdEnTiTy \r\n",
    ] {
        assert!(one(response(200, headers, br#"{"targets":[]}"#), 65536)
            .await
            .is_ok());
    }
    for headers in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        let e = one(response(200, headers, br#"{"targets":[]}"#), 65536).await.unwrap_err();
        assert_eq!(e, Error::InvalidResponse, "{headers}");
        assert_redacted(&e, "http://unused-sentinel");
    }
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(br#"{"targets":[]}"#).unwrap();
    let e = one(
        response(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &gzip.finish().unwrap(),
        ),
        65536,
    )
    .await
    .unwrap_err();
    assert_eq!(e, Error::InvalidResponse);
    for bytes in [&b"\xff"[..], &b"{\"targets\":[]} trailing"[..], &b"{\"targets\":[],\"extra\":{\"unknown-sentinel\":1,\"unknown-sentinel\":2}}"[..], &b"{\"targets\":[],\"targets\":[]}"[..], &b"{\"targets\":[{\"target_type\":\"selected-sentinel\",\"actions\":[],\"extra\":{\"x\":1,\"x\":2}}]}"[..]] {
        let e = body(bytes).await.unwrap_err();
        assert_eq!(e, Error::InvalidResponse);
        assert_redacted(&e, "http://unused-sentinel");
    }
}

#[tokio::test]
async fn actual_body_limits_including_eof_and_misleading_length() {
    for (len, success) in [(65536, true), (65537, false)] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut data = br#"{"targets":[]}"#.to_vec();
            data.resize(len, b' ');
            for chunk in data.chunks(8192) {
                if s.write_all(chunk).await.is_err() {
                    break;
                }
            }
            drop(s);
            no_more(&l).await;
        });
        let client =
            DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 100000).unwrap();
        let result = client.list_audit_actions().await;
        if success {
            assert!(result.unwrap().expose_targets().is_empty());
        } else {
            let e = result.unwrap_err();
            assert_eq!(e, Error::ResponseTooLarge);
            assert_redacted(&e, &url);
        }
        server.await.unwrap();
    }
    for (len, success) in [(100, true), (101, false)] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut data = br#"{"targets":[]}"#.to_vec();
            data.resize(len, b' ');
            let _ = s
                .write_all(format!("{:x}\r\n", data.len()).as_bytes())
                .await;
            let _ = s.write_all(&data).await;
            let _ = s.write_all(b"\r\n0\r\n\r\n").await;
            drop(s);
            no_more(&l).await;
        });
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 100).unwrap();
        let r = c.list_audit_actions().await;
        if success {
            assert!(r.unwrap().expose_targets().is_empty());
        } else {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn status_precedes_headers_and_body_and_redirect_never_followed() {
    let (target, target_url) = listener().await;
    let (origin, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = origin.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {target_url}/unknown-sentinel\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nX-Secret: header-sentinel\r\nContent-Length: 999\r\n\r\n").as_bytes()).await.unwrap();
        let mut buf = [0; 1];
        let closed = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
        no_more(&origin).await;
        no_more(&target).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65536).unwrap();
    let e = timeout(Duration::from_secs(1), c.list_audit_actions())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(e, Error::HttpStatus { status: 302 });
    assert_redacted(&e, &url);
    server.await.unwrap();
}

#[tokio::test]
async fn observed_cancellation_and_timeout_close_in_flight_connection() {
    for cancel in [true, false] {
        let (l, url) = listener().await;
        let (sent, seen) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Secret: header-sentinel\r\nContent-Length: 999\r\n\r\n{\"selected-sentinel\":").await.unwrap();
            sent.send(()).unwrap();
            let mut b = [0; 1];
            let closed = timeout(Duration::from_secs(5), s.read(&mut b))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            no_more(&l).await;
        });
        let c = DaytonaClient::build(
            config(&url, KEY),
            Duration::from_millis(if cancel { 3000 } else { 500 }),
            65536,
        )
        .unwrap();
        let call = tokio::spawn(async move { c.list_audit_actions().await });
        timeout(Duration::from_secs(2), seen)
            .await
            .unwrap()
            .unwrap();
        if cancel {
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
        } else {
            let e = call.await.unwrap().unwrap_err();
            assert_eq!(e, Error::Timeout);
            assert_redacted(&e, &url);
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn transport_failure_is_sanitized() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        // Close with an incomplete body after valid headers.
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999\r\nX-Secret: header-sentinel\r\n\r\n{\"selected-sentinel\":").await.unwrap();
        drop(s);
        no_more(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65536).unwrap();
    let e = c.list_audit_actions().await.unwrap_err();
    assert_eq!(e, Error::Transport);
    assert_redacted(&e, &url);
    server.await.unwrap();
}

#[tokio::test]
async fn projection_and_overflow_errors_redact_actual_wire_secrets() {
    for overflow in [false, true] {
        let (l, url) = listener().await;
        let mut actions = vec![json!("selected-sentinel"); if overflow { 1025 } else { 1 }];
        if !overflow {
            actions.push(json!(null));
        }
        let payload = json!({"targets":[{"target_type":"selected-sentinel", "actions":actions, "extra":"unknown-sentinel"}], "unknown":"unknown-sentinel"}).to_string();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let req = request(&mut s).await;
            assert!(req
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {KEY}\r\n")));
            s.write_all(&response(
                200,
                "Content-Type: application/json\r\nX-Secret: header-sentinel\r\n",
                payload.as_bytes(),
            ))
            .await
            .unwrap();
            no_more(&l).await;
        });
        let configured_url = format!("{url}/sensitive-prefix");
        let c = DaytonaClient::build(config(&configured_url, KEY), Duration::from_secs(3), 65536)
            .unwrap();
        let e = c.list_audit_actions().await.unwrap_err();
        assert_eq!(
            e,
            if overflow {
                Error::ResponseTooLarge
            } else {
                Error::InvalidResponse
            }
        );
        for text in [format!("{e:?}"), format!("{e}")] {
            for secret in [
                KEY,
                configured_url.as_str(),
                url.as_str(),
                "selected-sentinel",
                "unknown-sentinel",
                "header-sentinel",
            ] {
                assert!(!text.contains(secret), "leaked sentinel");
            }
        }
        server.await.unwrap();
    }
}
