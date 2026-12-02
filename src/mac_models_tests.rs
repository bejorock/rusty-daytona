use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-mac-key";
const JSON: &str = "Content-Type: application/json\r\n";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item() -> Value {
    json!({"id":"id-secret", "name":"name-secret", "cores":-2, "memory_mib":3,
        "disk_mib":4, "max_sandboxes":5, "sandbox_disk_mib":6,
        "default_size":{"cores":7,"memory_mib":8,"disk_mib":9}})
}
fn envelope(items: Vec<Value>) -> Value {
    json!({"mac_models":items})
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(bytes).unwrap()
}
async fn no_more(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(40), l.accept())
        .await
        .is_err());
}
async fn one(wire: Vec<u8>, limit: usize) -> Result<Vec<MacModel>, Error> {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("GET /mac-models HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        no_more(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), limit).unwrap();
    let result = c.list_mac_models().await;
    task.await.unwrap();
    result
}
async fn body(bytes: &[u8]) -> Result<Vec<MacModel>, Error> {
    one(response(200, JSON, bytes), 1_000_000).await
}
async fn value(v: Value) -> Result<Vec<MacModel>, Error> {
    body(v.to_string().as_bytes()).await
}

#[tokio::test]
async fn request_headers_prefix_isolation_and_no_fallback() {
    let (a, ua) = listener().await;
    let (b, ub) = listener().await;
    let ta = tokio::spawn(async move {
        let (mut s, _) = a.accept().await.unwrap();
        let req = request(&mut s).await;
        assert!(req.starts_with("GET /prefix/mac-models HTTP/1.1\r\n"));
        let lower = req.to_ascii_lowercase();
        for header in [
            "authorization: bearer first-key",
            "accept: application/json",
            "accept-encoding: identity",
            "x-daytona-source: sdk-rust",
        ] {
            assert!(lower.contains(header), "{header}");
        }
        assert!(lower.contains(&format!(
            "x-daytona-sdk-version: {}\r\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(lower.contains(&format!(
            "user-agent: sdk-rust/{}\r\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(req.ends_with("\r\n\r\n"));
        s.write_all(&response(404, "", b"payload-secret"))
            .await
            .unwrap();
        no_more(&a).await;
    });
    let tb = tokio::spawn(async move {
        let (mut s, _) = b.accept().await.unwrap();
        let req = request(&mut s).await;
        assert!(req.starts_with("GET /other/mac-models HTTP/1.1\r\n"));
        assert!(req
            .to_ascii_lowercase()
            .contains("authorization: bearer second-key"));
        s.write_all(&response(200, JSON, br#"{"mac_models":[]}"#))
            .await
            .unwrap();
        no_more(&b).await;
    });
    let ca = DaytonaClient::build(
        config(&format!("{ua}/prefix/"), "first-key"),
        Duration::from_secs(2),
        65536,
    )
    .unwrap();
    let cb = DaytonaClient::build(
        config(&format!("{ub}/other"), "second-key"),
        Duration::from_secs(2),
        65536,
    )
    .unwrap();
    assert_eq!(
        ca.list_mac_models().await.unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    assert!(cb.list_mac_models().await.unwrap().is_empty());
    ta.await.unwrap();
    tb.await.unwrap();
}

#[tokio::test]
async fn ordered_projection_and_redaction() {
    let mut x = item();
    x["id"] = json!("");
    x["name"] = json!("雪 ☃");
    x["cores"] = json!(0);
    x["default_size"] = Value::Null;
    x["ignored"] = json!({"cores": 1.25});
    let mut y = item();
    y["default_size"]["ignored"] = json!([true, null]);
    let mut root = envelope(vec![x.clone(), y.clone(), y]);
    root["extra"] = json!({"a": 2});
    let got = value(root).await.unwrap();
    assert_eq!(got.len(), 3);
    assert_eq!(
        (got[0].expose_id(), got[0].expose_name(), got[0].cores()),
        ("", "雪 ☃", 0)
    );
    assert!(got[0].default_size().is_none());
    for m in &got[1..] {
        assert_eq!(
            (m.expose_id(), m.expose_name()),
            ("id-secret", "name-secret")
        );
        assert_eq!(
            (
                m.cores(),
                m.memory_mib(),
                m.disk_mib(),
                m.max_sandboxes(),
                m.sandbox_disk_mib()
            ),
            (-2, 3, 4, 5, 6)
        );
        let r = m.default_size().unwrap();
        assert_eq!((r.cores(), r.memory_mib(), r.disk_mib()), (7, 8, 9));
        assert_eq!(format!("{r:?}"), "MacResources([REDACTED])");
        assert_eq!(format!("{m:?}"), format!("{:?}", got[0]));
    }
}

#[tokio::test]
async fn required_shape_and_fields() {
    for root in [
        json!(null),
        json!([]),
        json!({}),
        json!({"mac_models":null}),
        json!({"mac_models":{}}),
        json!({"mac_models":[null]}),
        json!({"mac_models":[[]]}),
    ] {
        assert_eq!(value(root).await.unwrap_err(), Error::InvalidResponse);
    }
    for field in [
        "id",
        "name",
        "cores",
        "memory_mib",
        "disk_mib",
        "max_sandboxes",
        "sandbox_disk_mib",
        "default_size",
    ] {
        for variant in 0..3 {
            let mut m = item();
            if variant == 0 {
                m.as_object_mut().unwrap().remove(field);
            } else if variant == 1 {
                m[field] = Value::Null;
            } else {
                m[field] = if field == "id" || field == "name" {
                    json!(12)
                } else {
                    json!("wrong")
                };
            }
            let result = value(envelope(vec![m])).await;
            if field == "default_size" && variant == 1 {
                assert!(result.unwrap()[0].default_size().is_none());
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    Error::InvalidResponse,
                    "{field} {variant}"
                );
            }
        }
    }
    for bad in [json!([]), json!(true), json!(42), json!("bad")] {
        let mut m = item();
        m["default_size"] = bad;
        assert_eq!(
            value(envelope(vec![m])).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for field in ["cores", "memory_mib", "disk_mib"] {
        for variant in 0..3 {
            let mut m = item();
            if variant == 0 {
                m["default_size"].as_object_mut().unwrap().remove(field);
            } else if variant == 1 {
                m["default_size"][field] = Value::Null;
            } else {
                m["default_size"][field] = json!(false);
            }
            assert_eq!(
                value(envelope(vec![m])).await.unwrap_err(),
                Error::InvalidResponse
            );
        }
    }
}

#[tokio::test]
async fn lexical_integer_matrix() {
    for (nested, fields) in [
        (
            false,
            &[
                "cores",
                "memory_mib",
                "disk_mib",
                "max_sandboxes",
                "sandbox_disk_mib",
            ][..],
        ),
        (true, &["cores", "memory_mib", "disk_mib"][..]),
    ] {
        for field in fields {
            for (token, expected) in [
                ("-0", Some(0)),
                ("0", Some(0)),
                ("-8", Some(-8)),
                ("-9223372036854775808", Some(i64::MIN)),
                ("9223372036854775807", Some(i64::MAX)),
                ("-9223372036854775809", None),
                ("9223372036854775808", None),
                ("1.0", None),
                ("1e0", None),
                ("-0.0", None),
                ("\"1\"", None),
                ("true", None),
                ("null", None),
            ] {
                // A string sentinel keeps lexical tokens intact without serde_json number conversion.
                let mut m = item();
                if nested {
                    m["default_size"][*field] = json!("NUMERIC_SENTINEL");
                } else {
                    m[*field] = json!("NUMERIC_SENTINEL");
                }
                let text = envelope(vec![m])
                    .to_string()
                    .replace("\"NUMERIC_SENTINEL\"", token);
                let result = body(text.as_bytes()).await;
                match expected {
                    None => assert_eq!(
                        result.unwrap_err(),
                        Error::InvalidResponse,
                        "{nested} {field} {token}"
                    ),
                    Some(n) => {
                        let v = result.unwrap();
                        let m = &v[0];
                        let actual = if nested {
                            let r = m.default_size().unwrap();
                            match *field {
                                "cores" => r.cores(),
                                "memory_mib" => r.memory_mib(),
                                _ => r.disk_mib(),
                            }
                        } else {
                            match *field {
                                "cores" => m.cores(),
                                "memory_mib" => m.memory_mib(),
                                "disk_mib" => m.disk_mib(),
                                "max_sandboxes" => m.max_sandboxes(),
                                _ => m.sandbox_disk_mib(),
                            }
                        };
                        assert_eq!(actual, n, "{nested} {field} {token}");
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn count_before_projection_but_after_structural_validation() {
    let m = item();
    assert_eq!(
        value(envelope(vec![m.clone(); 200])).await.unwrap().len(),
        200
    );
    assert_eq!(
        value(envelope(vec![m.clone(); 201])).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    let mut items = vec![m.clone(); 201];
    items[0]["cores"] = json!("wrong");
    assert_eq!(
        value(envelope(items)).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    let text = envelope(vec![m; 201]).to_string();
    let overflow = text.replacen("\"cores\":-2", "\"cores\":9223372036854775808", 1);
    assert_eq!(
        body(overflow.as_bytes()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    let duplicate = text.replacen(
        "\"id\":\"id-secret\"",
        "\"id\":\"id-secret\",\"id\":\"again\"",
        1,
    );
    assert_ne!(duplicate, text);
    assert_eq!(
        body(duplicate.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    assert_eq!(
        body(format!("{text} trailing").as_bytes())
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn strict_json_headers_and_actual_byte_caps() {
    for h in [
        JSON,
        "Content-Type: application/problem+json; charset=utf-8\r\n",
        "Content-Type: application/json\r\nContent-Encoding:  IdEnTiTy \r\n",
    ] {
        assert!(one(response(200, h, br#"{"mac_models":[]}"#), 65536)
            .await
            .is_ok());
    }
    for h in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(response(200, h, br#"{"mac_models":[]}"#), 65536).await.unwrap_err(), Error::InvalidResponse, "{h}");
    }
    for bytes in [
        &b"\xff"[..],
        &b"{} garbage"[..],
        &b"{\"mac_models\":[],\"ignored\":{\"x\":1,\"x\":2}}"[..],
        &b"{\"mac_models\":[],\"ignored\":[}"[..],
    ] {
        assert_eq!(body(bytes).await.unwrap_err(), Error::InvalidResponse);
    }
    let deep = format!(
        "{{\"mac_models\":[],\"ignored\":{}0{}}}",
        "[".repeat(150),
        "]".repeat(150)
    );
    assert_eq!(
        body(deep.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let mut bytes = br#"{"mac_models":[]}"#.to_vec();
    bytes.resize(65536, b' ');
    assert!(body(&bytes).await.is_ok());
    bytes.push(b' ');
    assert_eq!(body(&bytes).await.unwrap_err(), Error::ResponseTooLarge);
    bytes.resize(101, b' ');
    assert_eq!(
        one(response(200, JSON, &bytes), 100).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    bytes.pop();
    assert!(one(response(200, JSON, &bytes), 100).await.is_ok());
}

#[tokio::test]
async fn status_first_and_redirect() {
    let (target, target_url) = listener().await;
    let (origin, url) = listener().await;
    let task = tokio::spawn(async move {
        for status in [302, 401, 404] {
            let (mut s, _) = origin.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {target_url}/secret\r\nContent-Length: 999\r\n\r\n").as_bytes()).await.unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                drop(s);
            });
        }
        no_more(&origin).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(1), 65536).unwrap();
    for status in [302, 401, 404] {
        let e = timeout(Duration::from_millis(100), c.list_mac_models())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        let display = format!("{e:?} {e}");
        assert!(!display.contains(KEY));
        assert!(!display.contains(&url));
        assert!(!display.contains("secret"));
    }
    task.await.unwrap();
    no_more(&target).await;
}

#[tokio::test]
async fn body_deadline_and_observed_owned_task_cancellation() {
    for cancel in [false, true] {
        let (l, url) = listener().await;
        let (sent, seen) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n{").await.unwrap();
            sent.send(()).unwrap();
            let mut b = [0; 1];
            let closed = timeout(Duration::from_secs(2), s.read(&mut b))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            no_more(&l).await;
        });
        let c = DaytonaClient::build(
            config(&url, KEY),
            Duration::from_millis(if cancel { 1500 } else { 150 }),
            65536,
        )
        .unwrap();
        let call = tokio::spawn(async move { c.list_mac_models().await });
        seen.await.unwrap();
        if cancel {
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
        } else {
            let e = call.await.unwrap().unwrap_err();
            assert_eq!(e, Error::Timeout);
            assert!(!format!("{e:?} {e}").contains(KEY));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn compressed_and_chunked_body_limits() {
    use std::io::Write;
    let mut compressor = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    compressor.write_all(br#"{"mac_models":[]}"#).unwrap();
    let compressed = compressor.finish().unwrap();
    assert_eq!(
        one(
            response(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &compressed
            ),
            65536
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
    for (len, succeeds) in [(100, true), (101, false)] {
        let (l, url) = listener().await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            // Chunked framing determines actual body length despite a misleading length header.
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut bytes = br#"{"mac_models":[]}"#.to_vec();
            bytes.resize(len, b' ');
            let _ = s
                .write_all(format!("{:x}\r\n", bytes.len()).as_bytes())
                .await;
            let _ = s.write_all(&bytes).await;
            let _ = s.write_all(b"\r\n0\r\n\r\n").await;
        });
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 100).unwrap();
        let result = c.list_mac_models().await;
        if succeeds {
            assert!(result.unwrap().is_empty());
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn response_header_deadline_and_error_redaction() {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        let mut buf = [0; 1];
        let closed = timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
        no_more(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_millis(150), 65536).unwrap();
    let e = c.list_mac_models().await.unwrap_err();
    assert_eq!(e, Error::Timeout);
    for secret in [
        KEY,
        url.as_str(),
        "payload-secret",
        "id-secret",
        "name-secret",
    ] {
        assert!(!format!("{e:?} {e}").contains(secret));
    }
    task.await.unwrap();
    let e = body(br#"{"mac_models":[{"payload-secret":"id-secret"}]}"#)
        .await
        .unwrap_err();
    for secret in ["payload-secret", "id-secret", KEY] {
        assert!(!format!("{e:?} {e}").contains(secret));
    }
}

#[tokio::test]
async fn ignored_values_not_exempt_from_strict_parsing() {
    let m = item().to_string();
    let good = format!("{{\"mac_models\":[{m}],\"ignored\":{{\"cores\":-0,\"default_size\":{{\"memory_mib\":-0}}}}}}");
    assert!(body(good.as_bytes()).await.is_ok());
    let bad = format!("{{\"mac_models\":[{m}],\"ignored\":{{\"cores\":-0,\"cores\":0}}}}");
    assert_eq!(
        body(bad.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    // The active model envelope must not normalize reservation or nested ignored values.
    let input = br#"{"mac_models":[{"cores":-0,"default_size":{"cores":-0},"ignored":{"cores":-0}}],"reservations":[{"period_n":-0}]}"#;
    let generic = JsonParser::parse(input).unwrap();
    let mac = JsonParser::parse_mac(input, true).unwrap();
    assert_eq!(mac["mac_models"][0]["cores"].as_i64(), Some(0));
    assert_eq!(
        mac["mac_models"][0]["default_size"]["cores"].as_i64(),
        Some(0)
    );
    assert_eq!(
        mac["mac_models"][0]["ignored"],
        generic["mac_models"][0]["ignored"]
    );
    assert_eq!(mac["reservations"], generic["reservations"]);
    // Existing generic parser's handling is unaffected by the Mac transport.
    let before = JsonParser::parse(br#"{"cores":-0}"#).unwrap();
    body(good.as_bytes()).await.unwrap();
    assert_eq!(JsonParser::parse(br#"{"cores":-0}"#).unwrap(), before);
}

#[tokio::test]
async fn eof_delimited_body_cap_and_nested_duplicate() {
    for (len, expected) in [(65536, true), (65537, false)] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut bytes = br#"{"mac_models":[]}"#.to_vec();
            bytes.resize(len, b' ');
            let _ = s.write_all(&bytes).await;
        });
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 100000).unwrap();
        let r = c.list_mac_models().await;
        if expected {
            assert!(r.unwrap().is_empty());
        } else {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        }
        server.await.unwrap();
    }
    let mut m = item();
    m["default_size"]["ignored"] = json!("DUPLICATE_SENTINEL");
    let text = envelope(vec![m])
        .to_string()
        .replace("\"DUPLICATE_SENTINEL\"", "{\"x\":1,\"x\":2}");
    assert_eq!(
        body(text.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
}
