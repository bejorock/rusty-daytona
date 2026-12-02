use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-budget-key";
const MEDIA: &str = "Content-Type: application/json\r\n";
const BASELINE: &str =
    r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null}"#;
const PREFIX: &str =
    r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null,"#;

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(data).unwrap()
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
async fn run(wire: Vec<u8>, cap: usize) -> Result<ProjectBudget, Error> {
    let (l, url) = listener().await;
    let (done, observed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("GET /prefix/usage/budget HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        observed.await.unwrap();
        assert!(timeout(Duration::from_millis(40), l.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::build(
        config(&format!("{url}/prefix"), KEY),
        Duration::from_secs(5),
        cap,
    )
    .unwrap();
    let result = c.get_project_budget().await;
    done.send(()).unwrap();
    server.await.unwrap();
    result
}
async fn body(raw: &[u8]) -> Result<ProjectBudget, Error> {
    run(response(200, MEDIA, raw), 100_000).await
}
fn full() -> Value {
    json!({"period_start_date":"2024-02-29", "monthly_limit_cents":-13, "spent_cents":42,
        "created_at":"2024-02-29t23:59:59.123+23:59", "updated_at":"2020-01-02T03:04:05z",
        "evaluated_at":"2022-03-04T05:06:07.12Z", "exceeded_at":"2000-02-29T00:00:00-10:30",
        "stop_at":"0001-01-01T00:00:00Z"})
}
fn assert_empty(b: &ProjectBudget) {
    assert_eq!(b.expose_period_start_date(), None);
    assert_eq!(b.monthly_limit_cents(), None);
    assert_eq!(b.spent_cents(), None);
    assert_eq!(b.expose_created_at(), None);
    assert_eq!(b.expose_updated_at(), None);
    assert_eq!(b.expose_evaluated_at(), None);
    assert_eq!(b.expose_exceeded_at(), None);
    assert_eq!(b.expose_stop_at(), None);
}
fn values(b: &ProjectBudget) -> Vec<Option<String>> {
    vec![
        b.expose_period_start_date().map(str::to_owned),
        b.monthly_limit_cents().map(|x| x.to_string()),
        b.spent_cents().map(|x| x.to_string()),
        b.expose_created_at().map(str::to_owned),
        b.expose_updated_at().map(str::to_owned),
        b.expose_evaluated_at().map(str::to_owned),
        b.expose_exceeded_at().map(str::to_owned),
        b.expose_stop_at().map(str::to_owned),
    ]
}
const FIELDS: [&str; 8] = [
    "period_start_date",
    "monthly_limit_cents",
    "spent_cents",
    "created_at",
    "updated_at",
    "evaluated_at",
    "exceeded_at",
    "stop_at",
];

#[tokio::test]
async fn request_headers_isolation_and_no_followup() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix"), KEY)).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/different"), "synthetic-other-key")).unwrap();
    async fn serve(l: TcpListener) -> String {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&response(200, MEDIA, BASELINE.as_bytes()))
            .await
            .unwrap();
        assert!(timeout(Duration::from_millis(150), l.accept())
            .await
            .is_err());
        req
    }
    let s1 = tokio::spawn(serve(l1));
    let s2 = tokio::spawn(serve(l2));
    c1.get_project_budget().await.unwrap();
    c2.get_project_budget().await.unwrap();
    for (req, path, key, other) in [
        (
            s1.await.unwrap(),
            "/prefix/usage/budget",
            KEY,
            "synthetic-other-key",
        ),
        (
            s2.await.unwrap(),
            "/different/usage/budget",
            "synthetic-other-key",
            KEY,
        ),
    ] {
        assert!(req.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        let lower = req.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {key}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{header}\r\n")));
        }
        assert!(!lower.contains(other));
        assert!(req.ends_with("\r\n\r\n"));
        assert!(!lower.contains("transfer-encoding:"));
        for line in lower.lines() {
            if let Some(n) = line.strip_prefix("content-length:") {
                assert_eq!(n.trim(), "0");
            }
        }
    }
}

#[tokio::test]
async fn projection_presence_debug_and_unknowns() {
    for raw in [b"{}".as_slice(), br#"{"budget":{}}"#] {
        assert!(matches!(body(raw).await, Err(Error::InvalidResponse)));
    }
    let empty = body(BASELINE.as_bytes()).await.unwrap();
    assert_empty(&empty);
    let nulls = format!(
        "{{{}}}",
        FIELDS
            .iter()
            .map(|f| format!("\"{f}\":null"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_empty(&body(nulls.as_bytes()).await.unwrap());
    let b = body(full().to_string().as_bytes()).await.unwrap();
    assert_eq!(
        values(&b),
        vec![
            Some("2024-02-29".into()),
            Some("-13".into()),
            Some("42".into()),
            Some("2024-02-29t23:59:59.123+23:59".into()),
            Some("2020-01-02T03:04:05z".into()),
            Some("2022-03-04T05:06:07.12Z".into()),
            Some("2000-02-29T00:00:00-10:30".into()),
            Some("0001-01-01T00:00:00Z".into())
        ]
    );
    assert_eq!(format!("{empty:?}"), format!("{b:?}"));
    for (i, field) in FIELDS.iter().enumerate() {
        for null in [false, true] {
            let mut item = full();
            let map = item.as_object_mut().unwrap();
            if null {
                map.insert((*field).into(), Value::Null);
            } else {
                map.remove(*field);
            }
            let result = body(item.to_string().as_bytes()).await;
            if !null
                && [
                    "created_at",
                    "updated_at",
                    "monthly_limit_cents",
                    "period_start_date",
                ]
                .contains(field)
            {
                assert!(matches!(result, Err(Error::InvalidResponse)), "{field}");
                continue;
            }
            let result = result.unwrap();
            let mut expected = values(&b);
            expected[i] = None;
            assert_eq!(values(&result), expected);
            assert_eq!(format!("{result:?}"), format!("{empty:?}"));
        }
    }
    let mut item = full();
    item["budget"] = json!({"sentinel-budget": [1, 2, 3]});
    item["unknown"] = json!({"sentinel-unknown":[{"spent_cents":1.5,"monthly_limit_cents":-0.0}]});
    let result = body(item.to_string().as_bytes()).await.unwrap();
    assert_eq!(values(&result), values(&b));
    assert!(!format!("{result:?}").contains("sentinel"));
}

#[tokio::test]
async fn lexical_integer_matrix() {
    for field in ["monthly_limit_cents", "spent_cents"] {
        for (token, expected) in [
            ("-9223372036854775808", Some(i64::MIN)),
            ("9223372036854775807", Some(i64::MAX)),
            ("-23", Some(-23)),
            ("17", Some(17)),
            ("0", Some(0)),
            ("-0", Some(0)),
            ("9223372036854775808", None),
            ("-9223372036854775809", None),
            ("1.0", None),
            ("1e0", None),
            ("-0.0", None),
            ("-0e0", None),
            ("\"1\"", None),
            ("true", None),
            ("[]", None),
            ("{}", None),
        ] {
            let mut item = full().as_object().unwrap().clone();
            item.remove(field);
            let mut raw = serde_json::to_string(&item).unwrap();
            raw.pop();
            raw.push_str(&format!(",\"{field}\":{token}}}"));
            let result = body(raw.as_bytes()).await;
            match expected {
                Some(v) => {
                    let b = result.unwrap();
                    assert_eq!(
                        if field == "spent_cents" {
                            b.spent_cents()
                        } else {
                            b.monthly_limit_cents()
                        },
                        Some(v),
                        "{field} {token}"
                    );
                }
                None => assert!(
                    matches!(result, Err(Error::InvalidResponse)),
                    "{field} {token}"
                ),
            }
        }
    }
}

#[tokio::test]
async fn dates_and_timestamps() {
    for (date, valid) in [
        ("2000-02-29", true),
        ("1900-02-29", false),
        ("2024-02-29", true),
        ("2023-02-29", false),
        ("0001-01-01", true),
        ("9999-12-31", true),
        ("0000-01-01", false),
        ("2024-13-01", false),
        ("2024-00-01", false),
        ("2024-01-00", false),
        ("2024-04-31", false),
        ("2024-1-01", false),
        ("2024/01/01", false),
        ("２０２４-01-01", false),
    ] {
        let mut item = full();
        item["period_start_date"] = json!(date);
        let result = body(item.to_string().as_bytes()).await;
        if valid {
            assert_eq!(result.unwrap().expose_period_start_date(), Some(date));
        } else {
            assert!(matches!(result, Err(Error::InvalidResponse)), "{date}");
        }
    }
    let mut item = full();
    item["period_start_date"] = json!(1700000000);
    assert!(matches!(
        body(item.to_string().as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    for field in &FIELDS[3..] {
        for bad in [
            json!(123),
            json!(false),
            json!([]),
            json!({}),
            json!("2023-02-29T00:00:00Z"),
            json!("2024-01-01T24:00:00Z"),
            json!("2024-01-01T00:00:00"),
            json!("2024-01-01T00:00:00.Z"),
            json!("2024-01-01T00:00:00+24:00"),
        ] {
            let mut item = full();
            item[*field] = bad;
            assert!(
                matches!(
                    body(item.to_string().as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "{field}"
            );
        }
        for good in ["2024-02-29t23:59:59.123+23:59", "0001-01-01T00:00:00z"] {
            let mut item = full();
            item[*field] = json!(good);
            assert!(body(item.to_string().as_bytes()).await.is_ok());
        }
    }
}

#[tokio::test]
async fn strict_json_root_and_error_redaction() {
    for raw in [b"[]".as_slice(), b"null", b"123", b"\"x\""] {
        let e = body(raw).await.unwrap_err();
        assert_eq!(e, Error::InvalidResponse);
        let text = format!("{e:?} {e}");
        for secret in [KEY, "127.0.0.1", "spent_cents", "unknown"] {
            assert!(!text.contains(secret));
        }
    }
    for suffix in [
        b"\"spent_cents\":1,\"spent_cents\":2}".as_slice(),
        b"\"unknown\":{\"x\":1,\"x\":2}}",
        b"\"budget\":{\"x\":1,\"x\":2}}",
        b"\"unknown\":[1,]}",
        b"\"unknown\":\"\xff\"}",
        b"\"unknown\":1} trailing",
    ] {
        let mut raw = PREFIX.as_bytes().to_vec();
        raw.extend_from_slice(suffix);
        assert!(matches!(body(&raw).await, Err(Error::InvalidResponse)));
    }
    let nested = format!(
        "{PREFIX}\"unknown\":{}0{}}}",
        "[".repeat(200),
        "]".repeat(200)
    );
    assert!(matches!(
        body(nested.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    let huge = format!("{PREFIX}\"unknown\":1e9999}}");
    assert!(matches!(
        body(huge.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn media_encodings_status_and_bounded_streaming() {
    for headers in [
        MEDIA,
        "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: IdEnTiTy\r\n",
    ] {
        assert!(run(response(200, headers, BASELINE.as_bytes()), 65536)
            .await
            .is_ok());
    }
    for headers in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert!(matches!(run(response(200,headers,BASELINE.as_bytes()),65536).await,Err(Error::InvalidResponse)));
    }
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(BASELINE.as_bytes()).unwrap();
    assert!(matches!(
        run(
            response(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &gzip.finish().unwrap()
            ),
            65536
        )
        .await,
        Err(Error::InvalidResponse)
    ));
    for status in [403, 502] {
        assert_eq!(
            run(
                response(status, "Content-Type: text/plain\r\n", b"sensitive"),
                65536
            )
            .await
            .unwrap_err(),
            Error::HttpStatus { status }
        );
    }
    for (size, cap, ok) in [
        (65536, 100000, true),
        (65537, 100000, false),
        (1024, 1024, true),
        (1025, 1024, false),
    ] {
        let prefix = format!("{PREFIX}\"ignored\":\"");
        let suffix = "\"}";
        let payload = format!(
            "{prefix}{}{suffix}",
            "x".repeat(size - prefix.len() - suffix.len())
        );
        let result = run(response(200, MEDIA, payload.as_bytes()), cap).await;
        if ok {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
}

#[tokio::test]
async fn status_precedes_stalled_body_and_redirect_is_not_followed() {
    let (dest, du) = listener().await;
    let (source, su) = listener().await;
    let (release, waiting) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = source.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {du}/trap\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n").as_bytes()).await.unwrap();
        waiting.await.unwrap();
        assert!(timeout(Duration::from_millis(150), dest.accept())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(150), source.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::build(config(&su, KEY), Duration::from_secs(5), 65536).unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), c.get_project_budget())
            .await
            .unwrap()
            .unwrap_err(),
        Error::HttpStatus { status: 302 }
    );
    release.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn timeouts_transport_and_observed_cancellation() {
    let (closed, url) = listener().await;
    drop(closed);
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    assert!(matches!(
        c.get_project_budget().await,
        Err(Error::Transport)
    ));
    for body_phase in [false, true] {
        let (l, url) = listener().await;
        let (arrived, seen) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if body_phase {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            arrived.send(()).unwrap();
            released.await.unwrap();
            let mut b = [0];
            let r = timeout(Duration::from_secs(20), s.read(&mut b))
                .await
                .unwrap();
            assert!(
                matches!(r, Ok(0))
                    || matches!(r, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            assert!(timeout(Duration::from_millis(100), l.accept())
                .await
                .is_err());
        });
        let chunk = if body_phase {
            let (tx, rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|observer| assert!(observer.borrow_mut().replace(tx).is_none()));
            Some(rx)
        } else {
            None
        };
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(300), 65536).unwrap();
        let mut call = tokio::spawn(async move { c.get_project_budget().await });
        tokio::select! {
            result = &mut call => panic!("completed before server observation: {result:?}"),
            result = timeout(Duration::from_secs(20), seen) => result.unwrap().unwrap(),
        }
        if let Some(chunk) = chunk {
            tokio::select! {
                result = &mut call => panic!("completed before chunk observation: {result:?}"),
                result = timeout(Duration::from_secs(20), chunk) => result.unwrap().unwrap(),
            }
        }
        assert!(!call.is_finished());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(301)).await;
        assert!(matches!(call.await.unwrap(), Err(Error::Timeout)));
        tokio::time::resume();
        release.send(()).unwrap();
        server.await.unwrap();
    }
    let (l, url) = listener().await;
    let (arrived, observed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        arrived.send(()).unwrap();
        let mut b = [0];
        let r = timeout(Duration::from_secs(10), s.read(&mut b))
            .await
            .unwrap();
        assert!(matches!(r, Ok(0) | Err(_)));
        assert!(timeout(Duration::from_millis(150), l.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(10), 65536).unwrap();
    let task = tokio::spawn(async move { c.get_project_budget().await });
    timeout(Duration::from_secs(5), observed)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}

#[tokio::test]
async fn chunked_limits_count_actual_bytes() {
    for (size, cap, declared, ok) in [
        (65_536, 100_000, None, true),
        (65_537, 100_000, Some(1_000_000), false),
        (1_025, 1_024, None, false),
    ] {
        let (l, url) = listener().await;
        let (done, observe) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = l.accept().await.unwrap();
            request(&mut stream).await;
            let length = declared
                .map(|n| format!("Content-Length: {n}\r\n"))
                .unwrap_or_default();
            stream.write_all(format!("HTTP/1.1 200 OK\r\n{MEDIA}Transfer-Encoding: chunked\r\n{length}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
            let start = format!("{PREFIX}\"padding\":\"");
            let end = "\"}";
            let payload = format!("{start}{}{end}", "x".repeat(size - start.len() - end.len()));
            for chunk in payload.as_bytes().chunks(1024) {
                if stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if stream.write_all(chunk).await.is_err() {
                    break;
                }
                if stream.write_all(b"\r\n").await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            observe.await.unwrap();
            assert!(timeout(Duration::from_millis(100), l.accept())
                .await
                .is_err());
        });
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(5), cap).unwrap();
        let result = c.get_project_budget().await;
        if ok {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        done.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn malformed_sensitive_response_errors_are_redacted() {
    let payload = format!("{PREFIX}\"spent_cents\":\"payload-sentinel-{KEY}\"}}");
    let e = body(payload.as_bytes()).await.unwrap_err();
    assert_eq!(e, Error::InvalidResponse);
    let display = format!("{e} {e:?}");
    for forbidden in [KEY, "payload-sentinel", "spent_cents", "127.0.0.1"] {
        assert!(!display.contains(forbidden));
    }
}

#[tokio::test]
async fn budget_numeric_mode_does_not_change_unknown_or_shared_modes() {
    let raw =
        br#"{"created_at":null,"updated_at":null,"period_start_date":null,"monthly_limit_cents":-0,"unknown":{"monthly_limit_cents":-0,"spent_cents":1.0}}"#;
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(&response(200, MEDIA, raw)).await.unwrap();
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let budget_value = c
        .read_project_budget_json(format!("{url}/usage/budget"))
        .await
        .unwrap();
    let ordinary = JsonParser::parse(raw).unwrap();
    assert_eq!(budget_value["monthly_limit_cents"].as_i64(), Some(0));
    assert_eq!(budget_value["unknown"], ordinary["unknown"]);
    assert_eq!(ordinary, JsonParser::parse(raw).unwrap());
    server.await.unwrap();
}
