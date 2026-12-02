use super::*;
use crate::{DaytonaConfig, SandboxState};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-secret-key";
const WATCHDOG: Duration = Duration::from_secs(5);

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/private-prefix", listener.local_addr().unwrap());
    (listener, url)
}
fn client(url: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url.into()),
        },
        Duration::from_secs(3),
        65_536,
    )
    .unwrap()
}
async fn accept(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut bytes = [0; 2048];
        let n = timeout(WATCHDOG, stream.read(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        request.extend_from_slice(&bytes[..n]);
    }
    (stream, String::from_utf8(request).unwrap())
}
async fn reply(stream: &mut TcpStream, body: &str) {
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
    stream.write_all(wire.as_bytes()).await.unwrap();
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}
fn detail(id: &str, name: &str, status: &str) -> Value {
    json!({"id": id, "name": name, "status": status, "class": "small", "region_id": "r", "cpu": 1, "cores_max": 2, "memory_mib": 3, "disk_mib": 4, "port_map": []})
}
fn page(items: Vec<Value>, cursor: Option<&str>) -> String {
    json!({"sandboxes": items, "total": 0, "total_relation": "odd", "next_cursor": cursor})
        .to_string()
}
fn headers(request: &str, region: Option<&str>) {
    let lower = request.to_ascii_lowercase();
    for header in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.contains(&format!("\r\n{header}\r\n")));
    }
    match region {
        Some(value) => assert!(request.contains(&format!("x-daytona-region: {value}\r\n"))),
        None => assert!(!lower.contains("x-daytona-region:")),
    }
    assert!(request.ends_with("\r\n\r\n"));
    assert!(!lower.contains("content-length:"));
}

#[tokio::test]
async fn exact_wire_and_ordered_projection() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, req) = accept(&listener).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes/search?labels=%7B%22name%22%3A+%22+a%5C%22%5C%5C%5Cn%5Cu00e9%5Cud83d%5Cude00+%22%7D&limit=100 HTTP/1.1\r\n"));
        headers(&req, Some("us region"));
        reply(
            &mut stream,
            &page(
                vec![
                    detail("one", "different", "running"),
                    detail("gone", "x", "deleted"),
                    detail("two", "x", "future"),
                ],
                Some(" /+\"雪"),
            ),
        )
        .await;
        let (mut stream, req) = accept(&listener).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes/search?labels=%7B%22name%22%3A+%22+a%5C%22%5C%5C%5Cn%5Cu00e9%5Cud83d%5Cude00+%22%7D&limit=100&cursor=+%2F%2B%22%E9%9B%AA HTTP/1.1\r\n"));
        headers(&req, Some("us region"));
        reply(
            &mut stream,
            &page(vec![detail("one", "different", "running")], None),
        )
        .await;
        no_extra(&listener).await;
    });
    let c = client(&url);
    let result = timeout(
        WATCHDOG,
        c.find_sandboxes_by_name(" a\"\\\né😀 ", Some("us region")),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        result
            .expose_items()
            .iter()
            .map(|v| (&*v.id, &*v.name, v.state))
            .collect::<Vec<_>>(),
        [
            ("one", "different", SandboxState::Started),
            ("two", "x", SandboxState::Unknown),
            ("one", "different", SandboxState::Started)
        ]
    );
    assert_eq!(format!("{result:?}"), "SandboxNameMatches([REDACTED])");
    let debug = format!("{result:?} {c:?}");
    for secret in [KEY, &url, "one", "different", "us region", "雪"] {
        assert!(!debug.contains(secret));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn validation_precedes_io_and_region_selection() {
    let (listener, url) = listener().await;
    let c = client(&url);
    for name in ["", "\u{1c}\u{1f}", " ", &"x".repeat(4097)] {
        assert_eq!(
            c.find_sandboxes_by_name(name, Some(" invalid "))
                .await
                .err(),
            Some(Error::InvalidSandboxName)
        );
    }
    for region in [" invalid ", "\tno", "é", &"x".repeat(257)] {
        assert_eq!(
            c.find_sandboxes_by_name("ok", Some(region)).await.err(),
            Some(Error::InvalidRegion)
        );
    }
    no_extra(&listener).await;
    let server = tokio::spawn(async move {
        for region in [None, None, None, None, Some("internal space")] {
            let (mut stream, req) = accept(&listener).await;
            headers(&req, region);
            reply(&mut stream, &page(vec![], None)).await;
        }
        no_extra(&listener).await;
    });
    for region in [
        None,
        Some(""),
        Some("\u{2003}"),
        Some(" LoCaL "),
        Some("internal space"),
    ] {
        c.find_sandboxes_by_name(" name ", region).await.unwrap();
    }
    server.await.unwrap();
}

#[tokio::test]
async fn validates_dropped_items_and_cycles_end_without_extra_request() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        for body in [
            page(vec![detail("gone", "x", "deleted")], Some("a")),
            page(vec![detail("live", "x", "running")], Some("b")),
            page(vec![detail("last", "x", "future")], Some("a")),
        ] {
            let (mut s, _) = accept(&listener).await;
            reply(&mut s, &body).await;
        }
        let (mut s, _) = accept(&listener).await;
        reply(
            &mut s,
            &page(vec![detail("valid", "x", "running")], Some("next")),
        )
        .await;
        let (mut s, _) = accept(&listener).await;
        let mut bad = detail("deleted", "x", "deleted");
        bad.as_object_mut().unwrap().remove("class");
        reply(&mut s, &page(vec![bad], None)).await;
        no_extra(&listener).await;
    });
    let c = client(&url);
    let result = c.find_sandboxes_by_name("x", None).await.unwrap();
    assert_eq!(
        result
            .expose_items()
            .iter()
            .map(|v| v.id.as_str())
            .collect::<Vec<_>>(),
        ["live", "last"]
    );
    assert_eq!(
        c.find_sandboxes_by_name("x", None).await.err(),
        Some(Error::InvalidResponse)
    );
    server.await.unwrap();
}

#[tokio::test]
async fn envelope_numbers_status_and_caps() {
    let (listener, url) = listener().await;
    let mut cases = vec![
        ("[]".to_string(), Some(Error::InvalidResponse)),
        (
            "{\"sandboxes\":[],\"total\":-0,\"total_relation\":\"x\"}".to_string(),
            None,
        ),
        (
            "{\"sandboxes\":[],\"total\":1.0,\"total_relation\":\"x\"}".to_string(),
            Some(Error::InvalidResponse),
        ),
        (
            "{\"sandboxes\":[],\"total\":true,\"total_relation\":\"x\"}".to_string(),
            Some(Error::InvalidResponse),
        ),
        (
            "{\"sandboxes\":[],\"total\":0,\"total_relation\":\"x\",\"next_cursor\":1}".to_string(),
            Some(Error::InvalidResponse),
        ),
        (
            "{\"sandboxes\":[],\"total\":0,\"total\":0,\"total_relation\":\"x\"}".to_string(),
            Some(Error::InvalidResponse),
        ),
    ];
    cases.push((page(vec![detail("x", "x", "running"); 100], None), None));
    cases.push((
        page(vec![detail("x", "x", "running"); 101], None),
        Some(Error::ResponseTooLarge),
    ));
    let responses: Vec<_> = cases.iter().map(|(s, _)| s.clone()).collect();
    let server = tokio::spawn(async move {
        for body in responses {
            let (mut s, _) = accept(&listener).await;
            reply(&mut s, &body).await;
        }
        let (mut s, _) = accept(&listener).await;
        s.write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 1000\r\nContent-Type: text/plain\r\n\r\n").await.unwrap();
        let mut byte = [0];
        let r = timeout(WATCHDOG, s.read(&mut byte)).await.unwrap();
        assert!(matches!(r, Ok(0) | Err(_)));
        no_extra(&listener).await;
    });
    let c = client(&url);
    for (_, expected) in cases {
        assert_eq!(c.find_sandboxes_by_name("x", None).await.err(), expected);
    }
    assert_eq!(
        timeout(WATCHDOG, c.find_sandboxes_by_name("x", None))
            .await
            .unwrap()
            .err(),
        Some(Error::HttpStatus { status: 501 })
    );
    server.await.unwrap();
}

#[tokio::test]
async fn pending_request_deadline_closes_connection() {
    let (listener, url) = listener().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = accept(&listener).await;
        tx.send(()).unwrap();
        let mut byte = [0];
        let result = timeout(WATCHDOG, stream.read(&mut byte)).await.unwrap();
        assert!(matches!(result, Ok(0) | Err(_)));
        no_extra(&listener).await;
    });
    let c = client(&url);
    let task = tokio::spawn(async move {
        c.find_name_with_budget("x", None, Duration::from_millis(250), None)
            .await
            .err()
    });
    timeout(WATCHDOG, rx).await.unwrap().unwrap();
    assert_eq!(
        timeout(WATCHDOG, task).await.unwrap().unwrap(),
        Some(Error::Timeout)
    );
    server.await.unwrap();
}

#[tokio::test]
async fn sixteen_page_boundary_and_cycles() {
    let (listener, url) = listener().await;
    let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, mut release_rx) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        for run in 0..3 {
            for i in 0..16 {
                let (mut stream, _) = accept(&listener).await;
                let next = if i == 15 && run == 0 {
                    Some(String::new())
                } else if i == 15 && run == 2 {
                    Some("1".to_string())
                } else {
                    Some((i + 1).to_string())
                };
                let items = (0..100)
                    .map(|j| detail(&format!("page-{i}-item-{j}"), "different", "running"))
                    .collect();
                reply(&mut stream, &page(items, next.as_deref())).await;
            }
            timeout(WATCHDOG, release_rx.recv()).await.unwrap().unwrap();
            no_extra(&listener).await;
            done_tx.send(()).unwrap();
        }
    });
    let c = client(&url);
    let first = c.find_sandboxes_by_name("x", None).await.unwrap();
    let expected: Vec<String> = (0..16)
        .flat_map(|i| (0..100).map(move |j| format!("page-{i}-item-{j}")))
        .collect();
    assert_eq!(
        first
            .expose_items()
            .iter()
            .map(|v| v.id.clone())
            .collect::<Vec<_>>(),
        expected
    );
    release_tx.send(()).unwrap();
    timeout(WATCHDOG, done_rx.recv()).await.unwrap().unwrap();
    assert_eq!(
        c.find_sandboxes_by_name("x", None).await.err(),
        Some(Error::ResponseTooLarge)
    );
    release_tx.send(()).unwrap();
    timeout(WATCHDOG, done_rx.recv()).await.unwrap().unwrap();
    let cycle = c.find_sandboxes_by_name("x", None).await.unwrap();
    assert_eq!(
        cycle
            .expose_items()
            .iter()
            .map(|v| v.id.clone())
            .collect::<Vec<_>>(),
        expected
    );
    release_tx.send(()).unwrap();
    timeout(WATCHDOG, done_rx.recv()).await.unwrap().unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn expiration_during_projection_and_between_pages_discards_result() {
    for point in [SearchPoint::Projection, SearchPoint::Page] {
        let (listener, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = accept(&listener).await;
            reply(
                &mut stream,
                &page(vec![detail("secret", "x", "running")], Some("next")),
            )
            .await;
            no_extra(&listener).await;
        });
        let c = client(&url);
        let observer = move |actual| {
            if std::mem::discriminant(&actual) == std::mem::discriminant(&point) {
                std::thread::sleep(Duration::from_millis(150));
            }
        };
        assert_eq!(
            c.find_name_with_budget("x", None, Duration::from_millis(100), Some(&observer))
                .await
                .err(),
            Some(Error::Timeout)
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn selector_and_name_exact_boundaries() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, req) = accept(&listener).await;
        let name = "n".repeat(4096);
        let region = "r".repeat(256);
        assert!(req.starts_with(&format!("GET /private-prefix/sandboxes/search?labels=%7B%22name%22%3A+%22{name}%22%7D&limit=100 ")));
        headers(&req, Some(&region));
        reply(&mut s, &page(vec![], Some("next"))).await;
        let (mut s, req) = accept(&listener).await;
        headers(&req, Some(&region));
        assert!(req.contains("&cursor=next "));
        reply(&mut s, &page(vec![], None)).await;
        no_extra(&listener).await;
    });
    client(&url)
        .find_sandboxes_by_name(&"n".repeat(4096), Some(&"r".repeat(256)))
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn envelope_validation_matrix_and_numeric_isolation() {
    let valid = r#"{"sandboxes":[],"total":0,"total_relation":""}"#;
    let cases: Vec<(String, bool)> = vec![
        ("null".into(), false),
        (r#"{"total":0,"total_relation":"x"}"#.into(), false),
        (r#"{"sandboxes":{},"total":0,"total_relation":"x"}"#.into(), false),
        (r#"{"items":[],"total":0,"total_relation":"x"}"#.into(), false),
        (r#"{"sandboxes":[],"total_relation":"x"}"#.into(), false),
        (r#"{"sandboxes":[],"total":null,"total_relation":"x"}"#.into(), false),
        (r#"{"sandboxes":[],"total":-1,"total_relation":"x"}"#.into(), false),
        (r#"{"sandboxes":[],"total":9223372036854775808,"total_relation":"x"}"#.into(), false),
        (r#"{"sandboxes":[],"total":1e0,"total_relation":"x"}"#.into(), false),
        (r#"{"sandboxes":[],"total":"0","total_relation":"x"}"#.into(), false),
        (r#"{"sandboxes":[],"total":0}"#.into(), false),
        (r#"{"sandboxes":[],"total":0,"total_relation":null}"#.into(), false),
        (r#"{"sandboxes":[],"total":0,"total_relation":1}"#.into(), false),
        (r#"{"sandboxes":[],"total":9223372036854775807,"total_relation":"strange","extra":true}"#.into(), true),
        (r#"{"sandboxes":[],"total":-0,"total_relation":"x","nextCursor":"ignored","extra":{"total":-0}}"#.into(), true),
        (format!("{valid} trailing"), false),
        ("{bad".into(), false),
        (page(vec![{ let mut d = detail("x", "x", "running"); d["memory_mib"] = json!(0.0); d }], None), false),
    ];
    let replies: Vec<_> = cases.iter().map(|(body, _)| body.clone()).collect();
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        for body in replies {
            let (mut s, _) = accept(&listener).await;
            reply(&mut s, &body).await;
        }
        no_extra(&listener).await;
    });
    let c = client(&url);
    for (body, ok) in cases {
        let result = c.find_sandboxes_by_name("x", None).await;
        assert_eq!(result.is_ok(), ok, "body: {body}");
        if !ok {
            assert_eq!(result.err(), Some(Error::InvalidResponse));
        }
    }
    server.await.unwrap();
}

#[tokio::test]
async fn cursor_length_and_immediate_cycle() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = accept(&listener).await;
        reply(
            &mut s,
            &page(
                vec![detail("first", "different", "deleting")],
                Some(&"é".repeat(2048)),
            ),
        )
        .await;
        let (mut s, req) = accept(&listener).await;
        assert!(req.contains(&format!("&cursor={} ", "%C3%A9".repeat(2048))));
        reply(
            &mut s,
            &page(
                vec![detail("one", "different", "running")],
                Some(&"é".repeat(2048)),
            ),
        )
        .await;
        let (mut s, _) = accept(&listener).await;
        reply(
            &mut s,
            &page(vec![], Some(&format!("{}x", "é".repeat(2048)))),
        )
        .await;
        no_extra(&listener).await;
    });
    let c = client(&url);
    let found = c.find_sandboxes_by_name("x", None).await.unwrap();
    assert_eq!(
        found
            .expose_items()
            .iter()
            .map(|x| x.id.as_str())
            .collect::<Vec<_>>(),
        ["one"]
    );
    assert_eq!(
        c.find_sandboxes_by_name("x", None).await.err(),
        Some(Error::ResponseTooLarge)
    );
    server.await.unwrap();
}

async fn raw_reply(stream: &mut TcpStream, headers: &str, body: &[u8]) {
    stream
        .write_all(format!("HTTP/1.1 200 OK\r\n{headers}\r\n").as_bytes())
        .await
        .unwrap();
    let _ = stream.write_all(body).await;
}

#[tokio::test]
async fn media_encoding_and_actual_chunked_limits() {
    let valid = page(vec![], None);
    let mut compressor = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut compressor, valid.as_bytes()).unwrap();
    let compressed = compressor.finish().unwrap();
    let compressed_header = format!(
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n",
        compressed.len()
    );
    let mut cases: Vec<(String, Vec<u8>, Option<Error>)> = vec![
        (compressed_header, compressed, Some(Error::InvalidResponse)),
        ("Content-Length: 2\r\n".into(), b"{}".to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json\r\nContent-Type: application/json\r\nContent-Length: 2\r\n".into(), b"{}".to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json; charset=\"\r\nContent-Length: 2\r\n".into(), b"{}".to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n".into(), vec![0x1f, 0x8b, 8, 0], Some(Error::InvalidResponse)),
        ("Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n".into(), b"{}".to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json\r\nContent-Length: 1\r\n".into(), vec![0xff], Some(Error::InvalidResponse)),
    ];
    for size in [65_536, 65_537] {
        let mut body = valid.as_bytes().to_vec();
        body.resize(size, b' ');
        let chunks = body.chunks(8192).fold(Vec::new(), |mut acc, chunk| {
            acc.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            acc.extend_from_slice(chunk);
            acc.extend_from_slice(b"\r\n");
            acc
        });
        let mut chunks = chunks;
        chunks.extend_from_slice(b"0\r\n\r\n");
        cases.push((
            "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n".into(),
            chunks,
            (size > 65_536).then_some(Error::ResponseTooLarge),
        ));
    }
    let replies: Vec<_> = cases
        .iter()
        .map(|(h, b, _)| (h.clone(), b.clone()))
        .collect();
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        for (h, b) in replies {
            let (mut s, _) = accept(&listener).await;
            raw_reply(&mut s, &h, &b).await;
        }
        no_extra(&listener).await;
    });
    let c = client(&url);
    for (_, _, expected) in cases {
        assert_eq!(c.find_sandboxes_by_name("x", None).await.err(), expected);
    }
    server.await.unwrap();
}

#[tokio::test]
async fn list_cache_is_independent_of_name_search_and_other_clients() {
    use crate::ListSandboxesOptions;
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, req) = accept(&listener).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes/search HTTP/1.1"));
        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let (mut s, req) = accept(&listener).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes HTTP/1.1"));
        reply(&mut s, &page(vec![], None)).await;
        for status in [501, 200] {
            let (mut s, req) = accept(&listener).await;
            assert!(req.starts_with("GET /private-prefix/sandboxes/search?labels="));
            if status == 501 {
                s.write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            } else {
                reply(&mut s, &page(vec![], None)).await;
            }
        }
        let (mut s, req) = accept(&listener).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes HTTP/1.1"));
        reply(&mut s, &page(vec![], None)).await;
        let (mut s, req) = accept(&listener).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes/search HTTP/1.1"));
        reply(&mut s, &page(vec![], None)).await;
        no_extra(&listener).await;
    });
    let c = client(&url);
    c.list_sandboxes(ListSandboxesOptions::default())
        .await
        .unwrap();
    assert_eq!(
        c.find_sandboxes_by_name("x", None).await.err(),
        Some(Error::HttpStatus { status: 501 })
    );
    c.find_sandboxes_by_name("x", None).await.unwrap();
    c.clone()
        .list_sandboxes(ListSandboxesOptions::default())
        .await
        .unwrap();
    client(&url)
        .list_sandboxes(ListSandboxesOptions::default())
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn held_body_timeout_and_cancellation_close_real_connection() {
    for cancel in [false, true] {
        let (listener, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = accept(&listener).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n").await.unwrap();
            tx.send(()).unwrap();
            let mut byte = [0];
            assert!(matches!(
                timeout(WATCHDOG, s.read(&mut byte)).await.unwrap(),
                Ok(0) | Err(_)
            ));
            no_extra(&listener).await;
        });
        let c = client(&url);
        let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
            *slot.borrow_mut() = Some(chunk_tx);
        });
        let task = tokio::spawn(async move {
            c.find_name_with_budget("x", None, Duration::from_secs(2), None)
                .await
        });
        timeout(WATCHDOG, rx).await.unwrap().unwrap();
        timeout(WATCHDOG, chunk_rx).await.unwrap().unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert_eq!(
                timeout(WATCHDOG, task).await.unwrap().unwrap().err(),
                Some(Error::Timeout)
            );
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn per_request_timeout_statuses_and_error_redaction() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        for status in [404, 501, 302, 401, 403] {
            let (mut s, _) = accept(&listener).await;
            s.write_all(format!("HTTP/1.1 {status} Error\r\nLocation: http://127.0.0.1:1/redirect-secret\r\nContent-Type: text/plain\r\nContent-Length: 999\r\n\r\nbody-secret").as_bytes()).await.unwrap();
            let mut b = [0];
            assert!(matches!(
                timeout(WATCHDOG, s.read(&mut b)).await.unwrap(),
                Ok(0) | Err(_)
            ));
        }
        let (mut s, _) = accept(&listener).await;
        let mut b = [0];
        assert!(matches!(
            timeout(WATCHDOG, s.read(&mut b)).await.unwrap(),
            Ok(0) | Err(_)
        ));
        no_extra(&listener).await;
    });
    let c = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url.clone()),
        },
        Duration::from_millis(500),
        65_536,
    )
    .unwrap();
    for status in [404, 501, 302, 401, 403] {
        let err = c
            .find_sandboxes_by_name("private-name", Some("private-region"))
            .await
            .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        for output in [format!("{err:?}"), format!("{err}")] {
            for secret in [
                KEY,
                &url,
                "private-name",
                "private-region",
                "body-secret",
                "redirect-secret",
            ] {
                assert!(!output.contains(secret));
            }
        }
    }
    assert_eq!(
        c.find_sandboxes_by_name("x", None).await.err(),
        Some(Error::Timeout)
    );
    server.await.unwrap();
}

#[tokio::test]
async fn small_cap_and_chunked_overrides_misleading_length() {
    let body = page(vec![], None);
    let (listener, url) = listener().await;
    let payload = body.clone();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = accept(&listener).await;
            let chunked = format!("{:x}\r\n{}\r\n0\r\n\r\n", payload.len(), payload);
            raw_reply(&mut s, "Content-Type: application/json\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n", chunked.as_bytes()).await;
        }
        no_extra(&listener).await;
    });
    let c = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url.clone()),
        },
        Duration::from_secs(3),
        body.len(),
    )
    .unwrap();
    c.find_sandboxes_by_name("x", None).await.unwrap();
    let c = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url),
        },
        Duration::from_secs(3),
        body.len() - 1,
    )
    .unwrap();
    assert_eq!(
        c.find_sandboxes_by_name("x", None).await.err(),
        Some(Error::ResponseTooLarge)
    );
    server.await.unwrap();
}

#[tokio::test]
async fn projection_expiry_overrides_ready_invalid_response_and_success() {
    for invalid in [false, true] {
        let (listener, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = accept(&listener).await;
            let mut items = vec![detail("first-secret", "x", "running")];
            if invalid {
                let mut bad = detail("second", "x", "deleted");
                bad.as_object_mut().unwrap().remove("class");
                items.push(bad);
            }
            reply(&mut s, &page(items, None)).await;
            no_extra(&listener).await;
        });
        let observer = |point| {
            if matches!(point, SearchPoint::Projection) {
                std::thread::sleep(Duration::from_millis(180));
            }
        };
        assert_eq!(
            client(&url)
                .find_name_with_budget("x", None, Duration::from_millis(100), Some(&observer))
                .await
                .err(),
            Some(Error::Timeout)
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn actual_detail_negative_zero_keeps_existing_numeric_mode() {
    let mut body = page(vec![detail("id", "name", "running")], None);
    body = body.replace("\"memory_mib\":3", "\"memory_mib\":-0");
    body = body.replace("\"cpu\":1", "\"cpu\":-0");
    let native: Value = serde_json::from_str("-0").unwrap();
    let expected = native.as_i64().is_some();
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = accept(&listener).await;
        reply(&mut s, &body).await;
        no_extra(&listener).await;
    });
    let result = client(&url).find_sandboxes_by_name("x", None).await;
    assert_eq!(result.is_ok(), expected);
    if !expected {
        assert_eq!(result.err(), Some(Error::InvalidResponse));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn connection_reset_is_sanitized_transport_error() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (s, _) = accept(&listener).await;
        drop(s);
        no_extra(&listener).await;
    });
    let error = client(&url)
        .find_sandboxes_by_name("private-name", Some("private-region"))
        .await
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    for formatted in [format!("{error}"), format!("{error:?}")] {
        for secret in [KEY, &url, "private-name", "private-region"] {
            assert!(!formatted.contains(secret));
        }
    }
    server.await.unwrap();
}

#[tokio::test]
async fn empty_cursor_ends_an_ordinary_page() {
    let (listener, url) = listener().await;
    let (done, completed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = accept(&listener).await;
        reply(
            &mut stream,
            &page(vec![detail("first", "x", "running")], Some("")),
        )
        .await;
        timeout(WATCHDOG, completed).await.unwrap().unwrap();
        no_extra(&listener).await;
    });
    let result = client(&url)
        .find_sandboxes_by_name("x", None)
        .await
        .unwrap();
    assert_eq!(
        result
            .expose_items()
            .iter()
            .map(|v| v.id.as_str())
            .collect::<Vec<_>>(),
        ["first"]
    );
    done.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn public_cancellation_during_request_and_observed_body() {
    for body in [false, true] {
        let (listener, url) = listener().await;
        let (seen, observed) = tokio::sync::oneshot::channel();
        let (done, completed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = accept(&listener).await;
            if body {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n").await.unwrap();
            }
            seen.send(()).unwrap();
            let mut byte = [0];
            assert!(matches!(
                timeout(WATCHDOG, stream.read(&mut byte)).await.unwrap(),
                Ok(0) | Err(_)
            ));
            timeout(WATCHDOG, completed).await.unwrap().unwrap();
            no_extra(&listener).await;
        });
        let c = client(&url);
        let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
        if body {
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| *slot.borrow_mut() = Some(chunk_tx));
        }
        let task = tokio::spawn(async move { c.find_sandboxes_by_name("x", None).await });
        timeout(WATCHDOG, observed).await.unwrap().unwrap();
        if body {
            timeout(WATCHDOG, chunk_rx).await.unwrap().unwrap();
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        done.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn distinct_clients_and_clones_keep_search_routing_and_credentials() {
    let (l1, url1) = listener().await;
    let (l2, url2) = listener().await;
    let mut servers = Vec::new();
    let mut releases = Vec::new();
    for (listener, key, tag) in [(l1, "first-key", "first"), (l2, "second-key", "second")] {
        let (done, completed) = tokio::sync::oneshot::channel();
        releases.push(done);
        servers.push(tokio::spawn(async move {
            for _ in 0..4 {
                let (mut stream, request) = accept(&listener).await;
                assert!(request.starts_with("GET /private-prefix/sandboxes/search?labels="));
                assert!(request
                    .to_ascii_lowercase()
                    .contains(&format!("\r\nauthorization: bearer {key}\r\n")));
                let cursor = request.contains("&cursor=next");
                reply(
                    &mut stream,
                    &page(
                        vec![detail(
                            if cursor { "second-page" } else { tag },
                            "x",
                            "running",
                        )],
                        if cursor { None } else { Some("next") },
                    ),
                )
                .await;
            }
            timeout(WATCHDOG, completed).await.unwrap().unwrap();
            no_extra(&listener).await;
        }));
    }
    let build = |url: &str, key: &str| {
        DaytonaClient::build(
            DaytonaConfig {
                api_key: Some(key.into()),
                api_url: Some(url.into()),
            },
            Duration::from_secs(10),
            65_536,
        )
        .unwrap()
    };
    let c1 = build(&url1, "first-key");
    let c2 = build(&url2, "second-key");
    let clone1 = c1.clone();
    let clone2 = c2.clone();
    let (a, b, c, d) = tokio::join!(
        c1.find_sandboxes_by_name("x", None),
        c2.find_sandboxes_by_name("x", None),
        clone1.find_sandboxes_by_name("x", None),
        clone2.find_sandboxes_by_name("x", None)
    );
    for (result, first) in [(a, "first"), (b, "second"), (c, "first"), (d, "second")] {
        let matches = result.unwrap();
        assert_eq!(
            matches
                .expose_items()
                .iter()
                .map(|v| v.id.as_str())
                .collect::<Vec<_>>(),
            [first, "second-page"]
        );
    }
    for done in releases {
        done.send(()).unwrap();
    }
    for server in servers {
        server.await.unwrap();
    }
}
