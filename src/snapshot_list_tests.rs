use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "snapshot-secret-key";
const EMPTY: &[u8] = br#"{"snapshots":[]}"#;

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item(id: &str) -> Value {
    json!({"id":id,"name":"secret-name","status":"future-secret-status", "region_id":"secret-region", "kind":"future-secret-kind", "class":"future-secret-class", "region_ids":["secret-r2","secret-r1","secret-r2"], "created_at":"2024-02-29t23:59:59.123456789+23:59", "updated_at":"2020-01-02T03:04:05.001Z"})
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
async fn read_request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(bytes).unwrap()
}
async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(35), listener.accept())
        .await
        .is_err());
}
async fn one(wire: Vec<u8>, max_body: usize) -> Result<SnapshotSearchPage, Error> {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let req = read_request(&mut socket).await;
        assert!(req.starts_with("GET /snapshots/search HTTP/1.1\r\n"));
        let _ = socket.write_all(&wire).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), max_body).unwrap();
    let result = c.list_snapshots(Default::default()).await;
    server.await.unwrap();
    result
}
async fn body(body: &[u8]) -> Result<SnapshotSearchPage, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", body),
        1_000_000,
    )
    .await
}
async fn value(v: Value) -> Result<SnapshotSearchPage, Error> {
    body(v.to_string().as_bytes()).await
}

#[tokio::test]
async fn requests_isolated_clients_and_boundaries() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), "secret-key-one")).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/different"), "secret-key-two")).unwrap();
    for limit in [0, 201, u16::MAX] {
        assert_eq!(
            c1.list_snapshots(ListSnapshotsOptions {
                limit: Some(limit),
                ..Default::default()
            })
            .await
            .unwrap_err(),
            Error::InvalidListLimit
        );
    }
    no_extra(&l1).await;
    no_extra(&l2).await;
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..4 {
            let (mut s, _) = l1.accept().await.unwrap();
            requests.push(read_request(&mut s).await);
            s.write_all(&reply(200, "Content-Type: application/json\r\n", EMPTY))
                .await
                .unwrap();
        }
        no_extra(&l1).await;
        requests
    });
    let task2 = tokio::spawn(async move {
        let (mut s, _) = l2.accept().await.unwrap();
        let req = read_request(&mut s).await;
        s.write_all(&reply(200, "Content-Type: application/json\r\n", EMPTY))
            .await
            .unwrap();
        no_extra(&l2).await;
        req
    });
    c1.list_snapshots(Default::default()).await.unwrap();
    c1.list_snapshots(ListSnapshotsOptions {
        cursor: Some(" +/é"),
        limit: Some(1),
        name: Some("n +/雪"),
        sandbox_id: Some("s +/é"),
    })
    .await
    .unwrap();
    c1.list_snapshots(ListSnapshotsOptions {
        cursor: Some(""),
        limit: Some(200),
        name: Some(""),
        sandbox_id: Some(""),
    })
    .await
    .unwrap();
    c1.list_snapshots(ListSnapshotsOptions {
        name: Some("only"),
        ..Default::default()
    })
    .await
    .unwrap();
    c2.list_snapshots(Default::default()).await.unwrap();
    let requests = task.await.unwrap();
    for (req, path) in requests.iter().zip([
        "/prefix/snapshots/search",
        "/prefix/snapshots/search?cursor=+%2B%2F%C3%A9&limit=1&name=n+%2B%2F%E9%9B%AA&sandbox_id=s+%2B%2F%C3%A9",
        "/prefix/snapshots/search?cursor=&limit=200&name=&sandbox_id=",
        "/prefix/snapshots/search?name=only",
    ]) {
        assert!(req.starts_with(&format!("GET {path} HTTP/1.1\r\n")), "{req}");
        let lower = req.to_ascii_lowercase();
        for h in ["authorization: bearer secret-key-one".to_string(), "accept: application/json".into(), "accept-encoding: identity".into(), "x-daytona-source: sdk-rust".into(), format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")), format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION"))] { assert!(lower.contains(&format!("\r\n{h}\r\n")), "{h}"); }
        assert!(req.ends_with("\r\n\r\n"));
        assert!(!lower.contains("secret-key-two"));
    }
    let req2 = task2.await.unwrap();
    assert!(req2.starts_with("GET /different/snapshots/search HTTP/1.1\r\n"));
    assert!(req2
        .to_ascii_lowercase()
        .contains("authorization: bearer secret-key-two\r\n"));
    assert!(!req2.contains("secret-key-one"));
    assert_eq!(
        DaytonaClient::new(config(&u1, "")).unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        DaytonaClient::new(config("invalid://localhost", KEY)).unwrap_err(),
        Error::InvalidConfig
    );
}

#[tokio::test]
async fn nonqualifying_snapshot_errors_and_sandbox_probe_interaction() {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let mut reqs = Vec::new();
        for (status, data) in [
            (501, br#"{"code":"OTHER"}"#.as_slice()),
            (503, br#"{"code":"SEARCH_UNAVAILABLE"}"#.as_slice()),
            (200, EMPTY),
            (200, br#"{"sandboxes":[]}"#.as_slice()),
        ] {
            let (mut s, _) = l.accept().await.unwrap();
            reqs.push(read_request(&mut s).await);
            s.write_all(&reply(status, "Content-Type: application/json\r\n", data))
                .await
                .unwrap();
        }
        no_extra(&l).await;
        reqs
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    for status in [501, 503] {
        assert_eq!(
            c.list_snapshots(Default::default()).await.unwrap_err(),
            Error::HttpStatus { status }
        );
    }
    c.list_snapshots(Default::default()).await.unwrap();
    c.list_sandboxes(Default::default()).await.unwrap();
    let requests = task.await.unwrap();
    for r in &requests[..3] {
        assert!(r.starts_with("GET /snapshots/search HTTP/1.1\r\n"), "{r}");
    }
    assert!(requests[3].starts_with("GET /sandboxes/search HTTP/1.1\r\n"));
}

#[tokio::test]
async fn redirect_and_stalled_error_are_status_first() {
    let (destination, dest_url) = listener().await;
    let (origin, url) = listener().await;
    let task = tokio::spawn(async move {
        for status in [302, 403] {
            let (mut s, _) = origin.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {dest_url}/secret\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
            // Hold each incomplete body past the caller's status deadline.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(180)).await;
                drop(s);
            });
        }
        no_extra(&origin).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    for status in [302, 403] {
        let err = timeout(
            Duration::from_millis(120),
            c.list_snapshots(Default::default()),
        )
        .await
        .expect("status must not wait for body")
        .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
    }
    task.await.unwrap();
    no_extra(&destination).await;
}

#[tokio::test]
async fn projection_order_duplicates_raw_fields_and_redacted_debug() {
    let first = item("secret-id-one");
    let mut second = item("secret-id-two");
    second["bytes"] = json!({"unexpected":true});
    second["memory_bytes"] = json!([false]);
    second["error"] = json!(3);
    second["sandbox_id"] = json!(null);
    second["cursor"] = json!({"ignored":"secret-item-cursor"});
    let p = value(json!({"snapshots":[first.clone(),second,first], "next_cursor":"secret-page-cursor", "total":{"unknown":true}, "total_relation":false})).await.unwrap();
    assert_eq!(p.expose_next_cursor(), Some("secret-page-cursor"));
    let records = p.expose_items();
    assert_eq!(records.len(), 3);
    assert_eq!(
        records.iter().map(|x| x.expose_id()).collect::<Vec<_>>(),
        ["secret-id-one", "secret-id-two", "secret-id-one"]
    );
    let r = &records[0];
    assert_eq!(r.expose_name(), "secret-name");
    assert_eq!(r.expose_status(), "future-secret-status");
    assert_eq!(r.expose_region_id(), "secret-region");
    assert_eq!(r.expose_kind(), "future-secret-kind");
    assert_eq!(r.expose_sandbox_class(), "future-secret-class");
    assert_eq!(
        r.expose_region_ids(),
        ["secret-r2", "secret-r1", "secret-r2"]
    );
    assert_eq!(r.expose_created_at(), "2024-02-29t23:59:59.123456789+23:59");
    assert_eq!(r.expose_updated_at(), "2020-01-02T03:04:05.001Z");
    let opt = ListSnapshotsOptions {
        name: Some("secret-filter"),
        sandbox_id: Some("secret-sandbox"),
        cursor: Some("secret-cursor"),
        limit: Some(173),
    };
    for d in [format!("{p:?}"), format!("{r:?}"), format!("{opt:?}")] {
        assert!(!d.contains("secret"), "{d}");
        assert!(!d.contains("173"), "{d}");
        assert!(!d.contains('3'), "{d}");
    }
    let mut empty = item("");
    for k in ["name", "status", "region_id", "kind", "class"] {
        empty[k] = json!("");
    }
    empty["region_ids"] = json!(["", ""]);
    assert!(value(json!({"snapshots":[empty]})).await.is_ok());
}

#[tokio::test]
async fn required_fields_and_cursor_matrix() {
    for v in [
        json!(null),
        json!([]),
        json!({}),
        json!({"snapshots":null}),
        json!({"snapshots":{}}),
        json!({"snapshots":[null]}),
        json!({"snapshots":[item("good"),{}]}),
    ] {
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for k in [
        "id",
        "name",
        "status",
        "region_id",
        "kind",
        "class",
        "created_at",
        "updated_at",
        "region_ids",
    ] {
        for bad in [None, Some(json!(null)), Some(json!(123))] {
            let mut i = item("id");
            if let Some(v) = bad {
                i[k] = v;
            } else {
                i.as_object_mut().unwrap().remove(k);
            }
            assert_eq!(
                value(json!({"snapshots":[item("good"),i]}))
                    .await
                    .unwrap_err(),
                Error::InvalidResponse,
                "{k}"
            );
        }
    }
    for regions in [json!("str"), json!(["ok", null]), json!([1])] {
        let mut i = item("id");
        i["region_ids"] = regions;
        assert_eq!(
            value(json!({"snapshots":[i]})).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for field in ["created_at", "updated_at"] {
        for stamp in [
            "",
            "2024-02-30T00:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:60Z",
        ] {
            let mut i = item("id");
            i[field] = json!(stamp);
            assert_eq!(
                value(json!({"snapshots":[i]})).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}: {stamp}"
            );
        }
    }
    for (cursor, expected) in [
        (None, None),
        (Some(json!(null)), None),
        (Some(json!("")), Some("")),
        (Some(json!("secret-cursor")), Some("secret-cursor")),
    ] {
        let mut v = json!({"snapshots":[], "nextCursor":{"ignored":true}});
        if let Some(cursor) = cursor {
            v["next_cursor"] = cursor;
        }
        assert_eq!(value(v).await.unwrap().expose_next_cursor(), expected);
    }
    for cursor in [json!(0), json!(false), json!([]), json!({})] {
        assert_eq!(
            value(json!({"snapshots":[], "next_cursor":cursor}))
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn count_before_projection_and_strict_json() {
    let p = value(json!({"snapshots":vec![item("same");200]}))
        .await
        .unwrap();
    assert_eq!(p.expose_items().len(), 200);
    let mut many = vec![item("same"); 201];
    many[0] = json!(null);
    assert_eq!(
        value(json!({"snapshots":many, "next_cursor":false}))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    for malformed in [
        b"{\"snapshots\":[],\"extra\":{\"x\":1,\"x\":2}}".as_slice(),
        b"{\"snapshots\":[],\"snapshots\":[]}",
        b"{\"snapshots\":[],\"extra\":1e9999}",
        b"{\"snapshots\":[]} trailing",
        b"{\"snapshots\":[],\"extra\":[1,]}",
        b"{\"snapshots\":[],\"extra\":\"\xff\"}",
    ] {
        assert_eq!(body(malformed).await.unwrap_err(), Error::InvalidResponse);
    }
}

#[tokio::test]
async fn content_headers_are_strict_and_precede_body() {
    for h in [
        "Content-Type: application/json\r\n",
        "Content-Type: application/problem+json; charset=utf-8\r\n",
        "Content-Type: application/json\r\nContent-Encoding: IdEnTiTy\r\n",
    ] {
        assert!(one(reply(200, h, EMPTY), 65536).await.is_ok(), "{h}");
    }
    for h in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(reply(200,h,EMPTY),65536).await.unwrap_err(), Error::InvalidResponse, "{h}");
    }
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    assert_eq!(
        timeout(
            Duration::from_millis(100),
            c.list_snapshots(Default::default())
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidResponse
    );
    task.await.unwrap();
}

async fn chunked(
    size: usize,
    cap: usize,
    length_header: Option<usize>,
) -> Result<SnapshotSearchPage, Error> {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        let extra = length_header
            .map(|n| format!("Content-Length: {n}\r\n"))
            .unwrap_or_default();
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{extra}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut payload = EMPTY.to_vec();
        payload.resize(size, b' ');
        for chunk in payload.chunks(1024) {
            if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await
                .is_err()
            {
                return;
            }
            if s.write_all(chunk).await.is_err() {
                return;
            }
            if s.write_all(b"\r\n").await.is_err() {
                return;
            }
            tokio::task::yield_now().await;
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = c.list_snapshots(Default::default()).await;
    task.await.unwrap();
    result
}

#[tokio::test]
async fn streamed_aggregate_cap_and_actual_encoded_body() {
    assert!(chunked(65536, 1_000_000, None).await.is_ok());
    assert_eq!(
        chunked(65537, 1_000_000, None).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert!(chunked(128, 128, Some(999999)).await.is_ok());
    assert_eq!(
        chunked(129, 128, Some(1)).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(EMPTY).unwrap();
    let zipped = encoder.finish().unwrap();
    assert_eq!(
        one(
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &zipped
            ),
            65536
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}

async fn peer_closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(2), s.read(&mut b))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected peer close, got {other:?}"),
    }
}

#[tokio::test]
async fn actual_timeout_and_cancellation_close_the_received_request() {
    for cancel in [false, true] {
        let (l, url) = listener().await;
        let c = DaytonaClient::build(
            config(&url, KEY),
            if cancel {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(100)
            },
            65536,
        )
        .unwrap();
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let req = read_request(&mut s).await;
            assert!(req.starts_with("GET /snapshots/search?name=secret-filter HTTP/1.1\r\n"));
            received_tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let request = tokio::spawn(async move {
            c.list_snapshots(ListSnapshotsOptions {
                name: Some("secret-filter"),
                ..Default::default()
            })
            .await
        });
        received_rx.await.unwrap();
        if cancel {
            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());
        } else {
            let err = timeout(Duration::from_secs(2), request)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(err, Error::Timeout);
            for rendered in [format!("{err:?}"), format!("{err}")] {
                assert!(!rendered.contains("secret"));
                assert!(!rendered.contains(&url));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn actual_error_surfaces_are_sanitized() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for wire in [
            reply(
                403,
                "Content-Type: application/json\r\n",
                br#"{"secret-server-data":"secret-detail"}"#,
            ),
            reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"snapshots":[],"secret-server-data": invalid}"#,
            ),
        ] {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(&wire).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    for expected in [Error::HttpStatus { status: 403 }, Error::InvalidResponse] {
        let err = c
            .list_snapshots(ListSnapshotsOptions {
                name: Some("secret-filter"),
                cursor: Some("secret-cursor"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        for text in [format!("{err:?}"), format!("{err}")] {
            assert!(!text.contains("secret"));
            assert!(!text.contains(&url));
        }
    }
    server.await.unwrap();
}
