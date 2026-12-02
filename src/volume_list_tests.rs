use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "volume-secret-key";
const EMPTY: &[u8] = br#"{"volumes":[]}"#;

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item(id: &str) -> Value {
    json!({"id":id,"name":"secret-name","status":"future-secret-status", "type":"future-secret-type", "created_at":"2024-02-29t23:59:59.123456789+23:59", "updated_at":"2020-01-02T03:04:05.001Z"})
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
async fn one(wire: Vec<u8>, max_body: usize) -> Result<VolumeListPage, Error> {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let req = read_request(&mut socket).await;
        assert!(req.starts_with("GET /volumes HTTP/1.1\r\n"));
        let _ = socket.write_all(&wire).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), max_body).unwrap();
    let result = c.list_volumes(Default::default()).await;
    server.await.unwrap();
    result
}
async fn body(body: &[u8]) -> Result<VolumeListPage, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", body),
        1_000_000,
    )
    .await
}
async fn value(v: Value) -> Result<VolumeListPage, Error> {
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
            c1.list_volumes(ListVolumesOptions {
                cursor: Some("secret-cursor"),
                limit: Some(limit)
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
        for _ in 0..3 {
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
    c1.list_volumes(Default::default()).await.unwrap();
    c1.list_volumes(ListVolumesOptions {
        cursor: Some(" +/é"),
        limit: Some(1),
    })
    .await
    .unwrap();
    c1.list_volumes(ListVolumesOptions {
        cursor: Some(""),
        limit: Some(200),
    })
    .await
    .unwrap();
    c2.list_volumes(Default::default()).await.unwrap();
    let requests = task.await.unwrap();
    for (req, path) in requests.iter().zip([
        "/prefix/volumes",
        "/prefix/volumes?cursor=+%2B%2F%C3%A9&limit=1",
        "/prefix/volumes?cursor=&limit=200",
    ]) {
        assert!(
            req.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
            "{req}"
        );
        let lower = req.to_ascii_lowercase();
        for h in [
            "authorization: bearer secret-key-one".to_string(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{h}\r\n")), "{h}");
        }
        assert!(req.ends_with("\r\n\r\n"));
        assert!(!lower.contains("secret-key-two"));
    }
    let req2 = task2.await.unwrap();
    assert!(req2.starts_with("GET /different/volumes HTTP/1.1\r\n"));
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
async fn redirect_and_stalled_error_are_status_first() {
    let (destination, dest_url) = listener().await;
    let (origin, url) = listener().await;
    let task = tokio::spawn(async move {
        for status in [302, 404, 501] {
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
    for status in [302, 404, 501] {
        let err = timeout(
            Duration::from_millis(120),
            c.list_volumes(Default::default()),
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
    for key in [
        "error",
        "imported_from",
        "last_used_at",
        "options",
        "size_gib",
        "used_bytes",
        "used_bytes_at",
    ] {
        second[key] = json!({"secret-extra": [false, null, 9]});
    }
    let p = value(json!({"volumes":[first.clone(),second,first], "next_cursor":"secret-page-cursor", "other":{"secret-unused":true}})).await.unwrap();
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
    assert_eq!(r.expose_volume_type(), "future-secret-type");
    assert_eq!(r.expose_created_at(), "2024-02-29t23:59:59.123456789+23:59");
    assert_eq!(r.expose_updated_at(), "2020-01-02T03:04:05.001Z");
    let opt = ListVolumesOptions {
        cursor: Some("secret-cursor"),
        limit: Some(173),
    };
    for d in [format!("{p:?}"), format!("{r:?}"), format!("{opt:?}")] {
        assert!(!d.contains("secret"), "{d}");
        assert!(!d.contains("173"), "{d}");
        assert!(!d.contains('3'), "{d}");
    }
    let mut empty = item("");
    for k in ["name", "status", "type"] {
        empty[k] = json!("");
    }
    let page = value(json!({"volumes":[empty]})).await.unwrap();
    let r = &page.expose_items()[0];
    assert_eq!(
        (
            r.expose_id(),
            r.expose_name(),
            r.expose_status(),
            r.expose_volume_type()
        ),
        ("", "", "", "")
    );
}

#[tokio::test]
async fn required_fields_and_cursor_matrix() {
    for v in [
        json!(null),
        json!([]),
        json!({}),
        json!({"volumes":null}),
        json!({"volumes":{}}),
        json!({"volumes":[null]}),
        json!({"volumes":[item("good"),{}]}),
    ] {
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for k in ["id", "name", "status", "type", "created_at", "updated_at"] {
        for bad in [None, Some(json!(null)), Some(json!(123))] {
            let mut i = item("id");
            if let Some(v) = bad {
                i[k] = v;
            } else {
                i.as_object_mut().unwrap().remove(k);
            }
            assert_eq!(
                value(json!({"volumes":[item("good"),i]}))
                    .await
                    .unwrap_err(),
                Error::InvalidResponse,
                "{k}"
            );
        }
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
                value(json!({"volumes":[i]})).await.unwrap_err(),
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
        let mut v = json!({"volumes":[], "nextCursor":{"ignored":true}});
        if let Some(cursor) = cursor {
            v["next_cursor"] = cursor;
        }
        assert_eq!(value(v).await.unwrap().expose_next_cursor(), expected);
    }
    for cursor in [json!(0), json!(false), json!([]), json!({})] {
        assert_eq!(
            value(json!({"volumes":[], "next_cursor":cursor}))
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn count_before_projection_and_strict_json() {
    let p = value(json!({"volumes":vec![item("same");200]}))
        .await
        .unwrap();
    assert_eq!(p.expose_items().len(), 200);
    let mut many = vec![item("same"); 201];
    many[0] = json!(null);
    assert_eq!(
        value(json!({"volumes":many, "next_cursor":false}))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    for malformed in [
        b"{\"volumes\":[],\"extra\":{\"x\":1,\"x\":2}}".as_slice(),
        b"{\"volumes\":[],\"volumes\":[]}",
        b"{\"volumes\":[],\"extra\":1e9999}",
        b"{\"volumes\":[]} trailing",
        b"{\"volumes\":[],\"extra\":[1,]}",
        b"{\"volumes\":[],\"extra\":\"\xff\"}",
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
            c.list_volumes(Default::default())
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
) -> Result<VolumeListPage, Error> {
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
    let result = c.list_volumes(Default::default()).await;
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
            assert!(req.starts_with("GET /volumes?cursor=secret-filter HTTP/1.1\r\n"));
            received_tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let request = tokio::spawn(async move {
            c.list_volumes(ListVolumesOptions {
                cursor: Some("secret-filter"),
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
                br#"{"volumes":[],"secret-server-data": invalid}"#,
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
            .list_volumes(ListVolumesOptions {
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
