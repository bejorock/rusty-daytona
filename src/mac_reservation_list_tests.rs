use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "volume-secret-key";
const EMPTY: &[u8] = br#"{"reservations":[]}"#;

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item(id: &str) -> Value {
    json!({"id":id,"org_id":"secret-org","project_id":"secret-project", "region_id":"secret-region", "status":"future-secret-status", "origin":"future-secret-origin", "created_at":"not a date", "period_n":-7, "period_seconds":0, "slots_used":9, "renewal_pending":true, "auto_renew":false})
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
async fn one(wire: Vec<u8>, max_body: usize) -> Result<MacReservationPage, Error> {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let req = read_request(&mut socket).await;
        assert!(req.starts_with("GET /reservations HTTP/1.1\r\n"));
        let _ = socket.write_all(&wire).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), max_body).unwrap();
    let result = c.list_mac_reservations(Default::default()).await;
    server.await.unwrap();
    result
}
async fn body(body: &[u8]) -> Result<MacReservationPage, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", body),
        1_000_000,
    )
    .await
}
async fn value(v: Value) -> Result<MacReservationPage, Error> {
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
            c1.list_mac_reservations(ListMacReservationsOptions {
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
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"reservations":[],"next_cursor":"cursor-secret"}"#,
            ))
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
    let page = c1.list_mac_reservations(Default::default()).await.unwrap();
    assert_eq!(page.expose_next_cursor(), Some("cursor-secret"));
    c1.list_mac_reservations(ListMacReservationsOptions {
        cursor: Some(" +/é"),
        limit: Some(1),
    })
    .await
    .unwrap();
    c1.list_mac_reservations(ListMacReservationsOptions {
        cursor: Some(""),
        limit: Some(200),
    })
    .await
    .unwrap();
    c2.list_mac_reservations(Default::default()).await.unwrap();
    let requests = task.await.unwrap();
    for (req, path) in requests.iter().zip([
        "/prefix/reservations",
        "/prefix/reservations?cursor=+%2B%2F%C3%A9&limit=1",
        "/prefix/reservations?cursor=&limit=200",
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
    assert!(req2.starts_with("GET /different/reservations HTTP/1.1\r\n"));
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
            c.list_mac_reservations(Default::default()),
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
    second["resources_used"] = json!(false);
    second["capacity"] = json!(["ignored"]);
    second["model"] = json!("");
    second["period_end"] = json!("secret-not-a-date");
    let p = value(
        json!({"reservations":[first.clone(),second,first], "next_cursor":"secret-page-cursor"}),
    )
    .await
    .unwrap();
    assert_eq!(p.expose_next_cursor(), Some("secret-page-cursor"));
    let records = p.expose_items();
    assert_eq!(
        records.iter().map(|r| r.expose_id()).collect::<Vec<_>>(),
        ["secret-id-one", "secret-id-two", "secret-id-one"]
    );
    let r = &records[0];
    assert_eq!(
        (
            r.expose_org_id(),
            r.expose_project_id(),
            r.expose_region_id()
        ),
        ("secret-org", "secret-project", "secret-region")
    );
    assert_eq!(
        (r.expose_status(), r.expose_origin(), r.expose_created_at()),
        ("future-secret-status", "future-secret-origin", "not a date")
    );
    assert_eq!(
        (r.period_n(), r.period_seconds(), r.slots_used()),
        (-7, 0, 9)
    );
    assert!(r.renewal_pending());
    assert!(!r.auto_renew());
    assert_eq!((r.expose_model(), r.expose_period_end()), (None, None));
    assert_eq!(
        (records[1].expose_model(), records[1].expose_period_end()),
        (Some(""), Some("secret-not-a-date"))
    );
    let opts = ListMacReservationsOptions {
        cursor: Some("secret-cursor"),
        limit: Some(173),
    };
    for debug in [format!("{p:?}"), format!("{r:?}"), format!("{opts:?}")] {
        assert!(!debug.contains("secret"));
        assert!(!debug.contains("173"));
        assert!(!debug.contains('3'));
    }
    assert_eq!(
        format!("{opts:?}"),
        format!("{:?}", ListMacReservationsOptions::default())
    );
    let empty_page = value(json!({"reservations":[]})).await.unwrap();
    assert_eq!(format!("{p:?}"), format!("{empty_page:?}"));
    let mut empty = item("");
    for k in [
        "org_id",
        "project_id",
        "region_id",
        "status",
        "origin",
        "created_at",
    ] {
        empty[k] = json!("");
    }
    empty["model"] = Value::Null;
    empty["period_end"] = Value::Null;
    let page = value(json!({"reservations":[empty]})).await.unwrap();
    let r = &page.expose_items()[0];
    assert_eq!(
        (r.expose_status(), r.expose_origin(), r.expose_created_at()),
        ("", "", "")
    );
    assert_eq!((r.expose_model(), r.expose_period_end()), (None, None));
}

#[tokio::test]
async fn required_fields_and_cursor_matrix() {
    for v in [
        json!(null),
        json!([]),
        json!({}),
        json!({"reservations":null}),
        json!({"reservations":{}}),
        json!({"reservations":[null]}),
        json!({"reservations":[item("good"),{}]}),
    ] {
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for k in [
        "id",
        "org_id",
        "project_id",
        "region_id",
        "status",
        "origin",
        "created_at",
        "period_n",
        "period_seconds",
        "slots_used",
        "renewal_pending",
        "auto_renew",
    ] {
        for bad in [None, Some(json!(null)), Some(json!([]))] {
            let mut i = item("id");
            if let Some(v) = bad {
                i[k] = v;
            } else {
                i.as_object_mut().unwrap().remove(k);
            }
            assert_eq!(
                value(json!({"reservations":[item("good"),i]}))
                    .await
                    .unwrap_err(),
                Error::InvalidResponse,
                "{k}"
            );
        }
    }
    for k in [
        "id",
        "org_id",
        "project_id",
        "region_id",
        "status",
        "origin",
        "created_at",
    ] {
        for bad in [json!(false), json!(4), json!({})] {
            let mut i = item("id");
            i[k] = bad;
            assert_eq!(
                value(json!({"reservations":[i]})).await.unwrap_err(),
                Error::InvalidResponse,
                "{k}"
            );
        }
    }
    for k in ["model", "period_end"] {
        for bad in [json!(1), json!(false), json!([]), json!({})] {
            let mut i = item("id");
            i[k] = bad;
            assert_eq!(
                value(json!({"reservations":[i]})).await.unwrap_err(),
                Error::InvalidResponse,
                "{k}"
            );
        }
    }
    for k in ["renewal_pending", "auto_renew"] {
        for good in [true, false] {
            let mut i = item("id");
            i[k] = json!(good);
            let page = value(json!({"reservations":[i]})).await.unwrap();
            let r = &page.expose_items()[0];
            assert_eq!(
                if k == "auto_renew" {
                    r.auto_renew()
                } else {
                    r.renewal_pending()
                },
                good
            );
        }
        for bad in [json!(0), json!("true"), json!({})] {
            let mut i = item("id");
            i[k] = bad;
            assert_eq!(
                value(json!({"reservations":[i]})).await.unwrap_err(),
                Error::InvalidResponse
            );
        }
    }
    for (cursor, expected) in [
        (None, None),
        (Some(json!(null)), None),
        (Some(json!("")), Some("")),
        (Some(json!("secret-cursor")), Some("secret-cursor")),
    ] {
        let mut v = json!({"reservations":[],"nextCursor":{"ignored":true}});
        if let Some(cursor) = cursor {
            v["next_cursor"] = cursor;
        }
        assert_eq!(value(v).await.unwrap().expose_next_cursor(), expected);
    }
    for cursor in [json!(0), json!(false), json!([]), json!({})] {
        assert_eq!(
            value(json!({"reservations":[],"next_cursor":cursor}))
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn exact_integer_tokens_and_range() {
    for field in ["period_n", "period_seconds", "slots_used"] {
        for (token, expected) in [
            ("-5", -5),
            ("0", 0),
            ("-0", 0),
            ("9223372036854775807", i64::MAX),
            ("-9223372036854775808", i64::MIN),
        ] {
            let text = json!({"reservations":[item("id")]}).to_string().replace(
                &format!("\"{field}\":{}", item("id")[field]),
                &format!("\"{field}\":{token}"),
            );
            let p = body(text.as_bytes()).await.unwrap();
            let r = &p.expose_items()[0];
            assert_eq!(
                match field {
                    "period_n" => r.period_n(),
                    "period_seconds" => r.period_seconds(),
                    _ => r.slots_used(),
                },
                expected,
                "{field} {token}"
            );
        }
        for token in [
            "9223372036854775808",
            "-9223372036854775809",
            "1.0",
            "1e0",
            "\"1\"",
            "true",
            "null",
        ] {
            let text = json!({"reservations":[item("id")]}).to_string().replace(
                &format!("\"{field}\":{}", item("id")[field]),
                &format!("\"{field}\":{token}"),
            );
            assert_eq!(
                body(text.as_bytes()).await.unwrap_err(),
                Error::InvalidResponse,
                "{field} {token}"
            );
        }
    }
    let mut nested = item("id");
    nested["resources_used"] = json!({"period_n":0,"period_seconds":0,"slots_used":0});
    let text = json!({"reservations":[nested],"ignored":{"period_n":0}})
        .to_string()
        .replace(":0", ":-0");
    assert!(body(text.as_bytes()).await.is_ok());
}

#[tokio::test]
async fn count_before_projection_and_strict_json() {
    let p = value(json!({"reservations":vec![item("same");200]}))
        .await
        .unwrap();
    assert_eq!(p.expose_items().len(), 200);
    let mut many = vec![item("same"); 201];
    many[0]["period_n"] = json!(1.5);
    assert_eq!(
        value(json!({"reservations":many, "next_cursor":false}))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    for malformed in [
        b"{\"reservations\":[],\"extra\":{\"x\":1,\"x\":2}}".as_slice(),
        b"{\"reservations\":[{\"resources_used\":{\"x\":1,\"x\":2}}]}",
        b"{\"reservations\":[{\"capacity\":[1,]}]}",
        b"{\"reservations\":[],\"reservations\":[]}",
        b"{\"reservations\":[],\"extra\":1e9999}",
        b"{\"reservations\":[]} trailing",
        b"{\"reservations\":[],\"extra\":[1,]}",
        b"{\"reservations\":[],\"extra\":\"\xff\"}",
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
            c.list_mac_reservations(Default::default())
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
) -> Result<MacReservationPage, Error> {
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
    let result = c.list_mac_reservations(Default::default()).await;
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
            assert!(req.starts_with("GET /reservations?cursor=secret-filter HTTP/1.1\r\n"));
            received_tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let request = tokio::spawn(async move {
            c.list_mac_reservations(ListMacReservationsOptions {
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
                br#"{"reservations":[],"secret-server-data": invalid}"#,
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
            .list_mac_reservations(ListMacReservationsOptions {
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

#[tokio::test]
async fn mac_parsing_does_not_change_existing_parser_modes() {
    let generic_input =
        br#"{"period_n":-0,"reservations":[{"period_n":-0}],"extra":{"period_n":-0}}"#;
    let image_input = br#"{"images":[{"format_version":-0,"extra":{"format_version":-0}}]}"#;
    let status_input = br#"{"ahead":-0,"behind":1,"extra":{"ahead":-0}}"#;
    let mixed = br#"{"period_n":-0,"mac_models":[{"cores":-0}],"reservations":[{"period_n":-0,"period_seconds":-0,"slots_used":-0,"nested":{"period_n":-0}}]}"#;
    let generic = JsonParser::parse(mixed).unwrap();
    let mac = JsonParser::parse_mac(mixed, false).unwrap();
    assert_eq!(mac["period_n"], generic["period_n"]);
    assert_eq!(mac["mac_models"], generic["mac_models"]);
    assert_eq!(
        mac["reservations"][0]["nested"],
        generic["reservations"][0]["nested"]
    );
    for key in ["period_n", "period_seconds", "slots_used"] {
        assert_eq!(mac["reservations"][0][key].as_i64(), Some(0));
    }
    let before_generic = JsonParser::parse(generic_input).unwrap();
    let before_image = JsonParser::parse_image(image_input, true).unwrap();
    let before_status = JsonParser::parse_git_status(status_input).unwrap();
    let raw_minus_zero = serde_json::from_str::<Value>("-0").unwrap();
    assert_eq!(before_generic["period_n"], raw_minus_zero);
    assert_eq!(
        before_generic["reservations"][0]["period_n"],
        raw_minus_zero
    );
    assert_eq!(before_generic["extra"]["period_n"], raw_minus_zero);
    assert_eq!(
        before_image["images"][0]["extra"]["format_version"],
        raw_minus_zero
    );
    assert_eq!(before_status["extra"]["ahead"], raw_minus_zero);
    let mut valid = item("id");
    valid["capacity"] = json!({"period_n":0});
    let response = json!({"reservations":[valid]})
        .to_string()
        .replace("\"period_n\":0", "\"period_n\":-0");
    assert!(body(response.as_bytes()).await.is_ok());
    assert_eq!(before_generic, JsonParser::parse(generic_input).unwrap());
    assert_eq!(
        before_image,
        JsonParser::parse_image(image_input, true).unwrap()
    );
    assert_eq!(
        before_status,
        JsonParser::parse_git_status(status_input).unwrap()
    );
    assert_eq!(
        before_image["images"][0]["format_version"].as_i64(),
        Some(0)
    );
    assert_eq!(before_status["ahead"].as_i64(), Some(0));
}

#[tokio::test]
async fn transport_error_is_sanitized() {
    let (listener, url) = listener().await;
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(1), 65536).unwrap();
    drop(listener);
    let err = c
        .list_mac_reservations(ListMacReservationsOptions {
            cursor: Some("secret-transport-cursor"),
            limit: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err, Error::Transport);
    for rendered in [format!("{err:?}"), format!("{err}")] {
        assert!(!rendered.contains("secret"));
        assert!(!rendered.contains(&url));
    }
}

#[tokio::test]
async fn returned_cursor_does_not_trigger_followup() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(read_request(&mut stream)
            .await
            .starts_with("GET /reservations HTTP/1.1\r\n"));
        stream
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"reservations":[],"next_cursor":"cursor-secret"}"#,
            ))
            .await
            .unwrap();
        no_extra(&listener).await;
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let page = c.list_mac_reservations(Default::default()).await.unwrap();
    assert_eq!(page.expose_next_cursor(), Some("cursor-secret"));
    server.await.unwrap();
}
