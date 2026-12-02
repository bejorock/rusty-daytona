use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-platform-key";
const ID: &str = "synthetic-request-id";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item() -> Value {
    json!({"id":"synthetic-return-id", "org_id":"synthetic-org", "project_id":"synthetic-project", "region_id":"synthetic-region", "status":"future-status", "origin":"future-origin", "created_at":"not-a-date", "period_n":-7, "period_seconds":42, "slots_used":0, "renewal_pending":true, "auto_renew":false, "model":"synthetic-model", "period_end":"synthetic-end", "resources_used":false, "capacity":[], "ignored":{"nested":true}})
}
async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
}
async fn request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buffer = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(2), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buffer[..n]);
        if bytes.windows(4).any(|part| part == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(bytes).unwrap()
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
async fn one(wire: Vec<u8>, cap: usize) -> Result<MacReservationSummary, Error> {
    let (listener, url) = listener().await;
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(request(&mut stream)
            .await
            .starts_with("GET /reservations/synthetic-request-id HTTP/1.1\r\n"));
        let _ = stream.write_all(&wire).await;
        observe.await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), cap).unwrap();
    let result = client.get_mac_reservation(ID).await;
    completed.send(()).unwrap();
    server.await.unwrap();
    result
}
async fn body(bytes: &[u8]) -> Result<MacReservationSummary, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", bytes),
        1_000_000,
    )
    .await
}
async fn value(value: Value) -> Result<MacReservationSummary, Error> {
    body(value.to_string().as_bytes()).await
}

#[tokio::test]
async fn preflight_wire_headers_and_isolation() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), "synthetic-key-one")).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "synthetic-key-two")).unwrap();
    for id in [
        "",
        " ",
        "\t\n",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{a0}\u{2003}",
        ".",
        "..",
    ] {
        let error = c1.get_mac_reservation(id).await.unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        assert_eq!(format!("{error:?}"), "InvalidConfig");
        assert_eq!(error.to_string(), "invalid configuration");
    }
    no_extra(&l1).await;
    no_extra(&l2).await;
    assert!(matches!(
        DaytonaClient::new(config(&u1, "")),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        DaytonaClient::new(config("invalid://localhost", KEY)),
        Err(Error::InvalidConfig)
    ));
    let (completed1, observe1) = tokio::sync::oneshot::channel();
    let (completed2, observe2) = tokio::sync::oneshot::channel();
    let server1 = tokio::spawn(async move {
        let mut requests = Vec::new();
        for i in 0..5 {
            let (mut stream, _) = l1.accept().await.unwrap();
            requests.push(request(&mut stream).await);
            let mut data = item();
            if i == 1 {
                data["id"] = json!("");
            }
            stream
                .write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    data.to_string().as_bytes(),
                ))
                .await
                .unwrap();
        }
        observe1.await.unwrap();
        no_extra(&l1).await;
        requests
    });
    let server2 = tokio::spawn(async move {
        let (mut stream, _) = l2.accept().await.unwrap();
        let req = request(&mut stream).await;
        stream
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                item().to_string().as_bytes(),
            ))
            .await
            .unwrap();
        observe2.await.unwrap();
        no_extra(&l2).await;
        req
    });
    for (i, id) in ["search", " a+/%?#雪😀\u{1} ", "...", " . ", "x.y"]
        .iter()
        .enumerate()
    {
        let response = c1.get_mac_reservation(id).await.unwrap();
        assert_eq!(
            response.expose_id(),
            if i == 1 { "" } else { "synthetic-return-id" }
        );
    }
    completed1.send(()).unwrap();
    c2.get_mac_reservation("independent").await.unwrap();
    completed2.send(()).unwrap();
    for (req, path) in server1.await.unwrap().iter().zip([
        "/prefix/reservations/search",
        "/prefix/reservations/%20a%2B%2F%25%3F%23%E9%9B%AA%F0%9F%98%80%01%20",
        "/prefix/reservations/...",
        "/prefix/reservations/%20.%20",
        "/prefix/reservations/x.y",
    ]) {
        assert!(req.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        let lower = req.to_ascii_lowercase();
        for header in [
            "authorization: bearer synthetic-key-one".to_string(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{header}\r\n")), "{header}");
        }
        assert!(req.ends_with("\r\n\r\n"));
        assert!(!lower.contains("transfer-encoding:"));
        assert!(!lower.contains("synthetic-key-two"));
        for line in lower.lines() {
            if let Some(n) = line.strip_prefix("content-length:") {
                assert_eq!(n.trim(), "0");
            }
        }
    }
    let req = server2.await.unwrap();
    assert!(req.starts_with("GET /other/reservations/independent HTTP/1.1\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer synthetic-key-two\r\n"));
    assert!(!req.contains("synthetic-key-one"));
}

#[tokio::test]
async fn projection_and_optional_fields() {
    let summary = value(item()).await.unwrap();
    assert_eq!(summary.expose_id(), "synthetic-return-id");
    assert_eq!(summary.expose_org_id(), "synthetic-org");
    assert_eq!(summary.expose_project_id(), "synthetic-project");
    assert_eq!(summary.expose_region_id(), "synthetic-region");
    assert_eq!(summary.expose_status(), "future-status");
    assert_eq!(summary.expose_origin(), "future-origin");
    assert_eq!(summary.expose_created_at(), "not-a-date");
    assert_eq!(summary.period_n(), -7);
    assert_eq!(summary.period_seconds(), 42);
    assert_eq!(summary.slots_used(), 0);
    assert!(summary.renewal_pending());
    assert!(!summary.auto_renew());
    assert_eq!(summary.expose_model(), Some("synthetic-model"));
    assert_eq!(summary.expose_period_end(), Some("synthetic-end"));
    assert_eq!(format!("{summary:?}"), "MacReservationSummary([REDACTED])");
    let mut data = item();
    data.as_object_mut().unwrap().remove("model");
    data.as_object_mut().unwrap().remove("resources_used");
    data.as_object_mut().unwrap().remove("capacity");
    data["period_end"] = Value::Null;
    let result = value(data.clone()).await.unwrap();
    assert_eq!(result.expose_model(), None);
    assert_eq!(result.expose_period_end(), None);
    data["model"] = json!("");
    data["period_end"] = json!("");
    let result = value(data).await.unwrap();
    assert_eq!(result.expose_model(), Some(""));
    assert_eq!(result.expose_period_end(), Some(""));
}

#[tokio::test]
async fn shape_and_field_validation() {
    for invalid in [
        json!([]),
        json!(null),
        json!(3),
        json!({"reservations": [item()]}),
    ] {
        assert_eq!(value(invalid).await.unwrap_err(), Error::InvalidResponse);
    }
    for field in [
        "id",
        "org_id",
        "project_id",
        "region_id",
        "status",
        "origin",
        "created_at",
        "renewal_pending",
        "auto_renew",
    ] {
        for invalid in [
            None,
            Some(Value::Null),
            Some(if field == "renewal_pending" || field == "auto_renew" {
                json!("true")
            } else {
                json!(false)
            }),
        ] {
            let mut data = item();
            match invalid {
                None => {
                    data.as_object_mut().unwrap().remove(field);
                }
                Some(v) => {
                    data[field] = v;
                }
            }
            assert_eq!(
                value(data).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
        }
    }
    for field in ["model", "period_end"] {
        for invalid in [json!(false), json!(0), json!([]), json!({})] {
            let mut data = item();
            data[field] = invalid;
            assert_eq!(
                value(data).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
        }
    }
    for field in [
        "id",
        "org_id",
        "project_id",
        "region_id",
        "status",
        "origin",
        "created_at",
    ] {
        let mut data = item();
        data[field] = json!("");
        assert!(value(data).await.is_ok(), "{field}");
    }
}

#[tokio::test]
async fn integer_lexemes_and_bounds() {
    for field in ["period_n", "period_seconds", "slots_used"] {
        for (token, expected) in [
            ("-9223372036854775808", i64::MIN),
            ("9223372036854775807", i64::MAX),
            ("-23", -23),
            ("0", 0),
            ("-0", 0),
        ] {
            let mut data = item();
            data[field] = json!(12345);
            let raw = data.to_string().replace("12345", token);
            let result = body(raw.as_bytes()).await.unwrap();
            let actual = match field {
                "period_n" => result.period_n(),
                "period_seconds" => result.period_seconds(),
                _ => result.slots_used(),
            };
            assert_eq!(actual, expected, "{field} {token}");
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
            let mut data = item();
            data[field] = json!(12345);
            let raw = data.to_string().replace("12345", token);
            assert_eq!(
                body(raw.as_bytes()).await.unwrap_err(),
                Error::InvalidResponse,
                "{field} {token}"
            );
        }
        let mut data = item();
        data.as_object_mut().unwrap().remove(field);
        assert_eq!(
            value(data).await.unwrap_err(),
            Error::InvalidResponse,
            "{field}"
        );
    }
}

#[tokio::test]
async fn parser_mode_is_root_only_and_other_modes_unchanged() {
    let raw = br#"{"period_n":-0,"period_seconds":-0,"slots_used":-0,"ignored":-0,"nested":{"period_n":-0},"array":[{"slots_used":-0},-0]}"#;
    let generic = JsonParser::parse(raw).unwrap();
    let mut expected = generic.clone();
    for key in ["period_n", "period_seconds", "slots_used"] {
        expected[key] = json!(0);
    }
    let (listener, url) = listener().await;
    let wire = reply(200, "Content-Type: application/json\r\n", raw);
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = request(&mut stream).await;
        stream.write_all(&wire).await.unwrap();
        observe.await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65_536).unwrap();
    let actual = client
        .read_mac_reservation_json(format!("{url}/reservations/test"))
        .await
        .unwrap();
    assert_eq!(actual, expected);
    assert_eq!(actual["nested"], generic["nested"]);
    assert_eq!(actual["array"], generic["array"]);
    assert_eq!(actual["ignored"], generic["ignored"]);
    completed.send(()).unwrap();
    server.await.unwrap();
    let page = br#"{"reservations":[{"period_n":-0,"nested":{"period_n":-0}}],"period_n":-0}"#;
    let mut page_expected = JsonParser::parse(page).unwrap();
    page_expected["reservations"][0]["period_n"] = json!(0);
    assert_eq!(JsonParser::parse_mac(page, false).unwrap(), page_expected);
    assert_eq!(JsonParser::parse_mac(raw, false).unwrap(), generic);
    assert_eq!(JsonParser::parse_image(raw, false).unwrap(), generic);

    let array = br#"[{"period_n":-0},-0]"#;
    let (listener, url) = self::listener().await;
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = request(&mut stream).await;
        stream
            .write_all(&reply(200, "Content-Type: application/json\r\n", array))
            .await
            .unwrap();
        observe.await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65_536).unwrap();
    assert_eq!(
        client
            .read_mac_reservation_json(format!("{url}/test"))
            .await
            .unwrap(),
        JsonParser::parse(array).unwrap()
    );
    completed.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn malformed_media_encoding_json_and_redaction() {
    let good = item().to_string();
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; =bad\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        let error = one(reply(200, headers, good.as_bytes()), 1_000_000).await.unwrap_err();
        assert_eq!(error, Error::InvalidResponse, "{headers:?}");
        let rendered = format!("{error:?} {error}");
        for secret in [KEY, ID, "synthetic-return-id"] { assert!(!rendered.contains(secret)); }
    }
    for invalid in [
        b"{".as_slice(),
        b"\xff",
        b"{} trailing",
        br#"{"ignored":{"duplicate":1,"duplicate":2}}"#,
        br#"{"ignored":[1,]}"#,
    ] {
        assert_eq!(body(invalid).await.unwrap_err(), Error::InvalidResponse);
    }
    let mut duplicate = item().to_string();
    duplicate.pop();
    duplicate.push_str(",\"ignored2\":{\"x\":1,\"x\":2}}");
    assert_eq!(
        body(duplicate.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let mut malformed = item().to_string();
    malformed.pop();
    malformed.push_str(",\"ignored2\":[1,]}");
    assert_eq!(
        body(malformed.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let wire = reply(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &[0x1f, 0x8b, 0, 0],
    );
    assert_eq!(
        one(wire, 1_000_000).await.unwrap_err(),
        Error::InvalidResponse
    );
    assert!(one(reply(200, "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: Identity\r\n", good.as_bytes()), 1_000_000).await.is_ok());
}

fn padded(size: usize) -> Vec<u8> {
    let mut data = item().to_string();
    data.pop();
    let prefix = format!("{data},\"padding\":\"");
    assert!(size >= prefix.len() + 2);
    format!("{}{}\"}}", prefix, "x".repeat(size - prefix.len() - 2)).into_bytes()
}
fn chunked(body: &[u8]) -> Vec<u8> {
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for part in body.chunks(8192) {
        wire.extend_from_slice(format!("{:X}\r\n", part.len()).as_bytes());
        wire.extend_from_slice(part);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");
    wire
}
#[tokio::test]
async fn streamed_caps() {
    assert!(one(chunked(&padded(65_536)), 100_000).await.is_ok());
    assert_eq!(
        one(chunked(&padded(65_537)), 100_000).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert!(one(chunked(&padded(512)), 512).await.is_ok());
    assert_eq!(
        one(chunked(&padded(513)), 512).await.unwrap_err(),
        Error::ResponseTooLarge
    );
}

async fn peer_closed(stream: &mut TcpStream) {
    let mut buf = [0; 1];
    match timeout(Duration::from_secs(20), stream.read(&mut buf))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected EOF or reset, got {other:?}"),
    }
}
#[tokio::test]
async fn status_first_and_redirect_not_followed() {
    let (source, url) = listener().await;
    let (destination, dest_url) = listener().await;
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = source.accept().await.unwrap();
        let _ = request(&mut stream).await;
        stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {dest_url}/redirect\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
        peer_closed(&mut stream).await;
        observe.await.unwrap();
        no_extra(&source).await;
        no_extra(&destination).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65_536).unwrap();
    let error = timeout(Duration::from_secs(2), client.get_mac_reservation(ID))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 302 });
    assert!(!format!("{error:?} {error}").contains(ID));
    completed.send(()).unwrap();
    server.await.unwrap();
    assert_eq!(
        one(
            reply(404, "Content-Type: bad\r\n", b"synthetic-server-body"),
            1_000_000
        )
        .await
        .unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
}

#[tokio::test]
async fn observed_inflight_timeout_and_cancellation() {
    for cancel in [false, true] {
        let (listener, url) = listener().await;
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let (completed, observe) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = request(&mut stream).await;
            observed_tx.send(()).unwrap();
            peer_closed(&mut stream).await;
            observe.await.unwrap();
            no_extra(&listener).await;
        });
        let client =
            DaytonaClient::build(config(&url, KEY), Duration::from_secs(10), 65_536).unwrap();
        let task = tokio::spawn(async move { client.get_mac_reservation(ID).await });
        timeout(Duration::from_secs(8), observed_rx)
            .await
            .unwrap()
            .unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let error = task.await.unwrap().unwrap_err();
            assert_eq!(error, Error::Timeout);
            assert!(!format!("{error:?} {error}").contains(ID));
        }
        completed.send(()).unwrap();
        server.await.unwrap();
    }
}
