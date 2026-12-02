use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-key-auto-renew";
const ID: &str = "synthetic-private-reservation";
const BODY: &str = r#"{"id":"synthetic-return","org_id":"org","project_id":"project","region_id":"region","status":"future-status","origin":"future-origin","created_at":"invalid-date","period_n":-0,"period_seconds":9223372036854775807,"slots_used":-5,"renewal_pending":true,"auto_renew":false,"model":"","period_end":null,"resources_used":false,"capacity":[],"nested":{"period_n":-0}}"#;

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
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
}
async fn request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|v| v == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..end]);
            let length: usize = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= end + 4 + length {
                break;
            }
        }
    }
    String::from_utf8(data).unwrap()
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
async fn one(wire: Vec<u8>, cap: usize) -> Result<MacReservationSummary, Error> {
    let (listener, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(request(&mut stream)
            .await
            .starts_with("PATCH /reservations/synthetic-private-reservation HTTP/1.1\r\n"));
        let _ = stream.write_all(&wire).await;
        wait.await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), cap).unwrap();
    let result = client.update_mac_reservation_auto_renew(ID, true).await;
    done.send(()).unwrap();
    server.await.unwrap();
    result
}
async fn json(body: &[u8]) -> Result<MacReservationSummary, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", body),
        100_000,
    )
    .await
}
async fn closed(stream: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(3), stream.read(&mut b))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected peer closure: {other:?}"),
    }
}

#[tokio::test]
async fn wire_preflight_and_isolation() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), KEY)).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "synthetic-other-key")).unwrap();
    for id in ["", " ", "\t\n", "\u{1c}\u{1f}", "\u{a0}\u{2003}", ".", ".."] {
        let error = c1
            .update_mac_reservation_auto_renew(id, true)
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidSandboxId);
        assert_eq!(format!("{error:?}"), "InvalidSandboxId");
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
    let (done1, wait1) = tokio::sync::oneshot::channel();
    let (done2, wait2) = tokio::sync::oneshot::channel();
    let server1 = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..5 {
            let (mut s, _) = l1.accept().await.unwrap();
            requests.push(request(&mut s).await);
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                BODY.as_bytes(),
            ))
            .await
            .unwrap();
        }
        wait1.await.unwrap();
        no_extra(&l1).await;
        requests
    });
    let server2 = tokio::spawn(async move {
        let (mut s, _) = l2.accept().await.unwrap();
        let r = request(&mut s).await;
        s.write_all(&reply(
            201,
            "Content-Type: application/json\r\n",
            BODY.as_bytes(),
        ))
        .await
        .unwrap();
        wait2.await.unwrap();
        no_extra(&l2).await;
        r
    });
    for (i, id) in [" a+/%?#雪😀\u{1} ", " . ", ".x", "...", "a b"]
        .iter()
        .enumerate()
    {
        c1.update_mac_reservation_auto_renew(id, i % 2 == 0)
            .await
            .unwrap();
    }
    c2.update_mac_reservation_auto_renew("independent", false)
        .await
        .unwrap();
    done1.send(()).unwrap();
    done2.send(()).unwrap();
    for (i, (r, path)) in server1
        .await
        .unwrap()
        .iter()
        .zip([
            "/prefix/reservations/%20a%2B%2F%25%3F%23%E9%9B%AA%F0%9F%98%80%01%20",
            "/prefix/reservations/%20.%20",
            "/prefix/reservations/.x",
            "/prefix/reservations/...",
            "/prefix/reservations/a%20b",
        ])
        .enumerate()
    {
        assert!(r.starts_with(&format!("PATCH {path} HTTP/1.1\r\n")));
        let lower = r.to_ascii_lowercase();
        for h in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{h}\r\n")), "{h}");
        }
        assert!(!lower.contains("idempotency"));
        assert!(!lower.contains("synthetic-other-key"));
        assert!(r.ends_with(if i % 2 == 0 {
            "{\"auto_renew\":true}"
        } else {
            "{\"auto_renew\":false}"
        }));
    }
    let r = server2.await.unwrap();
    assert!(r.starts_with("PATCH /other/reservations/independent HTTP/1.1\r\n"));
    assert!(r
        .to_ascii_lowercase()
        .contains("authorization: bearer synthetic-other-key\r\n"));
    assert!(!r.contains(KEY));
    assert!(r.ends_with("{\"auto_renew\":false}"));
}

#[tokio::test]
async fn projection_and_strict_response() {
    let s = json(BODY.as_bytes()).await.unwrap();
    assert_eq!(s.expose_id(), "synthetic-return");
    assert_eq!(s.expose_org_id(), "org");
    assert_eq!(s.expose_project_id(), "project");
    assert_eq!(s.expose_region_id(), "region");
    assert_eq!(s.expose_status(), "future-status");
    assert_eq!(s.expose_origin(), "future-origin");
    assert_eq!(s.expose_created_at(), "invalid-date");
    assert_eq!(s.period_n(), 0);
    assert_eq!(s.period_seconds(), i64::MAX);
    assert_eq!(s.slots_used(), -5);
    assert!(s.renewal_pending());
    assert!(!s.auto_renew());
    assert_eq!(s.expose_model(), Some(""));
    assert_eq!(s.expose_period_end(), None);
    assert_eq!(format!("{s:?}"), "MacReservationSummary([REDACTED])");
    let changed = BODY
        .replace("\"synthetic-return\"", "\"\"")
        .replace("\"auto_renew\":false", "\"auto_renew\":true")
        .replace(",\"model\":\"\"", "");
    let s = json(changed.as_bytes()).await.unwrap();
    assert_eq!(s.expose_id(), "");
    assert!(s.auto_renew());
    assert_eq!(s.expose_model(), None);
    for invalid in [
        "[]".to_owned(),
        format!("{{\"reservations\":[{BODY}]}}"),
        BODY.replace("\"id\":\"synthetic-return\",", ""),
        BODY.replace("\"auto_renew\":false", "\"auto_renew\":0"),
        BODY.replace("9223372036854775807", "9223372036854775808"),
        BODY.replace("\"period_n\":-0", "\"period_n\":1.0"),
        BODY.replace("\"period_n\":-0", "\"period_n\":1e0"),
        BODY.replace(
            "\"nested\":{\"period_n\":-0}",
            "\"nested\":{\"x\":1,\"x\":2}",
        ),
        BODY.replace("\"nested\":{\"period_n\":-0}", "\"nested\":[1,]"),
    ] {
        assert_eq!(
            json(invalid.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    // Keep the JSON structurally valid: only the ignored string's UTF-8 differs.
    let valid = BODY.replace("\"nested\":{\"period_n\":-0}", "\"ignored\":\"x\"");
    assert!(json(valid.as_bytes()).await.is_ok());
    let mut invalid = valid.into_bytes();
    let marker = b"\"ignored\":\"x\"";
    let start = invalid
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap();
    invalid[start + marker.len() - 2] = 0xff;
    assert_eq!(json(&invalid).await.unwrap_err(), Error::InvalidResponse);
    // Full field, numeric and root-only mode matrices are in mac_reservation_get_tests.rs.
}

fn padded(size: usize) -> Vec<u8> {
    let prefix = format!("{},\"padding\":\"", &BODY[..BODY.len() - 1]);
    format!("{}{}\"}}", prefix, "x".repeat(size - prefix.len() - 2)).into_bytes()
}
fn chunked(body: &[u8]) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for part in body.chunks(8192) {
        out.extend_from_slice(format!("{:X}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}
#[tokio::test]
async fn metadata_and_actual_caps() {
    for h in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json; =bad\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        let e = one(reply(200, h, BODY.as_bytes()), 100_000).await.unwrap_err();
        assert_eq!(e, Error::InvalidResponse);
        for secret in [KEY, ID, "synthetic-return"] { assert!(!format!("{e:?} {e}").contains(secret)); }
    }
    assert_eq!(
        one(
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &[0x1f, 0x8b, 0, 0]
            ),
            100_000
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
    assert!(one(reply(200, "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: Identity\r\n", BODY.as_bytes()), 100_000).await.is_ok());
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

#[tokio::test]
async fn status_first_and_redirects() {
    for status in [301, 400, 401, 403, 404, 409, 429, 500] {
        let (source, url) = listener().await;
        let (target, target_url) = listener().await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = source.accept().await.unwrap();
            let _ = request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {target_url}/redirect\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\nsynthetic-server-secret").as_bytes()).await.unwrap();
            closed(&mut stream).await;
            wait.await.unwrap();
            no_extra(&source).await;
            no_extra(&target).await;
        });
        let client =
            DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65_536).unwrap();
        let e = timeout(
            Duration::from_secs(2),
            client.update_mac_reservation_auto_renew(ID, true),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        for secret in [KEY, ID, url.as_str(), "synthetic-server-secret"] {
            assert!(!format!("{e:?} {e}").contains(secret));
        }
        done.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn observed_request_and_body_cancellation_and_deadlines() {
    for body_phase in [false, true] {
        for cancel in [false, true] {
            let (listener, url) = listener().await;
            let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
            let (done, wait) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let req = request(&mut stream).await;
                assert!(req.starts_with("PATCH "));
                if body_phase {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
                }
                observed_tx.send(()).unwrap();
                closed(&mut stream).await;
                wait.await.unwrap();
                no_extra(&listener).await;
            });
            let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
            let mut client =
                DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65_536).unwrap();
            client.test_body_chunk_observer = Some(chunk_tx);
            let task =
                tokio::spawn(
                    async move { client.update_mac_reservation_auto_renew(ID, true).await },
                );
            timeout(Duration::from_secs(1), observed_rx)
                .await
                .unwrap()
                .unwrap();
            if body_phase {
                assert!(
                    timeout(Duration::from_secs(1), chunk_rx.recv())
                        .await
                        .unwrap()
                        .unwrap()
                        > 0
                );
            }
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                let e = timeout(Duration::from_secs(4), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err();
                assert_eq!(e, Error::Timeout);
                for secret in [KEY, ID, url.as_str()] {
                    assert!(!format!("{e:?} {e}").contains(secret));
                }
            }
            done.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn transport_error_is_redacted() {
    let (l, url) = listener().await;
    drop(l);
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65_536).unwrap();
    let e = c
        .update_mac_reservation_auto_renew(ID, true)
        .await
        .unwrap_err();
    assert_eq!(e, Error::Transport);
    for secret in [KEY, ID, url.as_str()] {
        assert!(!format!("{e:?} {e}").contains(secret));
    }
}

#[tokio::test]
async fn seam_preserves_nested_number_modes() {
    let (listener, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = request(&mut stream).await;
        stream
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                BODY.as_bytes(),
            ))
            .await
            .unwrap();
        wait.await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65_536).unwrap();
    let response = client
        .platform_json_request(reqwest::Method::PATCH, format!("{url}/reservations/test"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{\"auto_renew\":true}")
        .send()
        .await
        .unwrap();
    let actual = client.decode_mac_reservation_json(response).await.unwrap();
    let generic = crate::JsonParser::parse(BODY.as_bytes()).unwrap();
    assert_eq!(actual["period_n"], serde_json::json!(0));
    assert_eq!(actual["nested"], generic["nested"]);
    done.send(()).unwrap();
    server.await.unwrap();
}
