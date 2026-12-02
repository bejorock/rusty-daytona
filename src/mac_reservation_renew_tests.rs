use super::*;
use crate::{DaytonaConfig, JsonParser};
use serde_json::{json, Value};
use std::{io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const API_KEY: &str = "synthetic-api-secret";
const KEY: &str = "synthetic renewal key";
const ID: &str = "synthetic-request-secret";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item() -> Value {
    json!({"id":"synthetic-result-secret", "org_id":"synthetic-org", "project_id":"synthetic-project", "region_id":"synthetic-region", "status":"future-status", "origin":"future-origin", "created_at":"not-a-date", "period_n":-7, "period_seconds":42, "slots_used":0, "renewal_pending":true, "auto_renew":false, "model":"synthetic-model", "period_end":"synthetic-end", "resources_used":false, "capacity":[], "ignored":{"nested":true}})
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn no_extra(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(50), l.accept())
        .await
        .is_err());
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|b| b == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(bytes).unwrap()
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
fn chunked(body: &[u8]) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for chunk in body.chunks(8192) {
        out.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}
fn padded(size: usize) -> Vec<u8> {
    let mut body = item().to_string();
    body.pop();
    let prefix = format!("{body},\"padding\":\"");
    format!("{}{}\"}}", prefix, "x".repeat(size - prefix.len() - 2)).into_bytes()
}
async fn peer_closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(4), s.read(&mut b))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected EOF or reset, got {other:?}"),
    }
}
async fn one(wire: Vec<u8>, cap: usize) -> Result<MacReservationSummary, Error> {
    let (l, url) = listener().await;
    let (done, observed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("POST /reservations/synthetic-request-secret/renew HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        observed.await.unwrap();
        no_extra(&l).await;
    });
    let client = DaytonaClient::build(config(&url, API_KEY), Duration::from_secs(3), cap).unwrap();
    let result = client.renew_mac_reservation(ID, KEY).await;
    done.send(()).unwrap();
    server.await.unwrap();
    result
}
async fn body(body: &[u8]) -> Result<MacReservationSummary, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", body),
        100_000,
    )
    .await
}
fn assert_redacted(error: &Error, url: &str) {
    let text = format!("{error:?} {error}");
    for secret in [
        API_KEY,
        KEY,
        ID,
        url,
        "synthetic-result-secret",
        "synthetic-server-secret",
    ] {
        assert!(!text.contains(secret), "error leaked {secret}");
    }
}

#[tokio::test]
async fn input_precedence_wire_and_isolation() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), API_KEY)).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "synthetic-other-api")).unwrap();
    for id in [
        "",
        " ",
        "\t\n",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{a0}\u{2003}",
        ".",
        "..",
    ] {
        for key in [KEY, ""] {
            let e = c1.renew_mac_reservation(id, key).await.unwrap_err();
            assert_eq!(e, Error::InvalidSandboxId);
            assert_redacted(&e, &u1);
        }
    }
    for key in ["", " key", "key ", "a\tb", "\n", "a\u{7f}b", "雪"] {
        let e = c1.renew_mac_reservation(ID, key).await.unwrap_err();
        assert_eq!(e, Error::InvalidIdempotencyKey);
        assert_redacted(&e, &u1);
    }
    no_extra(&l1).await;
    no_extra(&l2).await;
    assert!(matches!(
        DaytonaClient::new(config(&u1, "")),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        DaytonaClient::new(config("invalid://localhost", API_KEY)),
        Err(Error::InvalidConfig)
    ));
    let (done1, wait1) = tokio::sync::oneshot::channel();
    let (done2, wait2) = tokio::sync::oneshot::channel();
    let server1 = tokio::spawn(async move {
        let mut requests = Vec::new();
        for i in 0..4 {
            let (mut s, _) = l1.accept().await.unwrap();
            requests.push(request(&mut s).await);
            let mut response = item();
            if i == 1 {
                response["id"] = json!("");
            }
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                response.to_string().as_bytes(),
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
        let req = request(&mut s).await;
        s.write_all(&reply(
            200,
            "Content-Type: application/json\r\n",
            item().to_string().as_bytes(),
        ))
        .await
        .unwrap();
        wait2.await.unwrap();
        no_extra(&l2).await;
        req
    });
    let long_key = "a".repeat(4096);
    let inputs = [
        (" a/%?#雪 ", KEY),
        ("...", "x"),
        (" . ", long_key.as_str()),
        ("\u{a0}x\u{2003}", "a b"),
    ];
    for (i, (id, key)) in inputs.iter().enumerate() {
        let result = c1.renew_mac_reservation(id, key).await.unwrap();
        assert_eq!(
            result.expose_id(),
            if i == 1 {
                ""
            } else {
                "synthetic-result-secret"
            }
        );
    }
    done1.send(()).unwrap();
    c2.renew_mac_reservation("other", "other-key")
        .await
        .unwrap();
    done2.send(()).unwrap();
    let reqs = server1.await.unwrap();
    for ((req, path), (_, key)) in reqs
        .iter()
        .zip([
            "/prefix/reservations/%20a%2F%25%3F%23%E9%9B%AA%20/renew",
            "/prefix/reservations/.../renew",
            "/prefix/reservations/%20.%20/renew",
            "/prefix/reservations/%C2%A0x%E2%80%83/renew",
        ])
        .zip(inputs)
    {
        assert!(
            req.starts_with(&format!("POST {path} HTTP/1.1\r\n")),
            "{req}"
        );
        let lower = req.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {API_KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{header}\r\n")), "{header}");
        }
        let keys: Vec<_> = req
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("idempotency-key"))
            .collect();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].1.strip_prefix(' '), Some(key));
        assert!(!lower.contains("content-type:"));
        assert!(!lower.contains("transfer-encoding:"));
        assert!(!lower.contains("synthetic-other-api"));
        assert!(req.ends_with("\r\n\r\n"));
        for line in lower.lines() {
            if let Some(n) = line.strip_prefix("content-length:") {
                assert_eq!(n.trim(), "0");
            }
        }
    }
    let req = server2.await.unwrap();
    assert!(req.starts_with("POST /other/reservations/other/renew HTTP/1.1\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer synthetic-other-api\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("\r\nidempotency-key: other-key\r\n"));
    assert!(!req.contains(API_KEY));
}

#[tokio::test]
async fn summary_projection_and_strict_shape() {
    let data = item();
    let summary = body(data.to_string().as_bytes()).await.unwrap();
    assert_eq!(summary.expose_id(), "synthetic-result-secret");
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
    let mut optional = data.clone();
    optional.as_object_mut().unwrap().remove("model");
    optional["period_end"] = Value::Null;
    let result = body(optional.to_string().as_bytes()).await.unwrap();
    assert_eq!(result.expose_model(), None);
    assert_eq!(result.expose_period_end(), None);
    optional["model"] = json!("");
    optional["period_end"] = json!("");
    let result = body(optional.to_string().as_bytes()).await.unwrap();
    assert_eq!(result.expose_model(), Some(""));
    assert_eq!(result.expose_period_end(), Some(""));
    for bad in [
        json!({"reservations":[data.clone()]}),
        {
            let mut v = data.clone();
            v["auto_renew"] = json!("true");
            v
        },
        {
            let mut v = data.clone();
            v.as_object_mut().unwrap().remove("id");
            v
        },
    ] {
        assert_eq!(
            body(bad.to_string().as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn detail_lexical_mode_and_strict_json() {
    let mut value = item();
    value["period_n"] = json!(12345);
    value["period_seconds"] = json!(23456);
    value["slots_used"] = json!(34567);
    let raw = value
        .to_string()
        .replace(
            "\"nested\":true",
            "\"nested\":{\"period_n\":-0,\"slots_used\":[-0]}",
        )
        .replace("12345", "-0")
        .replace("23456", "-9223372036854775808")
        .replace("34567", "9223372036854775807");
    let result = body(raw.as_bytes()).await.unwrap();
    assert_eq!(result.period_n(), 0);
    assert_eq!(result.period_seconds(), i64::MIN);
    assert_eq!(result.slots_used(), i64::MAX);
    for invalid in ["1.0", "1e0", "9223372036854775808", "-9223372036854775809"] {
        let raw = value.to_string().replace("12345", invalid);
        assert_eq!(
            body(raw.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut raw = item().to_string();
    raw.pop();
    raw.push_str(",\"ignored2\":{\"x\":1,\"x\":2}}");
    assert_eq!(
        body(raw.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let mut raw = item().to_string();
    raw.pop();
    raw.push_str(",\"ignored2\":[1,]}");
    assert_eq!(
        body(raw.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    assert_eq!(body(b"\xff").await.unwrap_err(), Error::InvalidResponse);
    assert_eq!(
        body(b"{} trailing").await.unwrap_err(),
        Error::InvalidResponse
    );

    // Compare the actual GET path with the response decoder used by renewal,
    // including ignored and nested same-named numbers, not just projection.
    let raw = br#"{"period_n":-0,"period_seconds":-0,"slots_used":-0,"ignored":-0,"nested":{"period_n":-0},"array":[{"slots_used":-0},-0]}"#;
    let generic = JsonParser::parse(raw).unwrap();
    let (l, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = request(&mut s).await;
            s.write_all(&reply(200, "Content-Type: application/json\r\n", raw))
                .await
                .unwrap();
        }
        wait.await.unwrap();
        no_extra(&l).await;
    });
    let client =
        DaytonaClient::build(config(&url, API_KEY), Duration::from_secs(3), 65_536).unwrap();
    let get = client
        .read_mac_reservation_json(format!("{url}/reservations/test"))
        .await
        .unwrap();
    let response = client
        .platform_json_request(
            reqwest::Method::POST,
            format!("{url}/reservations/test/renew"),
        )
        .send()
        .await
        .unwrap();
    let mutation = client.decode_mac_reservation_json(response).await.unwrap();
    assert_eq!(get, mutation);
    for k in ["period_n", "period_seconds", "slots_used"] {
        assert_eq!(mutation[k], json!(0));
    }
    for k in ["ignored", "nested", "array"] {
        assert_eq!(mutation[k], generic[k]);
    }
    done.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn metadata_and_stream_caps() {
    let good = item().to_string();
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; =bad\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        let e = one(reply(200, headers, good.as_bytes()), 100_000).await.unwrap_err();
        assert_eq!(e, Error::InvalidResponse, "{headers}");
        assert_redacted(&e, "http://example.invalid");
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(good.as_bytes()).unwrap();
    let compressed = gzip.finish().unwrap();
    assert_eq!(
        one(
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &compressed
            ),
            100_000
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
    assert!(one(reply(200, "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: Identity\r\n", good.as_bytes()), 100_000).await.is_ok());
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
async fn status_first_no_redirect_no_retry() {
    for status in [302, 401, 403, 404, 409, 429, 500] {
        let (source, url) = listener().await;
        let (target, target_url) = listener().await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = source.accept().await.unwrap();
            let _ = request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {target_url}/redirect\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\nsynthetic-server-secret").as_bytes()).await.unwrap();
            peer_closed(&mut s).await;
            wait.await.unwrap();
            no_extra(&source).await;
            no_extra(&target).await;
        });
        let client =
            DaytonaClient::build(config(&url, API_KEY), Duration::from_secs(3), 65_536).unwrap();
        let error = timeout(
            Duration::from_secs(2),
            client.renew_mac_reservation(ID, KEY),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_redacted(&error, &url);
        done.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn observed_cancellation_timeout_and_transport_failure() {
    for mode in ["cancel", "body-timeout", "transport"] {
        let (l, url) = listener().await;
        let (observed, observation) = tokio::sync::oneshot::channel();
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = request(&mut s).await;
            if mode == "body-timeout" {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
            }
            observed.send(()).unwrap();
            if mode == "transport" {
                drop(s);
            } else {
                peer_closed(&mut s).await;
            }
            wait.await.unwrap();
            no_extra(&l).await;
        });
        let duration = if mode == "body-timeout" {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(5)
        };
        let mut client = DaytonaClient::build(config(&url, API_KEY), duration, 65_536).unwrap();
        let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(chunk_tx);
        let task = tokio::spawn(async move { client.renew_mac_reservation(ID, KEY).await });
        timeout(Duration::from_secs(1), observation)
            .await
            .unwrap()
            .unwrap();
        if mode == "body-timeout" {
            assert_eq!(
                timeout(Duration::from_secs(1), chunks.recv())
                    .await
                    .unwrap(),
                Some(1)
            );
        }
        if mode == "cancel" {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let error = task.await.unwrap().unwrap_err();
            assert_eq!(
                error,
                if mode == "transport" {
                    Error::Transport
                } else {
                    Error::Timeout
                }
            );
            assert_redacted(&error, &url);
        }
        done.send(()).unwrap();
        server.await.unwrap();
    }
}
