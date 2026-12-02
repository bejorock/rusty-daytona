use super::*;
use crate::{DaytonaConfig, JsonParser};
use serde_json::{json, Value};
use std::{io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const API: &str = "synthetic-api-secret";
const KEY: &str = "synthetic key secret";
const REGION: &str = " synthetic-region\n雪 ";
const MODEL: &str = " synthetic-model\t雪 ";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn options<'a>(region: &'a str, key: &'a str) -> CreateMacReservationsBulkOptions<'a> {
    CreateMacReservationsBulkOptions {
        region,
        count: 1,
        min_count: None,
        model: None,
        auto_renew: None,
        idempotency_key: key,
    }
}
fn item(id: &str) -> Value {
    json!({"id":id,"org_id":"synthetic-org","project_id":"synthetic-project","region_id":"synthetic-result-region","status":"future-state","origin":"future-origin","created_at":"not-a-date","period_n":-7,"period_seconds":42,"slots_used":0,"renewal_pending":true,"auto_renew":false,"model":"synthetic-result-model","period_end":"end","resources_used":false})
}
fn batch(items: Vec<Value>) -> Value {
    json!({"requested":-5,"reserved":7,"reservations":items})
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
async fn request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    let mut required = None;
    loop {
        let n = timeout(Duration::from_secs(3), socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if required.is_none() {
            if let Some(pos) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&bytes[..pos]).unwrap();
                let length: usize = headers
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .unwrap()
                    .1
                    .trim()
                    .parse()
                    .unwrap();
                required = Some(pos + 4 + length);
            }
        }
        if required.is_some_and(|n| bytes.len() >= n) {
            return bytes;
        }
    }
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
    let prefix = "{\"requested\":0,\"reserved\":0,\"reservations\":[],\"ignored\":\"";
    format!("{}{}\"}}", prefix, "x".repeat(size - prefix.len() - 2)).into_bytes()
}
async fn peer_closed(socket: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(4), socket.read(&mut b))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected EOF or reset, got {other:?}"),
    }
}
async fn one(wire: Vec<u8>, cap: usize) -> Result<MacReservationBatch, Error> {
    let (l, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(Duration::from_secs(3), l.accept())
            .await
            .unwrap()
            .unwrap();
        let req = request(&mut s).await;
        assert!(req.starts_with(b"POST /reservations/bulk HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        timeout(Duration::from_secs(4), wait)
            .await
            .unwrap()
            .unwrap();
        no_extra(&l).await;
    });
    let client = DaytonaClient::build(config(&url, API), Duration::from_secs(3), cap).unwrap();
    let result = timeout(
        Duration::from_secs(4),
        client.create_mac_reservations_bulk(options(REGION, KEY)),
    )
    .await
    .unwrap();
    done.send(()).unwrap();
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    result
}
async fn body(raw: &[u8]) -> Result<MacReservationBatch, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", raw),
        100_000,
    )
    .await
}
fn redacted(error: &Error, url: &str) {
    let rendered = format!("{error:?} {error}");
    for secret in [
        API,
        KEY,
        REGION,
        MODEL,
        url,
        "synthetic-result",
        "synthetic-server-secret",
    ] {
        assert!(!rendered.contains(secret));
    }
}

#[tokio::test]
async fn wire_preflight_and_isolation() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), API)).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "synthetic-other-api")).unwrap();
    let huge = "\\".repeat(70_000);
    for (n, min) in [(0, Some(0)), (101, Some(102)), (1, Some(0)), (1, Some(2))] {
        let mut o = options(&huge, "");
        o.count = n;
        o.min_count = min;
        let error = c1.create_mac_reservations_bulk(o).await.unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        redacted(&error, &u1);
    }
    for key in ["", " key", "key ", "x\ty", "\n", "x\u{7f}", "雪"] {
        let error = c1
            .create_mac_reservations_bulk(options(&huge, key))
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidIdempotencyKey);
        redacted(&error, &u1);
    }
    no_extra(&l1).await;
    no_extra(&l2).await;
    assert!(matches!(
        DaytonaClient::new(config(&u1, "")),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        DaytonaClient::new(config("invalid://localhost", API)),
        Err(Error::InvalidConfig)
    ));
    let (done1, wait1) = tokio::sync::oneshot::channel();
    let (done2, wait2) = tokio::sync::oneshot::channel();
    let server1 = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..3 {
            let (mut s, _) = timeout(Duration::from_secs(3), l1.accept())
                .await
                .unwrap()
                .unwrap();
            requests.push(request(&mut s).await);
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                batch(vec![]).to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        timeout(Duration::from_secs(4), wait1)
            .await
            .unwrap()
            .unwrap();
        no_extra(&l1).await;
        requests
    });
    let server2 = tokio::spawn(async move {
        let (mut s, _) = timeout(Duration::from_secs(3), l2.accept())
            .await
            .unwrap()
            .unwrap();
        let req = request(&mut s).await;
        s.write_all(&reply(
            201,
            "Content-Type: application/json\r\n",
            batch(vec![]).to_string().as_bytes(),
        ))
        .await
        .unwrap();
        timeout(Duration::from_secs(4), wait2)
            .await
            .unwrap()
            .unwrap();
        no_extra(&l2).await;
        req
    });
    let long_key = "a".repeat(4096);
    let mut o = options(REGION, KEY);
    o.count = 100;
    o.min_count = Some(100);
    o.model = Some(MODEL);
    o.auto_renew = Some(false);
    assert_eq!(
        format!("{o:?}"),
        "CreateMacReservationsBulkOptions([REDACTED])"
    );
    c1.create_mac_reservations_bulk(o).await.unwrap();
    let mut o = options("", "x");
    o.min_count = Some(1);
    o.model = Some("");
    o.auto_renew = Some(true);
    c1.create_mac_reservations_bulk(o).await.unwrap();
    c1.create_mac_reservations_bulk(options(" ", &long_key))
        .await
        .unwrap();
    done1.send(()).unwrap();
    c2.create_mac_reservations_bulk(options("other", "other key"))
        .await
        .unwrap();
    done2.send(()).unwrap();
    let requests = timeout(Duration::from_secs(5), server1)
        .await
        .unwrap()
        .unwrap();
    for (index, req) in requests.iter().enumerate() {
        let text = std::str::from_utf8(req).unwrap();
        let (headers, raw) = text.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("POST /prefix/reservations/bulk HTTP/1.1\r\n"));
        let lower = headers.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {API}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.lines().any(|l| l == header));
        }
        let keys: Vec<_> = headers
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.eq_ignore_ascii_case("idempotency-key"))
            .collect();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].1.strip_prefix(' '),
            Some([KEY, "x", &long_key][index])
        );
        let expected = [
            json!({"region_id":REGION,"count":100,"min_count":100,"model":MODEL,"auto_renew":false}),
            json!({"region_id":"","count":1,"min_count":1,"model":"","auto_renew":true}),
            json!({"region_id":" ","count":1}),
        ];
        let parsed: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed, expected[index]);
        assert_eq!(raw.len(), serde_json::to_vec(&parsed).unwrap().len());
        assert!(!lower.contains("synthetic-other-api"));
    }
    let req = timeout(Duration::from_secs(5), server2)
        .await
        .unwrap()
        .unwrap();
    let req = String::from_utf8(req).unwrap();
    assert!(req.starts_with("POST /other/reservations/bulk HTTP/1.1\r\n"));
    assert!(req.contains("authorization: Bearer synthetic-other-api\r\n"));
    assert!(req.contains("idempotency-key: other key\r\n"));
    assert!(!req.contains(API));
}

#[tokio::test]
async fn outbound_serialized_byte_boundaries() {
    for prefix in ["", "雪\\\n"] {
        let base = serde_json::to_vec(&Body {
            region_id: prefix,
            count: 1,
            min_count: None,
            model: None,
            auto_renew: None,
        })
        .unwrap()
        .len();
        let region = format!("{prefix}{}", "x".repeat(65_536 - base));
        let (l, url) = listener().await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(Duration::from_secs(3), l.accept())
                .await
                .unwrap()
                .unwrap();
            let req = request(&mut s).await;
            let split = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            assert_eq!(req.len() - split, 65_536);
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                batch(vec![]).to_string().as_bytes(),
            ))
            .await
            .unwrap();
            timeout(Duration::from_secs(4), wait)
                .await
                .unwrap()
                .unwrap();
            no_extra(&l).await;
        });
        let client = DaytonaClient::new(config(&url, API)).unwrap();
        client
            .create_mac_reservations_bulk(options(&region, KEY))
            .await
            .unwrap();
        let too_large = format!("{region}x");
        assert_eq!(
            client
                .create_mac_reservations_bulk(options(&too_large, KEY))
                .await
                .unwrap_err(),
            Error::ResponseTooLarge
        );
        done.send(()).unwrap();
        timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn batch_projection_envelope_and_lexical_numbers() {
    let a = item("synthetic-result-a");
    let b = item("synthetic-result-b");
    let result = one(
        reply(
            201,
            "Content-Type: application/json\r\n",
            batch(vec![a.clone(), b.clone(), a.clone()])
                .to_string()
                .as_bytes(),
        ),
        65_536,
    )
    .await
    .unwrap();
    assert_eq!(result.requested(), -5);
    assert_eq!(result.reserved(), 7);
    assert_eq!(
        result
            .expose_reservations()
            .iter()
            .map(|s| s.expose_id())
            .collect::<Vec<_>>(),
        [
            "synthetic-result-a",
            "synthetic-result-b",
            "synthetic-result-a"
        ]
    );
    let s = &result.expose_reservations()[0];
    assert_eq!(s.expose_status(), "future-state");
    assert_eq!(s.expose_origin(), "future-origin");
    assert_eq!(s.expose_region_id(), "synthetic-result-region");
    assert_eq!(s.expose_model(), Some("synthetic-result-model"));
    assert_eq!(format!("{result:?}"), "MacReservationBatch([REDACTED])");
    assert_eq!(format!("{s:?}"), "MacReservationSummary([REDACTED])");
    let raw = format!("{{\"requested\":-2147483648,\"reserved\":2147483647,\"reservations\":[{}],\"ignored\":{{\"requested\":-0}}}}", a.to_string().replace("\"period_n\":-7", "\"period_n\":-0").replace("\"period_seconds\":42", "\"period_seconds\":-9223372036854775808").replace("\"slots_used\":0", "\"slots_used\":9223372036854775807"));
    let result = body(raw.as_bytes()).await.unwrap();
    assert_eq!(
        (result.requested(), result.reserved()),
        (i32::MIN, i32::MAX)
    );
    let s = &result.expose_reservations()[0];
    assert_eq!(
        (s.period_n(), s.period_seconds(), s.slots_used()),
        (0, i64::MIN, i64::MAX)
    );
    let result = body(br#"{"requested":-0,"reserved":-0,"reservations":[]}"#)
        .await
        .unwrap();
    assert_eq!((result.requested(), result.reserved()), (0, 0));
    for field in ["requested", "reserved"] {
        for invalid in [
            "null",
            "true",
            "\"1\"",
            "1.0",
            "1e0",
            "2147483648",
            "-2147483649",
        ] {
            let mut object = batch(vec![]);
            object.as_object_mut().unwrap().remove(field);
            let mut raw = object.to_string();
            raw.pop();
            raw.push_str(&format!(",\"{field}\":{invalid}}}"));
            assert_eq!(
                body(raw.as_bytes()).await.unwrap_err(),
                Error::InvalidResponse,
                "{field} {invalid}"
            );
        }
        let mut object = batch(vec![]);
        object.as_object_mut().unwrap().remove(field);
        assert_eq!(
            body(object.to_string().as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for raw in [
        "[]",
        "null",
        "{}",
        r#"{"requested":1,"reserved":1}"#,
        r#"{"requested":1,"reserved":1,"reservations":null}"#,
        r#"{"requested":1,"reserved":1,"reservations":{}}"#,
    ] {
        assert_eq!(
            body(raw.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for items in [vec![json!({}), a.clone()], vec![a.clone(), json!({})]] {
        assert_eq!(
            body(batch(items).to_string().as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for bad in ["1.0", "1e0", "9223372036854775808", "-9223372036854775809"] {
        let raw = batch(vec![a.clone()])
            .to_string()
            .replace("\"period_n\":-7", &format!("\"period_n\":{bad}"));
        assert_eq!(
            body(raw.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut invalid = a.clone();
    invalid["auto_renew"] = json!("false");
    assert_eq!(
        body(batch(vec![invalid]).to_string().as_bytes())
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
    let hundred = batch(vec![a.clone(); 100]).to_string();
    assert!(hundred.len() < 65_536);
    assert_eq!(
        body(hundred.as_bytes())
            .await
            .unwrap()
            .expose_reservations()
            .len(),
        100
    );
    let mut items = vec![a; 100];
    items.insert(0, json!({}));
    assert_eq!(
        body(batch(items).to_string().as_bytes()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
}

#[tokio::test]
async fn strict_json_metadata_and_bounds() {
    for raw in [
        b"\xff".as_slice(),
        b"{} trailing",
        br#"{"requested":1,"reserved":1,"reservations":[],"ignored":{"x":1,"x":2}}"#,
        br#"{"requested":1,"reserved":1,"reservations":[],"ignored":[1,]}"#,
    ] {
        assert_eq!(body(raw).await.unwrap_err(), Error::InvalidResponse);
    }
    let good = batch(vec![]).to_string();
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; =bad\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(reply(200,headers,good.as_bytes()),100_000).await.unwrap_err(),Error::InvalidResponse,"{headers}");
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(good.as_bytes()).unwrap();
    assert_eq!(
        one(
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &gzip.finish().unwrap()
            ),
            100_000
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
    assert!(one(reply(200,"Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: Identity\r\n",good.as_bytes()),100_000).await.is_ok());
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
async fn status_first_retains_socket_and_disables_redirect() {
    for status in [302, 401, 402, 403, 409, 429] {
        let (source, url) = listener().await;
        let (target, target_url) = listener().await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(Duration::from_secs(3), source.accept())
                .await
                .unwrap()
                .unwrap();
            let _ = request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {target_url}/redirect\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\nsynthetic-server-secret").as_bytes()).await.unwrap();
            peer_closed(&mut s).await;
            timeout(Duration::from_secs(4), wait)
                .await
                .unwrap()
                .unwrap();
            no_extra(&source).await;
            no_extra(&target).await;
        });
        let client =
            DaytonaClient::build(config(&url, API), Duration::from_secs(3), 65_536).unwrap();
        let error = timeout(
            Duration::from_secs(2),
            client.create_mac_reservations_bulk(options(REGION, KEY)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        redacted(&error, &url);
        done.send(()).unwrap();
        timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn cancellation_timeouts_and_transport_observe_real_phases() {
    for mode in [
        "cancel-headers",
        "cancel-body",
        "timeout-headers",
        "timeout-body",
        "transport",
    ] {
        let (l, url) = listener().await;
        let (observed, observation) = tokio::sync::oneshot::channel();
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(Duration::from_secs(3), l.accept())
                .await
                .unwrap()
                .unwrap();
            let _ = request(&mut s).await;
            if mode.ends_with("body") {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
            }
            observed.send(()).unwrap();
            if mode == "transport" {
                drop(s);
            } else {
                peer_closed(&mut s).await;
            }
            timeout(Duration::from_secs(5), wait)
                .await
                .unwrap()
                .unwrap();
            no_extra(&l).await;
        });
        let duration = if mode.starts_with("timeout") {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(5)
        };
        let mut client = DaytonaClient::build(config(&url, API), duration, 65_536).unwrap();
        let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(chunk_tx);
        let task = tokio::spawn(async move {
            client
                .create_mac_reservations_bulk(options(REGION, KEY))
                .await
        });
        timeout(Duration::from_secs(1), observation)
            .await
            .unwrap()
            .unwrap();
        if mode.ends_with("body") {
            assert_eq!(
                timeout(Duration::from_secs(1), chunks.recv())
                    .await
                    .unwrap(),
                Some(1)
            );
        }
        if mode.starts_with("cancel") {
            task.abort();
            assert!(timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled());
        } else {
            let error = timeout(Duration::from_secs(4), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(
                error,
                if mode == "transport" {
                    Error::Transport
                } else {
                    Error::Timeout
                }
            );
            redacted(&error, &url);
        }
        done.send(()).unwrap();
        timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn scoped_decoder_does_not_normalize_ignored_numbers() {
    let raw=br#"{"requested":-0,"reserved":-0,"reservations":[{"period_n":-0,"period_seconds":-0,"slots_used":-0,"ignored":-0,"nested":{"period_n":-0}}],"ignored":{"requested":-0},"array":[{"reserved":-0}]}"#;
    let generic = JsonParser::parse(raw).unwrap();
    let (l, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(Duration::from_secs(3), l.accept())
            .await
            .unwrap()
            .unwrap();
        // This request intentionally bypasses the public operation to inspect the scoped parser.
        let _ = request(&mut s).await;
        s.write_all(&reply(200, "Content-Type: application/json\r\n", raw))
            .await
            .unwrap();
        timeout(Duration::from_secs(4), wait)
            .await
            .unwrap()
            .unwrap();
        no_extra(&l).await;
    });
    let client = DaytonaClient::build(config(&url, API), Duration::from_secs(3), 65_536).unwrap();
    let response = client
        .platform_json_request(reqwest::Method::POST, format!("{url}/reservations/bulk"))
        .header(reqwest::header::CONTENT_LENGTH, "0")
        .body(Vec::new())
        .send()
        .await
        .unwrap();
    let value = client
        .decode_mac_reservation_batch_json(response)
        .await
        .unwrap();
    assert_eq!(value["requested"], json!(0));
    assert_eq!(value["reserved"], json!(0));
    for key in ["period_n", "period_seconds", "slots_used"] {
        assert_eq!(value["reservations"][0][key], json!(0));
    }
    assert_eq!(value["ignored"], generic["ignored"]);
    assert_eq!(value["array"], generic["array"]);
    assert_eq!(
        value["reservations"][0]["ignored"],
        generic["reservations"][0]["ignored"]
    );
    assert_eq!(
        value["reservations"][0]["nested"],
        generic["reservations"][0]["nested"]
    );
    done.send(()).unwrap();
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}
