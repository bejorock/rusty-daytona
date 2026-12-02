use super::*;
use crate::DaytonaConfig;
use serde_json::{json, Value};
use std::{io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const API: &str = "synthetic-platform-secret";
const KEY: &str = "synthetic idempotency secret";
const REGION: &str = "synthetic-region-secret";
const MODEL: &str = "synthetic-model-secret";
const RESULT: &str = "synthetic-result-secret";
const WATCH: Duration = Duration::from_secs(5);

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn options<'a>(
    region: &'a str,
    model: Option<&'a str>,
    auto_renew: Option<bool>,
    idempotency_key: &'a str,
) -> CreateMacReservationOptions<'a> {
    CreateMacReservationOptions {
        region,
        model,
        auto_renew,
        idempotency_key,
    }
}
fn item() -> Value {
    json!({"id":RESULT,"org_id":"org","project_id":"project","region_id":"region","status":"future-state","origin":"future-origin","created_at":"not-a-date","period_n":-7,"period_seconds":42,"slots_used":0,"renewal_pending":true,"auto_renew":false,"model":MODEL,"period_end":"end","resources_used":false,"ignored":{"nested":true}})
}
async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCH, listener.accept()).await.unwrap().unwrap().0
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(60), listener.accept())
        .await
        .is_err());
}
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    let end = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
    let lengths: Vec<_> = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .collect();
    assert!(lengths.len() <= 1);
    let len: usize = lengths
        .first()
        .map_or(0, |(_, value)| value.trim().parse().unwrap());
    while bytes.len() - end < len {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    assert_eq!(bytes.len() - end, len);
    (head, bytes[end..].to_vec())
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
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
    for c in body.chunks(8192) {
        out.extend_from_slice(format!("{:X}\r\n", c.len()).as_bytes());
        out.extend_from_slice(c);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}
fn padded(size: usize) -> Vec<u8> {
    let mut value = item().to_string();
    value.pop();
    let prefix = format!("{value},\"padding\":\"");
    format!("{}{}\"}}", prefix, "x".repeat(size - prefix.len() - 2)).into_bytes()
}
async fn peer_closed(stream: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(WATCH, stream.read(&mut b)).await.unwrap() {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected EOF or reset: {other:?}"),
    }
}
fn redacted(error: &Error, url: &str) {
    let text = format!("{error:?} {error}");
    for secret in [
        API,
        KEY,
        REGION,
        MODEL,
        RESULT,
        url,
        "synthetic-server-secret",
    ] {
        assert!(!text.contains(secret));
    }
}
async fn one(wire: Vec<u8>, cap: usize) -> Result<MacReservationSummary, Error> {
    let (l, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        let (head, _) = request(&mut s).await;
        assert!(head.starts_with("POST /reservations HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_extra(&l).await;
    });
    let client = DaytonaClient::build(config(&url, API), Duration::from_secs(3), cap).unwrap();
    let result = timeout(
        WATCH,
        client.create_mac_reservation(options(REGION, Some(MODEL), Some(false), KEY)),
    )
    .await
    .unwrap();
    if let Err(ref e) = result {
        redacted(e, &url);
    }
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}
async fn body(bytes: &[u8]) -> Result<MacReservationSummary, Error> {
    one(
        response(200, "Content-Type: application/json\r\n", bytes),
        100_000,
    )
    .await
}

#[tokio::test]
async fn wire_exact_options_and_client_isolation() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), API)).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "other-platform-secret")).unwrap();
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
        for i in 0..4 {
            let mut s = accept(&l1).await;
            requests.push(request(&mut s).await);
            s.write_all(&response(
                if i == 0 { 200 } else { 201 },
                "Content-Type: application/json\r\n",
                item().to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        timeout(WATCH, wait1).await.unwrap().unwrap();
        no_extra(&l1).await;
        requests
    });
    let server2 = tokio::spawn(async move {
        let mut s = accept(&l2).await;
        let req = request(&mut s).await;
        s.write_all(&response(
            201,
            "Content-Type: application/json\r\n",
            item().to_string().as_bytes(),
        ))
        .await
        .unwrap();
        timeout(WATCH, wait2).await.unwrap().unwrap();
        no_extra(&l2).await;
        req
    });
    let long = "k".repeat(4096);
    let cases = [
        ("", None, None, KEY),
        (" \n\t雪\"\\", Some(""), Some(false), "x"),
        ("  ", Some(" \u{0}雪\"\\"), Some(true), "a b"),
        (REGION, Some(MODEL), None, long.as_str()),
    ];
    for (region, model, auto, key) in cases {
        timeout(
            WATCH,
            c1.create_mac_reservation(options(region, model, auto, key)),
        )
        .await
        .unwrap()
        .unwrap();
    }
    timeout(
        WATCH,
        c2.create_mac_reservation(options("second", None, None, "other-key")),
    )
    .await
    .unwrap()
    .unwrap();
    done1.send(()).unwrap();
    done2.send(()).unwrap();
    let requests = timeout(WATCH, server1).await.unwrap().unwrap();
    for ((head, body), (region, model, auto, key)) in requests.iter().zip(cases) {
        assert!(head.starts_with("POST /prefix/reservations HTTP/1.1\r\n"));
        let lower = head.to_ascii_lowercase();
        for expected in [
            format!("authorization: bearer {API}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{expected}\r\n")), "{expected}");
        }
        for name in ["content-type", "authorization", "idempotency-key"] {
            assert_eq!(
                head.lines()
                    .filter_map(|l| l.split_once(':'))
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .count(),
                1
            );
        }
        let (_, value) = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case("idempotency-key"))
            .unwrap();
        assert_eq!(value.strip_prefix(' '), Some(key));
        let mut expected = json!({"region_id":region});
        if let Some(model) = model {
            expected["model"] = json!(model);
        }
        if let Some(auto) = auto {
            expected["auto_renew"] = json!(auto);
        }
        assert_eq!(serde_json::from_slice::<Value>(body).unwrap(), expected);
        assert!(serde_json::from_slice::<Value>(body)
            .unwrap()
            .get("idempotency_key")
            .is_none());
        assert!(!lower.contains("other-platform-secret"));
    }
    let (head, body) = timeout(WATCH, server2).await.unwrap().unwrap();
    assert!(head.starts_with("POST /other/reservations HTTP/1.1\r\n"));
    assert!(head
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer other-platform-secret\r\n"));
    assert!(head
        .to_ascii_lowercase()
        .contains("\r\nidempotency-key: other-key\r\n"));
    assert!(!head.contains(API));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"region_id":"second"})
    );
}

#[tokio::test]
async fn key_preflight_and_exact_serialization_boundaries() {
    let (l, url) = listener().await;
    let client = DaytonaClient::new(config(&url, API)).unwrap();
    let huge = "x".repeat(2_000_000);
    for key in ["", " key", "key ", "a\tb", "\n", "a\u{7f}b", "雪"] {
        let e = client
            .create_mac_reservation(options(&huge, Some(MODEL), Some(true), key))
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidIdempotencyKey);
        redacted(&e, &url);
    }
    let dbg = format!("{:?}", options(REGION, Some(MODEL), Some(true), KEY));
    assert_eq!(dbg, "CreateMacReservationOptions([REDACTED])");
    for secret in [REGION, MODEL, KEY, "true", &REGION.len().to_string()] {
        assert!(!dbg.contains(secret));
    }
    // {"region_id":""} is 16 bytes; escaped NUL takes six bytes and 雪 three.
    let ascii = "x".repeat(65_536 - 16);
    let escaped = format!("\0雪{}", "x".repeat(65_536 - 16 - 9));
    for text in [&ascii, &escaped] {
        let body = encode_capture_json(&CreateBody {
            region_id: text,
            model: None,
            auto_renew: None,
        })
        .unwrap();
        assert_eq!(body.len(), 65_536);
        let oversized = format!("{text}x");
        assert_eq!(
            client
                .create_mac_reservation(options(&oversized, None, None, KEY))
                .await
                .unwrap_err(),
            Error::ResponseTooLarge
        );
    }
    assert_eq!(
        client
            .create_mac_reservation(options(&huge, None, None, KEY))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    no_extra(&l).await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut s = accept(&l).await;
            let (_, body) = request(&mut s).await;
            assert_eq!(body.len(), 65_536);
            s.write_all(&response(
                201,
                "Content-Type: application/json\r\n",
                item().to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_extra(&l).await;
    });
    for text in [&ascii, &escaped] {
        timeout(
            WATCH,
            client.create_mac_reservation(options(text, None, None, KEY)),
        )
        .await
        .unwrap()
        .unwrap();
    }
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn projection_shape_and_lexical_strictness() {
    let data = item();
    let summary = body(data.to_string().as_bytes()).await.unwrap();
    assert_eq!(summary.expose_id(), RESULT);
    assert_eq!(summary.expose_org_id(), "org");
    assert_eq!(summary.expose_project_id(), "project");
    assert_eq!(summary.expose_region_id(), "region");
    assert_eq!(summary.expose_status(), "future-state");
    assert_eq!(summary.expose_origin(), "future-origin");
    assert_eq!(summary.expose_created_at(), "not-a-date");
    assert_eq!(summary.period_n(), -7);
    assert_eq!(summary.period_seconds(), 42);
    assert_eq!(summary.slots_used(), 0);
    assert!(summary.renewal_pending());
    assert!(!summary.auto_renew());
    assert_eq!(summary.expose_model(), Some(MODEL));
    assert_eq!(summary.expose_period_end(), Some("end"));
    assert_eq!(format!("{summary:?}"), "MacReservationSummary([REDACTED])");
    let mut optional = data.clone();
    optional.as_object_mut().unwrap().remove("model");
    optional["period_end"] = Value::Null;
    let summary = body(optional.to_string().as_bytes()).await.unwrap();
    assert_eq!(summary.expose_model(), None);
    assert_eq!(summary.expose_period_end(), None);
    optional["model"] = json!("");
    optional["period_end"] = json!("");
    let summary = body(optional.to_string().as_bytes()).await.unwrap();
    assert_eq!(summary.expose_model(), Some(""));
    assert_eq!(summary.expose_period_end(), Some(""));
    for bad in [
        json!({"reservations":[data.clone()]}),
        {
            let mut v = data.clone();
            v.as_object_mut().unwrap().remove("id");
            v
        },
        {
            let mut v = data.clone();
            v["auto_renew"] = json!("true");
            v
        },
    ] {
        assert_eq!(
            body(bad.to_string().as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut value = data;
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
    let summary = body(raw.as_bytes()).await.unwrap();
    assert_eq!(summary.period_n(), 0);
    assert_eq!(summary.period_seconds(), i64::MIN);
    assert_eq!(summary.slots_used(), i64::MAX);
    for number in ["1.0", "1e0", "9223372036854775808", "-9223372036854775809"] {
        assert_eq!(
            body(value.to_string().replace("12345", number).as_bytes())
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut raw = value.to_string();
    raw.pop();
    raw.push_str(",\"ignored2\":{\"x\":1,\"x\":2}}");
    for bytes in [
        raw.as_bytes(),
        b"\xff",
        b"{} trailing",
        b"{\"ignored\":[1,]}",
    ] {
        assert_eq!(body(bytes).await.unwrap_err(), Error::InvalidResponse);
    }
}

#[tokio::test]
async fn media_and_actual_chunked_bounds() {
    let good = item().to_string();
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; =bad\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(response(200,headers,good.as_bytes()),100_000).await.unwrap_err(),Error::InvalidResponse,"{headers}");
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(good.as_bytes()).unwrap();
    assert_eq!(
        one(
            response(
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
    assert!(one(response(200,"Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: Identity\r\n",good.as_bytes()),100_000).await.is_ok());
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
async fn status_first_no_follow_or_retry() {
    for status in [302, 400, 401, 402, 403, 409, 429, 502, 503] {
        let (source, url) = listener().await;
        let (target, target_url) = listener().await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut s = accept(&source).await;
            let _ = request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {target_url}/redirect\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\nsynthetic-server-secret").as_bytes()).await.unwrap();
            timeout(WATCH, wait).await.unwrap().unwrap();
            peer_closed(&mut s).await;
            no_extra(&source).await;
            no_extra(&target).await;
        });
        let client =
            DaytonaClient::build(config(&url, API), Duration::from_secs(3), 65_536).unwrap();
        let e = timeout(
            Duration::from_secs(2),
            client.create_mac_reservation(options(REGION, Some(MODEL), Some(false), KEY)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        redacted(&e, &url);
        done.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn cancellation_and_deadlines_after_observed_post_and_body_chunk() {
    for mode in [
        "headers-cancel",
        "headers-timeout",
        "body-cancel",
        "body-timeout",
        "transport",
    ] {
        let (l, url) = listener().await;
        let (observed, observation) = tokio::sync::oneshot::channel();
        let (done, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut s = accept(&l).await;
            let (_, body) = request(&mut s).await;
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"region_id":REGION,"model":MODEL,"auto_renew":false})
            );
            if mode.starts_with("body") {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
            }
            observed.send(()).unwrap();
            if mode == "transport" {
                drop(s);
                timeout(WATCH, wait).await.unwrap().unwrap();
            } else {
                timeout(WATCH, wait).await.unwrap().unwrap();
                peer_closed(&mut s).await;
            }
            no_extra(&l).await;
        });
        let duration = if mode.ends_with("timeout") {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(4)
        };
        let mut client = DaytonaClient::build(config(&url, API), duration, 65_536).unwrap();
        let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(chunk_tx);
        let task = tokio::spawn(async move {
            client
                .create_mac_reservation(options(REGION, Some(MODEL), Some(false), KEY))
                .await
        });
        timeout(WATCH, observation).await.unwrap().unwrap();
        if mode.starts_with("body") {
            assert_eq!(
                timeout(Duration::from_secs(1), chunks.recv())
                    .await
                    .unwrap(),
                Some(1)
            );
        }
        if mode.ends_with("cancel") {
            task.abort();
            assert!(timeout(WATCH, task)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled());
        } else {
            let error = timeout(WATCH, task).await.unwrap().unwrap().unwrap_err();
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
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn shared_get_and_post_decoder_lexical_seam() {
    let raw = br#"{"period_n":-0,"period_seconds":-0,"slots_used":-0,"ignored":-0,"nested":{"period_n":-0},"array":[{"slots_used":-0},-0]}"#;
    let generic = crate::JsonParser::parse(raw).unwrap();
    let (listener, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut stream = accept(&listener).await;
            let _ = request(&mut stream).await;
            stream
                .write_all(&response(200, "Content-Type: application/json\r\n", raw))
                .await
                .unwrap();
        }
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, API), Duration::from_secs(3), 65_536).unwrap();
    let get = timeout(
        WATCH,
        client.read_mac_reservation_json(format!("{url}/reservations/test")),
    )
    .await
    .unwrap()
    .unwrap();
    let response = timeout(
        WATCH,
        client
            .platform_json_request(reqwest::Method::POST, format!("{url}/reservations"))
            .body("")
            .send(),
    )
    .await
    .unwrap()
    .unwrap();
    let post = timeout(WATCH, client.decode_mac_reservation_json(response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(get, post);
    for key in ["period_n", "period_seconds", "slots_used"] {
        assert_eq!(post[key], json!(0));
    }
    for key in ["ignored", "nested", "array"] {
        assert_eq!(post[key], generic[key]);
    }
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}
