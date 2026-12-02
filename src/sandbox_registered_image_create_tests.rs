use super::*;
use crate::{DaytonaConfig, SandboxState};
use std::{future::poll_fn, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const API_KEY: &str = "synthetic-api-secret";

fn client(base: &str, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(API_KEY.into()),
            api_url: Some(base.into()),
        },
        WATCH,
        cap,
    )
    .unwrap()
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
async fn no_pending(l: &TcpListener) {
    poll_fn(|cx| match l.poll_accept(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(other) => panic!("unexpected connection: {other:?}"),
    })
    .await;
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
        assert!(all.len() <= 80_000);
        if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8(all[..split].to_vec()).unwrap();
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().unwrap())
        })
        .unwrap();
    while all.len() - split < len {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(all.len() - split, len);
    (head, all[split..].to_vec())
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut data = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    data.extend_from_slice(body);
    data
}
async fn exchange(
    image: &str,
    key: &str,
    wire: Vec<u8>,
    cap: usize,
) -> (Result<SandboxCreateAccepted, Error>, String, Vec<u8>) {
    let (l, base) = listener().await;
    let c = client(&base, cap);
    let (sent, received) = oneshot::channel();
    let (done, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let req = request(&mut s).await;
        s.write_all(&wire).await.unwrap();
        sent.send(req).unwrap();
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_pending(&l).await;
    });
    let result = timeout(WATCH, c.request_sandbox_create_from_image(image, key))
        .await
        .unwrap();
    let (head, body) = timeout(WATCH, received).await.unwrap().unwrap();
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    (result, head, body)
}
fn json(body: &[u8]) -> Vec<u8> {
    response(202, "Content-Type: application/json\r\n", body)
}
fn safe(err: &Error, secrets: &[&str]) {
    let text = format!("{err:?} {err}");
    for secret in secrets {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn wire_and_projection() {
    for (image, expected, key) in [
        (
            "\u{1c} \u{2003}snow 雪 \"inside\"\tname \u{1f}",
            "snow 雪 \"inside\"\tname",
            "key with spaces",
        ),
        (" \u{1e}img_AbC \n", "img_AbC", "another-key"),
    ] {
        let (result, head, body) = exchange(image, key, json(br#"{"id":"id","name":"name","status":"running","access_token":"token-secret","toolbox_proxy_url":"toolbox-secret","extra":"body-secret"}"#), 1000).await;
        let got = result.unwrap();
        assert_eq!(got.id, "id");
        assert_eq!(got.name.as_deref(), Some("name"));
        assert_eq!(got.status.as_deref(), Some("running"));
        assert_eq!(got.state, SandboxState::Started);
        let debug = format!("{got:?}");
        for secret in [
            "token-secret",
            "toolbox-secret",
            "body-secret",
            API_KEY,
            key,
            image,
        ] {
            assert!(!debug.contains(secret));
        }
        assert!(head.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
        let lower = head.to_ascii_lowercase();
        for line in [
            format!("authorization: bearer {API_KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            format!("idempotency-key: {key}"),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.lines().any(|actual| actual == line));
        }
        assert!(!lower.contains("region"));
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"image": expected, "wait_seconds": 0})
        );
        assert_eq!(
            body,
            serde_json::to_vec(&Body {
                image: expected,
                wait_seconds: 0
            })
            .unwrap()
        );
    }
}

#[tokio::test]
async fn local_preflight_and_exact_encoded_boundary() {
    let (l, base) = listener().await;
    let c = client(&base, 1000);
    for (image, key, expected) in [
        (
            " \u{1c}\u{1d}\u{1e}\u{1f}\u{2003}",
            "bad\n",
            Error::InvalidCreateSource,
        ),
        ("", "", Error::InvalidCreateSource),
        ("image-secret", "", Error::InvalidIdempotencyKey),
        ("image-secret", " leading", Error::InvalidIdempotencyKey),
        ("image-secret", "trailing ", Error::InvalidIdempotencyKey),
        ("image-secret", "key\tsecret", Error::InvalidIdempotencyKey),
        ("image-secret", "kéy-secret", Error::InvalidIdempotencyKey),
        (
            "image-secret",
            "key\u{7f}secret",
            Error::InvalidIdempotencyKey,
        ),
    ] {
        let err = c
            .request_sandbox_create_from_image(image, key)
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        safe(&err, &[API_KEY, "image-secret", "key-secret", "kéy-secret"]);
        no_pending(&l).await;
    }
    let base_image = "雪\"\\";
    let overhead = serde_json::to_vec(&Body {
        image: base_image,
        wait_seconds: 0,
    })
    .unwrap()
    .len();
    let exact = format!("{base_image}{}", "x".repeat(65_536 - overhead));
    let over = format!("{exact}x");
    assert_eq!(
        serde_json::to_vec(&Body {
            image: &exact,
            wait_seconds: 0
        })
        .unwrap()
        .len(),
        65_536
    );
    assert_eq!(
        serde_json::to_vec(&Body {
            image: &over,
            wait_seconds: 0
        })
        .unwrap()
        .len(),
        65_537
    );
    for (key, expected) in [
        ("valid-key", Error::InvalidConfig),
        ("invalid\nkey", Error::InvalidIdempotencyKey),
    ] {
        let err = c
            .request_sandbox_create_from_image(&over, key)
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        safe(&err, &[API_KEY, base_image, key]);
        no_pending(&l).await;
    }
    let long_key = "k".repeat(1024);
    let (result, head, body) = exchange(&exact, &long_key, json(br#"{"id":"ok"}"#), 1000).await;
    assert_eq!(result.unwrap().id, "ok");
    assert_eq!(body.len(), 65_536);
    assert!(head
        .lines()
        .any(|v| v == format!("idempotency-key: {long_key}")));
    let decoded: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(decoded["image"], exact);
}

#[tokio::test]
async fn response_shapes_and_legacy_media() {
    for (body, state, name, status) in [
        (
            br#"{"id":"x","status":"running","name":"ok","access_token":null}"#.as_slice(),
            SandboxState::Started,
            Some("ok"),
            Some("running"),
        ),
        (
            br#"{"id":" x ","status":"Running","name":7}"#,
            SandboxState::Unknown,
            None,
            Some("Running"),
        ),
        (
            br#"{"id":"x","status":"future"}"#,
            SandboxState::Unknown,
            None,
            Some("future"),
        ),
        (br#"{"id":"x"}"#, SandboxState::Unknown, None, None),
        (
            br#"{"id":"x","name":{},"status":5}"#,
            SandboxState::Unknown,
            None,
            None,
        ),
    ] {
        let got = exchange("image", "key", response(201, "Content-Type: Application/Problem+JSON; opaque=\"bad\r\nContent-Encoding: IDENTITY\r\n", body), 1000).await.0.unwrap();
        assert_eq!(got.state, state);
        assert_eq!(got.name.as_deref(), name);
        assert_eq!(got.status.as_deref(), status);
    }
    for body in [
        br#"{}"#.as_slice(),
        br#"{"id":42}"#,
        br#"{"id":" \u001c"}"#,
        br#"{"id":"."}"#,
        br#"{"id":".."}"#,
        b"[]",
        br#"{"id":"x","id":"y"}"#,
    ] {
        let err = exchange("image", "key", json(body), 1000)
            .await
            .0
            .unwrap_err();
        assert_eq!(err, Error::InvalidResponse);
    }
    let mut malformed_encoding = b"HTTP/1.1 202 OK\r\nContent-Type: application/json\r\nContent-Encoding: \xff\r\nContent-Length: 10\r\n\r\n".to_vec();
    malformed_encoding.extend_from_slice(br#"{"id":"x"}"#);
    assert_eq!(
        exchange("image", "key", malformed_encoding, 1000)
            .await
            .0
            .unwrap_err(),
        Error::InvalidResponse
    );
    for headers in [
        "", "Content-Type: text/plain\r\n", "Content-Type: application/+json\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json, application/json\r\n", "Content-Type: application/json; p=\"a,b\"\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
    ] {
        let err = exchange("image", "key", response(202, headers, br#"{"id":"x"}"#), 1000).await.0.unwrap_err();
        assert_eq!(err, Error::InvalidResponse, "headers: {headers:?}");
        safe(&err, &[API_KEY, "image", "body-secret"]);
    }
}

#[tokio::test]
async fn status_first_stalled_diagnostics_and_redirects() {
    for status in [307, 308, 400, 401, 409, 429, 503] {
        let (l, base) = listener().await;
        let (destination, target) = listener().await;
        let c = client(&base, 4);
        let (sent, ready) = oneshot::channel();
        let (send_headers, wait_headers) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            sent.send(()).unwrap();
            timeout(WATCH, wait_headers).await.unwrap().unwrap();
            let headers = format!("HTTP/1.1 {status} Error\r\nLocation: {target}/elsewhere\r\nContent-Type: application/json, text/plain\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 999999\r\n\r\n");
            s.write_all(headers.as_bytes()).await.unwrap();
            timeout(WATCH, wait).await.unwrap().unwrap();
            let mut buf = [0; 1];
            let closed = timeout(WATCH, s.read(&mut buf)).await.unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            no_pending(&l).await;
            no_pending(&destination).await;
        });
        let mut call = Box::pin(c.request_sandbox_create_from_image("image-secret", "key-secret"));
        tokio::select! {
            result = &mut call => panic!("finished before response observation: {result:?}"),
            result = timeout(WATCH, ready) => result.unwrap().unwrap(),
        }
        send_headers.send(()).unwrap();
        let err = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        safe(&err, &[API_KEY, "image-secret", "key-secret", &base]);
        drop(call);
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn aggregate_streamed_cap_and_invalid_media_precedence() {
    for (cap, content_type, expected) in [
        (10, "application/json", None),
        (9, "application/json", Some(Error::ResponseTooLarge)),
        (9, "text/plain", Some(Error::ResponseTooLarge)),
        (10, "text/plain", Some(Error::InvalidResponse)),
    ] {
        let (l, base) = listener().await;
        let mut c = client(&base, cap);
        let (observed, mut chunks) = mpsc::unbounded_channel();
        c.test_body_chunk_observer = Some(observed);
        let (release_chunk, wait_chunk) = oneshot::channel();
        let (release_end, wait_end) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 202 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\n{{\"id\"\r\n").as_bytes()).await.unwrap();
            timeout(WATCH, wait_chunk).await.unwrap().unwrap();
            s.write_all(b"5\r\n:\"x\"}\r\n0\r\n\r\n").await.unwrap();
            timeout(WATCH, wait_end).await.unwrap().unwrap();
            no_pending(&l).await;
        });
        let mut call = Box::pin(c.request_sandbox_create_from_image("image", "key"));
        let mut first = 0;
        while first < 5 {
            tokio::select! {
                result = &mut call => panic!("completed before first chunk: {result:?}"),
                n = timeout(WATCH, chunks.recv()) => first += n.unwrap().unwrap(),
            }
        }
        assert_eq!(first, 5);
        release_chunk.send(()).unwrap();
        let result = timeout(WATCH, &mut call).await.unwrap();
        let mut second = 0;
        while second < 5 {
            second += timeout(WATCH, chunks.recv()).await.unwrap().unwrap();
        }
        assert_eq!(second, 5);
        match expected {
            None => assert_eq!(result.unwrap().id, "x"),
            Some(err) => assert_eq!(result.unwrap_err(), err),
        }
        release_end.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn cancellation_after_observed_response_body() {
    let (l, base) = listener().await;
    let mut c = client(&base, 1000);
    let (observed, mut chunks) = mpsc::unbounded_channel();
    c.test_body_chunk_observer = Some(observed);
    let (received, ready) = oneshot::channel();
    let (released, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut s).await;
        assert!(head.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
        assert_eq!(body, br#"{"image":"image","wait_seconds":0}"#);
        s.write_all(b"HTTP/1.1 202 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\":").await.unwrap();
        received.send(()).unwrap();
        timeout(WATCH, wait).await.unwrap().unwrap();
        let mut buf = [0; 1];
        let closed = timeout(WATCH, s.read(&mut buf)).await.unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
        no_pending(&l).await;
    });
    let mut call = Box::pin(c.request_sandbox_create_from_image("image", "key"));
    tokio::select! {
        result = &mut call => panic!("completed before request observed: {result:?}"),
        result = timeout(WATCH, ready) => result.unwrap().unwrap(),
    }
    tokio::select! {
        result = &mut call => panic!("completed before body observed: {result:?}"),
        n = timeout(WATCH, chunks.recv()) => assert!(n.unwrap().is_some_and(|n| n > 0)),
    }
    drop(call);
    released.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}
