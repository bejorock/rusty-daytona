use super::*;
use crate::DaytonaConfig;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
const MEDIA: &str = "Content-Type: application/json\r\n";
const MINIMAL: &[u8] = br#"{"id":"","lifecycle_policy":{}}"#;

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
fn client(url: &str, key: &str, deadline: Duration, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(url.into()),
        },
        deadline,
        cap,
    )
    .unwrap()
}
async fn request(s: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut b = [0; 2048];
    loop {
        let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
        assert!(n > 0);
        data.extend_from_slice(&b[..n]);
        if data.windows(4).any(|x| x == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8(data).unwrap();
    assert!(text.ends_with("\r\n\r\n"));
    text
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
async fn quiet(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
fn header<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.lines()
        .filter_map(|x| x.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(key).then_some(v.trim()))
}
async fn exchange(
    id: &str,
    wire: Vec<u8>,
    cap: usize,
) -> (Result<SandboxLifecycle, Error>, String) {
    let (l, url) = listener().await;
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let h = request(&mut s).await;
        let _ = s.write_all(&wire).await;
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
        h
    });
    let c = client(&url, "key-private", WATCH, cap);
    let r = timeout(WATCH, c.reset_sandbox_idle_timer(id))
        .await
        .unwrap();
    release.send(()).unwrap();
    (r, timeout(WATCH, server).await.unwrap().unwrap())
}
async fn body(raw: &[u8]) -> Result<SandboxLifecycle, Error> {
    exchange("id-private", reply(200, MEDIA, raw), 100_000)
        .await
        .0
}
async fn value(v: Value) -> Result<SandboxLifecycle, Error> {
    body(&serde_json::to_vec(&v).unwrap()).await
}
fn invalid(r: Result<SandboxLifecycle, Error>) {
    assert_eq!(r, Err(Error::InvalidResponse));
}
fn policy(key: &str, val: Value) -> Value {
    json!({"id":"different-id", "lifecycle_policy":{key:val}})
}

#[tokio::test]
async fn wire_and_validation() {
    let (r, h) = exchange(" /%?#雪 ", reply(200, MEDIA, MINIMAL), 100_000).await;
    assert!(r.is_ok());
    assert_eq!(
        h.lines().next().unwrap(),
        "POST /prefix/sandboxes/%20%2F%25%3F%23%E9%9B%AA%20/reset-idle-timer HTTP/1.1"
    );
    for (k, v) in [
        ("authorization", "Bearer key-private"),
        ("accept", "application/json"),
        ("accept-encoding", "identity"),
        ("x-daytona-source", "sdk-rust"),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(header(&h, k), Some(v));
    }
    assert_eq!(header(&h, "content-type"), None);
    assert!(!h.contains("toolbox"));
    let (l, url) = listener().await;
    let c = client(&url, "key-private", WATCH, 100_000);
    for id in ["", " \t\n\u{1c}", ".", ".."] {
        assert_eq!(
            c.reset_sandbox_idle_timer(id).await,
            Err(Error::InvalidSandboxId)
        );
    }
    let pending = c.reset_sandbox_idle_timer("valid");
    quiet(&l).await;
    drop(pending);
    for (id, encoded) in [(".x", ".x"), ("...", "..."), (" . ", "%20.%20")] {
        let (_, h) = exchange(id, reply(200, MEDIA, MINIMAL), 100_000).await;
        assert!(h.starts_with(&format!(
            "POST /prefix/sandboxes/{encoded}/reset-idle-timer "
        )));
    }
}

#[tokio::test]
async fn isolated_clients() {
    let (a, au) = listener().await;
    let (b, bu) = listener().await;
    let ca = client(&au, "first-key", WATCH, 100_000);
    let cb = client(&bu, "second-key", WATCH, 100_000);
    async fn serve(l: TcpListener) -> String {
        let (mut s, _) = l.accept().await.unwrap();
        let h = request(&mut s).await;
        s.write_all(&reply(200, MEDIA, MINIMAL)).await.unwrap();
        quiet(&l).await;
        h
    }
    let sa = tokio::spawn(serve(a));
    let sb = tokio::spawn(serve(b));
    let (ra, rb) = tokio::join!(
        ca.reset_sandbox_idle_timer("a"),
        cb.reset_sandbox_idle_timer("b")
    );
    assert!(ra.is_ok() && rb.is_ok());
    let (ha, hb) = (sa.await.unwrap(), sb.await.unwrap());
    assert!(ha.starts_with("POST /prefix/sandboxes/a/"));
    assert!(hb.starts_with("POST /prefix/sandboxes/b/"));
    assert_eq!(header(&ha, "authorization"), Some("Bearer first-key"));
    assert_eq!(header(&hb, "authorization"), Some("Bearer second-key"));
    assert_eq!(
        DaytonaClient::new(DaytonaConfig {
            api_key: Some(String::new()),
            api_url: Some(au)
        })
        .unwrap_err(),
        Error::InvalidConfig
    );
}

#[tokio::test]
async fn projection_and_privacy() {
    let empty = body(MINIMAL).await.unwrap();
    assert_eq!(
        (
            empty.timeout_seconds(),
            empty.idle_expiry_seconds(),
            empty.on_timeout(),
            empty.on_idle_timeout(),
            empty.last_activity_source(),
            empty.timeout_at(),
            empty.idle_timeout_at(),
            empty.last_activity_at()
        ),
        (None, None, None, None, None, None, None, None)
    );
    let v = json!({"id":"different", "extra":"ignored", "lifecycle_policy":{"timeout_seconds":-2147483648_i64,"idle_expiry_seconds":2147483647_i64,"on_timeout":"","on_idle_timeout":"unknown-sensitive","last_activity_source":"source-sensitive","timeout_at":"9999-12-31t23:59:59.123456789012z","idle_timeout_at":"0001-01-01T00:00:00+23:59","last_activity_at":"2000-02-29T12:34:56-23:59","lifecycle_policy":{"timeout_seconds":"ignored-bad","timeout_at":false}}});
    let got = value(v).await.unwrap();
    assert_eq!(
        (got.timeout_seconds(), got.idle_expiry_seconds()),
        (Some(i32::MIN), Some(i32::MAX))
    );
    assert_eq!(
        (
            got.on_timeout(),
            got.on_idle_timeout(),
            got.last_activity_source()
        ),
        (
            Some(""),
            Some("unknown-sensitive"),
            Some("source-sensitive")
        )
    );
    assert_eq!(got.timeout_at(), Some("9999-12-31t23:59:59.123456789012z"));
    assert_eq!(got.idle_timeout_at(), Some("0001-01-01T00:00:00+23:59"));
    assert_eq!(got.last_activity_at(), Some("2000-02-29T12:34:56-23:59"));
    assert_eq!(got, got.clone());
    assert_ne!(got, empty);
    assert_eq!(format!("{got:?}"), "SandboxLifecycle([REDACTED])");
    assert_eq!(format!("{empty:?}"), "SandboxLifecycle([REDACTED])");
    let nulls = json!({"id":"","lifecycle_policy":{"timeout_seconds":null,"idle_expiry_seconds":null,"on_timeout":null,"on_idle_timeout":null,"last_activity_source":null,"timeout_at":null,"idle_timeout_at":null,"last_activity_at":null}});
    assert_eq!(value(nulls).await.unwrap(), empty);
    for raw in [
        br#"{"id":"","lifecycle_policy":{"timeout_seconds":-0,"idle_expiry_seconds":0}}"#
            .as_slice(),
        br#"{"id":"","lifecycle_policy":{"timeout_seconds":0,"idle_expiry_seconds":-0}}"#
            .as_slice(),
    ] {
        let v = body(raw).await.unwrap();
        assert_eq!(
            (v.timeout_seconds(), v.idle_expiry_seconds()),
            (Some(0), Some(0))
        );
    }
}

#[tokio::test]
async fn envelope_and_field_matrix() {
    for v in [
        json!(null),
        json!([]),
        json!({}),
        json!({"id":null,"lifecycle_policy":{}}),
        json!({"id":0,"lifecycle_policy":{}}),
        json!({"id":""}),
        json!({"id":"","lifecycle_policy":null}),
        json!({"id":"","lifecycle_policy":[]}),
    ] {
        invalid(value(v).await);
    }
    for field in ["timeout_seconds", "idle_expiry_seconds"] {
        for number in [i32::MIN, -1, 0, i32::MAX] {
            let got = value(policy(field, json!(number))).await.unwrap();
            let actual = if field == "timeout_seconds" {
                got.timeout_seconds()
            } else {
                got.idle_expiry_seconds()
            };
            assert_eq!(actual, Some(number));
        }
        for val in [
            json!(true),
            json!("1"),
            json!([]),
            json!({}),
            json!(2147483648_i64),
            json!(-2147483649_i64),
        ] {
            invalid(value(policy(field, val)).await);
        }
        for raw in ["1.0", "1e0", "-0.0", "0e0"] {
            invalid(
                body(
                    format!("{{\"id\":\"\",\"lifecycle_policy\":{{\"{field}\":{raw}}}}}")
                        .as_bytes(),
                )
                .await,
            );
        }
    }
    for field in [
        "on_timeout",
        "on_idle_timeout",
        "last_activity_source",
        "timeout_at",
        "idle_timeout_at",
        "last_activity_at",
    ] {
        for v in [json!(true), json!(1), json!([]), json!({})] {
            invalid(value(policy(field, v)).await);
        }
    }
    invalid(value(json!({"id":"","lifecycle_policy":{"timeout_seconds":"bad","lifecycle_policy":{"timeout_seconds":1}}})).await);
}

#[tokio::test]
async fn timestamp_rules() {
    let valid = [
        "0001-01-01t00:00:00z",
        "9999-12-31T23:59:59+23:59",
        "2000-02-29T01:02:03.12345678901234567890-23:59",
    ];
    let bad = [
        "0000-01-01T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2024-02-30T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:00:60Z",
        "2024-01-01T00:00:00+24:00",
        "2024-01-01T00:00:00+00:60",
        "2024-01-01T00:00:00",
        " 2024-01-01T00:00:00Z",
        "２０２４-01-01T00:00:00Z",
        "2024-01-01T00:00:00.Z",
    ];
    for field in ["timeout_at", "idle_timeout_at", "last_activity_at"] {
        for s in valid {
            let got = value(policy(field, json!(s))).await.unwrap();
            let actual = match field {
                "timeout_at" => got.timeout_at(),
                "idle_timeout_at" => got.idle_timeout_at(),
                _ => got.last_activity_at(),
            };
            assert_eq!(actual, Some(s));
        }
        for s in bad {
            invalid(value(policy(field, json!(s))).await);
        }
    }
}

#[tokio::test]
async fn transport_media_strict_json_and_cap() {
    for (headers,good) in [("Content-Type: Application/JSON; charset=\"utf-8\"\r\n",true),("Content-Type: application/problem+json\r\nContent-Encoding: Identity\r\n",true),("",false),("Content-Type: text/plain\r\n",false),("Content-Type: application/json\r\nContent-Type: application/json\r\n",false),("Content-Type: application/json; x=\"unterminated\r\n",false),("Content-Type: application/json\r\nContent-Encoding: gzip\r\n",false),("Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",false),("Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",false)] { let r=exchange("id",reply(200,headers,MINIMAL),100_000).await.0; assert_eq!(r.is_ok(),good); if !good { invalid(r); } }
    for status in [200, 201] {
        assert!(exchange("id", reply(status, MEDIA, MINIMAL), 100_000)
            .await
            .0
            .is_ok());
    }
    invalid(exchange("id", reply(204, MEDIA, b""), 100_000).await.0);
    let deep = format!(
        "{{\"id\":\"\",\"lifecycle_policy\":{{}},\"extra\":{}0{}}}",
        "[".repeat(140),
        "]".repeat(140)
    );
    let cases: Vec<Vec<u8>> = vec![
        b"\xff".to_vec(),
        b"{} trailing".to_vec(),
        b"{".to_vec(),
        br#"{"id":"","lifecycle_policy":{},"x":{"a":1,"a":2}}"#.to_vec(),
        br#"{"id":"","lifecycle_policy":{},"x":1e9999}"#.to_vec(),
        br#"{"id":"","lifecycle_policy":{},"x":NaN}"#.to_vec(),
        deep.into_bytes(),
    ];
    for b in cases {
        invalid(body(&b).await);
    }
    invalid(body(&[0x1f, 0x8b, 0x08, 0x00]).await);
    let prefix = br#"{"id":"","lifecycle_policy":{},"extra":""#;
    let suffix = b"\"}";
    for size in [65_536, 65_537] {
        let mut b = prefix.to_vec();
        b.extend(std::iter::repeat_n(
            b'x',
            size - prefix.len() - suffix.len(),
        ));
        b.extend_from_slice(suffix);
        let result = exchange("id", reply(200, MEDIA, &b), 100_000).await.0;
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(Error::ResponseTooLarge));
        }
    }
    assert_eq!(
        exchange("id", reply(200, MEDIA, MINIMAL), MINIMAL.len() - 1)
            .await
            .0,
        Err(Error::ResponseTooLarge)
    );
}

#[tokio::test]
async fn status_first_and_direct_echo() {
    for status in [301, 401, 403, 404, 409, 429, 500] {
        let (l, url) = listener().await;
        let (sent, seen) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: /redirect-private\r\nContent-Type: text/plain\r\nContent-Length: 999999\r\n\r\n").as_bytes()).await.unwrap();
            sent.send(()).unwrap();
            released.await.unwrap();
            quiet(&l).await;
        });
        let c = client(&url, "key-private", WATCH, 100_000);
        let r = c.reset_sandbox_idle_timer("id-private").await;
        seen.await.unwrap();
        assert_eq!(r, Err(Error::HttpStatus { status }));
        release.send(()).unwrap();
        server.await.unwrap();
    }
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 99999\r\n\r\n")
            .await
            .unwrap();
        quiet(&l).await;
    });
    let c = client(&url, "key-private", WATCH, 100_000);
    let response = c
        .platform_json_request(reqwest::Method::GET, url)
        .send()
        .await
        .unwrap();
    assert_eq!(
        c.decode_sandbox_lifecycle_echo(response).await,
        Err(Error::HttpStatus { status: 409 })
    );
    server.await.unwrap();
}

#[tokio::test]
async fn disconnect_privacy() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        )
        .await
        .unwrap();
        drop(s);
        quiet(&l).await;
    });
    let c = client(&url, "key-private", WATCH, 100_000);
    let e = c.reset_sandbox_idle_timer("id-private").await.unwrap_err();
    assert_eq!(e, Error::Transport);
    server.await.unwrap();
    for e in [
        e,
        Error::InvalidSandboxId,
        Error::InvalidResponse,
        Error::ResponseTooLarge,
        Error::Timeout,
        Error::HttpStatus { status: 409 },
    ] {
        let text = format!("{e:?} {e} {:?}", std::error::Error::source(&e));
        for secret in [
            "id-private",
            "key-private",
            url.as_str(),
            "body-private",
            "unknown-sensitive",
        ] {
            assert!(!text.contains(secret));
        }
    }
}

#[tokio::test]
async fn cancellation_and_deadline_at_headers_and_body() {
    for body_phase in [false, true] {
        for cancel in [false, true] {
            let (l, url) = listener().await;
            let (ready, observed) = oneshot::channel();
            let (end, ended) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                request(&mut s).await;
                if body_phase {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                }
                ready.send(()).unwrap();
                let mut b = [0; 1];
                let read = timeout(Duration::from_secs(120), s.read(&mut b))
                    .await
                    .unwrap();
                assert!(matches!(read, Ok(0) | Err(_)));
                ended.await.unwrap();
                quiet(&l).await;
            });
            let mut c = client(
                &url,
                "key-private",
                if cancel {
                    WATCH
                } else {
                    Duration::from_secs(30)
                },
                100_000,
            );
            let (chunk_sender, mut chunk_observed) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunk_sender);
            let task = tokio::spawn(async move { c.reset_sandbox_idle_timer("id-private").await });
            observed.await.unwrap();
            if body_phase {
                assert_eq!(
                    timeout(WATCH, chunk_observed.recv()).await.unwrap(),
                    Some(1)
                );
            }
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(31)).await;
                assert_eq!(
                    timeout(WATCH, task).await.unwrap().unwrap(),
                    Err(Error::Timeout)
                );
                tokio::time::resume();
            }
            end.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn chunked_actual_bytes_cross_cap() {
    let prefix = br#"{"id":"","lifecycle_policy":{},"extra":""#;
    let suffix = b"\"}";
    for size in [65_536, 65_537] {
        let (l, url) = listener().await;
        let (release, released) = oneshot::channel();
        let mut payload = prefix.to_vec();
        payload.resize(size - suffix.len(), b'x');
        payload.extend_from_slice(suffix);
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
            for part in payload.chunks(4096) {
                s.write_all(format!("{:X}\r\n", part.len()).as_bytes())
                    .await
                    .unwrap();
                s.write_all(part).await.unwrap();
                s.write_all(b"\r\n").await.unwrap();
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
            released.await.unwrap();
            quiet(&l).await;
        });
        let c = client(&url, "key-private", WATCH, 100_000);
        let result = c.reset_sandbox_idle_timer("id-private").await;
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(Error::ResponseTooLarge));
        }
        release.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn actual_error_privacy() {
    fn check(e: &Error) {
        let mut text = format!("{e:?} {e}");
        let mut source = std::error::Error::source(e);
        while let Some(cause) = source {
            text.push_str(&format!(" {cause:?} {cause}"));
            source = cause.source();
        }
        for secret in [
            "key-private",
            "id-private",
            "body-private",
            "action-private",
            "127.0.0.1",
        ] {
            assert!(!text.contains(secret));
        }
    }
    let malformed =
        br#"{"id":"body-private","lifecycle_policy":{"on_timeout":true},"extra":"action-private"}"#;
    for wire in [reply(200, MEDIA, malformed), reply(409, MEDIA, malformed)] {
        let e = exchange("id-private", wire, 100_000).await.0.unwrap_err();
        check(&e);
    }
    let e = exchange("id-private", reply(200, MEDIA, malformed), 1)
        .await
        .0
        .unwrap_err();
    check(&e);
    let (l, url) = listener().await;
    let c = client(&url, "key-private", WATCH, 100_000);
    let e = c.reset_sandbox_idle_timer(" \u{1c}").await.unwrap_err();
    check(&e);
    quiet(&l).await;
}
