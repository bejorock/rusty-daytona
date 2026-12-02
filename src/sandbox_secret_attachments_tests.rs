use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(15);
const QUIET: Duration = Duration::from_secs(1);
const OK: &[u8] = br#"{"secrets":[],"desired_revision":1}"#;
const HEADERS: &str = "Content-Type: application/json\r\nETag: tag\r\n";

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
async fn request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 1024];
    while !data.ends_with(b"\r\n\r\n") {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        assert!(data.len() < 16384);
    }
    String::from_utf8(data).unwrap()
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
async fn quiet(l: &TcpListener) {
    tokio::time::pause();
    let result = timeout(QUIET, l.accept()).await;
    tokio::time::resume();
    assert!(result.is_err());
}
fn header<'a>(request: &'a str, key: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(key).then_some(v.trim()))
}
async fn exchange(
    id: &str,
    wire: Vec<u8>,
    cap: usize,
) -> (Result<SandboxSecretsInfo, Error>, String) {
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
    let c = client(&url, "platform-secret", WATCH, cap);
    let r = timeout(WATCH, c.get_sandbox_secrets(id)).await.unwrap();
    release.send(()).unwrap();
    let h = timeout(WATCH, server).await.unwrap().unwrap();
    (r, h)
}
async fn body(raw: &[u8]) -> Result<SandboxSecretsInfo, Error> {
    exchange("private-id", response(200, HEADERS, raw), 100_000)
        .await
        .0
}
fn invalid(result: Result<SandboxSecretsInfo, Error>) {
    assert_eq!(result, Err(Error::InvalidResponse));
}

#[tokio::test]
async fn request_wire_id_and_independent_clients() {
    let (r, h) = exchange(" /%?#雪 ", response(200, HEADERS, OK), 100_000).await;
    assert!(r.is_ok());
    assert_eq!(
        h.lines().next().unwrap(),
        "GET /prefix/sandboxes/%20%2F%25%3F%23%E9%9B%AA%20/secrets HTTP/1.1"
    );
    for (name, expected) in [
        ("authorization", "Bearer platform-secret"),
        ("accept", "application/json"),
        ("accept-encoding", "identity"),
        ("x-daytona-source", "sdk-rust"),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(header(&h, name), Some(expected));
    }
    assert_eq!(header(&h, "content-type"), None);
    assert_eq!(header(&h, "if-match"), None);
    assert!(!h.to_ascii_lowercase().contains("toolbox"));
    let (l, url) = listener().await;
    let c = client(&url, "independent-secret", WATCH, 100_000);
    for id in ["", " \t\n\u{1c}", ".", ".."] {
        assert_eq!(
            c.get_sandbox_secrets(id).await,
            Err(Error::InvalidSandboxId)
        );
    }
    quiet(&l).await;
    let (a, au) = listener().await;
    let (b, bu) = listener().await;
    let ca = client(&au, "key-a", WATCH, 100_000);
    let cb = client(&bu, "key-b", WATCH, 100_000);
    async fn serve(l: TcpListener, release: oneshot::Receiver<()>) -> String {
        let (mut s, _) = l.accept().await.unwrap();
        let h = request(&mut s).await;
        s.write_all(&response(200, HEADERS, OK)).await.unwrap();
        release.await.unwrap();
        quiet(&l).await;
        h
    }
    let (ra, xa) = oneshot::channel();
    let (rb, xb) = oneshot::channel();
    let sa = tokio::spawn(serve(a, xa));
    let sb = tokio::spawn(serve(b, xb));
    let (aa, bb) = tokio::join!(ca.get_sandbox_secrets("a"), cb.get_sandbox_secrets("b"));
    assert!(aa.is_ok() && bb.is_ok());
    ra.send(()).unwrap();
    let ha = sa.await.unwrap();
    rb.send(()).unwrap();
    let hb = sb.await.unwrap();
    assert!(ha.starts_with("GET /prefix/sandboxes/a/secrets "));
    assert!(hb.starts_with("GET /prefix/sandboxes/b/secrets "));
    assert_eq!(header(&ha, "authorization"), Some("Bearer key-a"));
    assert_eq!(header(&hb, "authorization"), Some("Bearer key-b"));
}

#[tokio::test]
async fn status_etag_and_envelope_order() {
    for status in [400, 401, 403, 404, 409, 500, 302] {
        let (r, _) = exchange(
            "private-id",
            response(
                status,
                "ETag: a\r\nETag: b\r\nLocation: /redirect\r\n",
                b"bad",
            ),
            4,
        )
        .await;
        assert_eq!(r, Err(Error::HttpStatus { status }));
    }
    for h in [
        "",
        "ETag: \r\n",
        "ETag: x\r\nETag: x\r\n",
        "ETag: bad\tvalue\r\n",
    ] {
        invalid(exchange("id", response(200, h, b"bad"), 100_000).await.0);
    }
    for tag in ["W/\"weak\"", "a,b"] {
        let h = format!("ETag: {tag}\r\nContent-Type: application/json\r\n");
        assert_eq!(
            exchange("id", response(200, &h, OK), 100_000)
                .await
                .0
                .unwrap()
                .etag(),
            tag
        );
    }
    invalid(exchange("id", response(204, HEADERS, b""), 100_000).await.0);
    invalid(body(b"{}").await);
    invalid(body(b"").await);
}

#[tokio::test]
async fn projection_and_shapes() {
    let raw = r#"{"secrets":["name-secret","","name-secret","雪"],"desired_revision":-3,"applied_revision":-8,"capture_unresolved_count":-2,"status":"status-secret","error":"error-secret","capture_status":"","unknown":{"secret":"unknown-secret"}}"#;
    let (r, _) = exchange(
        "id-secret",
        response(
            200,
            "Content-Type: application/json\r\nETag: etag-secret\r\n",
            raw.as_bytes(),
        ),
        100_000,
    )
    .await;
    let v = r.unwrap();
    assert_eq!(v.expose_secrets(), ["name-secret", "", "name-secret", "雪"]);
    assert_eq!(
        (
            v.desired_revision(),
            v.applied_revision(),
            v.capture_unresolved_count()
        ),
        (-3, Some(-8), Some(-2))
    );
    assert_eq!(
        (v.status(), v.error(), v.capture_status(), v.etag()),
        (
            Some("status-secret"),
            Some("error-secret"),
            Some(""),
            "etag-secret"
        )
    );
    assert_eq!(format!("{v:?}"), "SandboxSecretsInfo([REDACTED])");
    let printed = format!("{:?}", Ok::<_, Error>(&v));
    for secret in [
        "name-secret",
        "status-secret",
        "error-secret",
        "etag-secret",
        "unknown-secret",
        "id-secret",
        "platform-secret",
    ] {
        assert!(!printed.contains(secret));
    }
    let v = body(br#"{"secrets":[],"desired_revision":0,"applied_revision":null,"capture_unresolved_count":null,"status":{},"error":7,"capture_status":false}"#).await.unwrap();
    assert!(v.expose_secrets().is_empty());
    assert_eq!(
        (
            v.applied_revision(),
            v.capture_unresolved_count(),
            v.status(),
            v.error(),
            v.capture_status()
        ),
        (None, None, None, None, None)
    );
    let empty_strings =
        body(br#"{"secrets":[],"desired_revision":0,"status":"","error":"","capture_status":""}"#)
            .await
            .unwrap();
    assert_eq!(
        (
            empty_strings.status(),
            empty_strings.error(),
            empty_strings.capture_status()
        ),
        (Some(""), Some(""), Some(""))
    );
    let v = body(OK).await.unwrap();
    assert_eq!(
        (
            v.applied_revision(),
            v.capture_unresolved_count(),
            v.status(),
            v.error(),
            v.capture_status()
        ),
        (None, None, None, None, None)
    );
    for raw in [
        "null",
        "[]",
        "{}",
        r#"{"desired_revision":1}"#,
        r#"{"secrets":null,"desired_revision":1}"#,
        r#"{"secrets":{},"desired_revision":1}"#,
        r#"{"secrets":["ok",1],"desired_revision":1}"#,
        r#"{"secrets":[]}"#,
        r#"{"secrets":[],"desired_revision":null}"#,
        r#"{"secrets":[],"desired_revision":"1"}"#,
        r#"{"secrets":[],"desired_revision":1,"applied_revision":false}"#,
        r#"{"secrets":[],"desired_revision":1,"capture_unresolved_count":{}}"#,
    ] {
        invalid(body(raw.as_bytes()).await);
    }
}

#[tokio::test]
async fn lexical_integers_each_path() {
    for key in [
        "desired_revision",
        "applied_revision",
        "capture_unresolved_count",
    ] {
        for (token, valid, expected) in [
            ("-0", true, Some(0)),
            ("-9", true, Some(-9)),
            ("9223372036854775807", true, Some(i64::MAX)),
            ("-9223372036854775808", true, Some(i64::MIN)),
            ("9223372036854775808", false, None),
            ("-9223372036854775809", false, None),
            ("true", false, None),
            ("1.0", false, None),
            ("1e0", false, None),
            ("\"1\"", false, None),
            ("null", key != "desired_revision", None),
        ] {
            let raw = if key == "desired_revision" {
                format!(r#"{{"secrets":[],"desired_revision":{token}}}"#)
            } else {
                format!(r#"{{"secrets":[],"desired_revision":1,"{key}":{token}}}"#)
            };
            let result = body(raw.as_bytes()).await;
            assert_eq!(result.is_ok(), valid, "key={key} token={token}");
            if let Ok(v) = result {
                let actual = match key {
                    "desired_revision" => Some(v.desired_revision()),
                    "applied_revision" => v.applied_revision(),
                    _ => v.capture_unresolved_count(),
                };
                assert_eq!(actual, expected);
            }
        }
    }
    assert!(body(br#"{"secrets":[],"desired_revision":1,"nested":{"desired_revision":1.5,"applied_revision":1e0,"capture_unresolved_count":-0.5}}"#).await.is_ok());
}
#[tokio::test]
async fn media_encoding_and_strict_document() {
    for h in [
        "ETag: x\r\n",
        "ETag: x\r\nContent-Type: text/plain\r\n",
        "ETag: x\r\nContent-Type: application/json\r\nContent-Type: application/json\r\n",
        "ETag: x\r\nContent-Type: application/json; bad\r\n",
        "ETag: x\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "ETag: x\r\nContent-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
        "ETag: x\r\nContent-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
    ] { invalid(exchange("id", response(200, h, OK), 100_000).await.0); }
    // A gzip member, not merely a JSON document labeled as compressed.
    let gzip = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    invalid(
        exchange(
            "id",
            response(
                200,
                "ETag: x\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &gzip,
            ),
            100_000,
        )
        .await
        .0,
    );
    assert!(exchange("id", response(200, "ETag: x\r\nContent-Type: application/json; charset=utf-8\r\nContent-Encoding: identity\r\n", OK), 100_000).await.0.is_ok());
    let deep = format!(
        "{{\"secrets\":[],\"desired_revision\":1,\"x\":{}0{}}}",
        "[".repeat(130),
        "]".repeat(130)
    );
    for raw in [
        b"\xff".as_slice(),
        br#"{"secrets":[],"desired_revision":1,"x":{"dup":1,"dup":2}}"#,
        br#"{"secrets":[],"desired_revision":1} {}"#,
        br#"{"secrets":[],"desired_revision":1,"x":1e9999}"#,
        format!(
            "{{\"secrets\":[],\"desired_revision\":1,\"x\":{}}}",
            "9".repeat(400)
        )
        .as_bytes(),
        deep.as_bytes(),
    ] {
        invalid(body(raw).await);
    }
}

fn sized(n: usize) -> Vec<u8> {
    let prefix = b"{\"secrets\":[],\"desired_revision\":1,\"padding\":\"";
    let suffix = b"\"}";
    let mut body = prefix.to_vec();
    body.extend(std::iter::repeat_n(b'x', n - prefix.len() - suffix.len()));
    body.extend_from_slice(suffix);
    body
}
fn chunked(body: &[u8], misleading: bool) -> Vec<u8> {
    // No Content-Length: actual aggregate chunk bytes determine the cap.
    // An unrelated extension is legal and does not affect the payload.
    let ext = if misleading { ";length=1" } else { "" };
    let mut out = format!(
        "HTTP/1.1 200 Test\r\n{HEADERS}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    for chunk in body.chunks(8192) {
        out.extend_from_slice(format!("{:x}{ext}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}
#[tokio::test]
async fn streamed_caps_including_lower_client_cap() {
    for chunked_wire in [false, true] {
        for (size, succeeds) in [(65536, true), (65537, false)] {
            let payload = sized(size);
            let wire = if chunked_wire {
                chunked(&payload, true)
            } else {
                response(200, HEADERS, &payload)
            };
            let result = exchange("id", wire, 100_000).await.0;
            if succeeds {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err(Error::ResponseTooLarge));
            }
        }
    }
    // Declared larger than actual: the cap is crossed by received bytes before EOF.
    let payload = sized(65537);
    let mut wire = format!(
        "HTTP/1.1 200 Test\r\n{HEADERS}Content-Length: 999999\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    wire.extend_from_slice(&payload);
    assert_eq!(
        exchange("id", wire, 100_000).await.0,
        Err(Error::ResponseTooLarge)
    );
    assert!(exchange("id", chunked(&sized(128), false), 128)
        .await
        .0
        .is_ok());
    assert_eq!(
        exchange("id", chunked(&sized(129), false), 128).await.0,
        Err(Error::ResponseTooLarge)
    );
}

#[tokio::test]
async fn status_and_etag_do_not_wait_for_body() {
    for headers in [
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 1000\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n",
        "HTTP/1.1 200 OK\r\nETag: a\r\nETag: b\r\nContent-Length: 1000\r\n\r\n",
    ] {
        let (l, url) = listener().await;
        let (sent, received) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(headers.as_bytes()).await.unwrap();
            sent.send(()).unwrap();
            released.await.unwrap();
            quiet(&l).await;
        });
        let c = client(&url, "platform-secret", WATCH, 100_000);
        let call = tokio::spawn(async move { c.get_sandbox_secrets("id").await });
        timeout(WATCH, received).await.unwrap().unwrap();
        let r = timeout(WATCH, call).await.unwrap().unwrap();
        if headers.contains("403") {
            assert_eq!(r, Err(Error::HttpStatus { status: 403 }));
        } else {
            invalid(r);
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

// The server signals each phase before cancellation or logical clock advancement.
#[tokio::test]
async fn phase_synchronized_timeout_and_cancellation() {
    for mid_body in [false, true] {
        for cancel in [false, true] {
            let (l, url) = listener().await;
            let (phase, observed) = oneshot::channel();
            let (release, released) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                request(&mut s).await;
                if mid_body {
                    s.write_all(format!("HTTP/1.1 200 OK\r\n{HEADERS}Content-Length: 1000\r\n\r\n{{\"secrets\":[],\"desired_revision\":").as_bytes()).await.unwrap();
                }
                phase.send(()).unwrap();
                let mut byte = [0; 1];
                let read = s.read(&mut byte).await;
                assert!(matches!(read, Ok(0) | Err(_)));
                released.await.unwrap();
                quiet(&l).await;
            });
            let mut c = client(&url, "platform-secret", Duration::from_secs(30), 100_000);
            let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunk_tx);
            let call = tokio::spawn(async move { c.get_sandbox_secrets("private-id").await });
            observed.await.unwrap();
            if mid_body {
                assert!(chunk_rx.recv().await.unwrap() > 0);
            }
            if cancel {
                call.abort();
                assert!(call.await.unwrap_err().is_cancelled());
            } else {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(31)).await;
                assert_eq!(
                    timeout(WATCH, call).await.unwrap().unwrap(),
                    Err(Error::Timeout)
                );
                tokio::time::resume();
            }
            release.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn real_error_surfaces_redact_sensitive_material() {
    let cases = [
        response(403, "ETag: etag-secret\r\n", b"body-secret"),
        response(
            200,
            "ETag: etag-secret\r\nETag: second-secret\r\n",
            b"body-secret",
        ),
        response(
            200,
            "ETag: etag-secret\r\nContent-Type: application/json\r\n",
            b"body-secret",
        ),
    ];
    for wire in cases {
        let (l, url) = listener().await;
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&wire).await.unwrap();
            released.await.unwrap();
            quiet(&l).await;
        });
        let c = client(&url, "platform-secret", WATCH, 100_000);
        let err = c.get_sandbox_secrets("id-secret").await.unwrap_err();
        let printed = format!("{err} {err:?}");
        for secret in [
            "platform-secret",
            "id-secret",
            "etag-secret",
            "second-secret",
            "body-secret",
            url.as_str(),
        ] {
            assert!(!printed.contains(secret));
        }
        release.send(()).unwrap();
        server.await.unwrap();
    }
    let (l, url) = listener().await;
    let c = client(&url, "platform-secret", WATCH, 100_000);
    let err = c.get_sandbox_secrets(" \t").await.unwrap_err();
    let printed = format!("{err} {err:?}");
    assert!(!printed.contains("platform-secret") && !printed.contains(&url));
    quiet(&l).await;
}
