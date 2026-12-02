use super::*;
use crate::DaytonaConfig;
use serde::ser::{Error as _, SerializeSeq, Serializer};
use std::{io::ErrorKind, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(20);
const KEY: &str = "capture-key-marker";
const ID: &str = "capture-id-marker";
const NAME: &str = "capture-name-marker";

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, base)
}

fn client(base: &str, key: &str, deadline: Duration, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(base.into()),
        },
        deadline,
        cap,
    )
    .unwrap()
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let end = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(pos) = data.windows(4).position(|x| x == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8(data[..end].to_vec()).unwrap();
    let length: usize = header(&headers, "content-length").unwrap().parse().unwrap();
    while data.len() - end < length {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
    }
    assert_eq!(data.len() - end, length);
    (headers, data[end..].to_vec())
}

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}

fn no_extra(listener: TcpListener) {
    let listener = listener.into_std().unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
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

async fn exchange(
    id: &str,
    name: &str,
    response: Vec<u8>,
    cap: usize,
) -> (
    Result<SandboxSnapshotCaptureAccepted, Error>,
    String,
    Vec<u8>,
) {
    let (listener, base) = listen().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let (headers, body) = read_request(&mut stream).await;
        let _ = stream.write_all(&response).await;
        (listener, headers, body)
    });
    let result = timeout(
        WATCH,
        client(&base, KEY, WATCH, cap).request_sandbox_snapshot_capture(id, name),
    )
    .await
    .unwrap();
    let (listener, headers, body) = timeout(WATCH, server).await.unwrap().unwrap();
    no_extra(listener);
    (result, headers, body)
}

fn redact(error: &Error, base: &str) {
    for text in [format!("{error}"), format!("{error:?}")] {
        for secret in [KEY, ID, NAME, base, "response-marker"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}

#[tokio::test]
async fn wire_projection_and_headers() {
    let name = " \"\\\n\u{1c}雪 ";
    let response = reply(
        202,
        "Content-Type: application/json\r\nLocation: http://127.0.0.1:9/response-marker\r\n",
        r#"{"id":" snapshot /%?#雪 ","status":{"ignored":true},"extra":"response-marker"}"#
            .as_bytes(),
    );
    let (result, headers, body) = exchange(" /%?#雪 ", name, response, 100_000).await;
    let ack = result.unwrap();
    assert_eq!(ack.expose_snapshot_id(), " snapshot /%?#雪 ");
    assert_eq!(
        format!("{ack:?}"),
        "SandboxSnapshotCaptureAccepted([REDACTED])"
    );
    assert!(headers
        .starts_with("POST /prefix/sandboxes/%20%2F%25%3F%23%E9%9B%AA%20/snapshots HTTP/1.1\r\n"));
    for (key, value) in [
        ("authorization", "Bearer capture-key-marker"),
        ("content-type", "application/json"),
        ("accept", "application/json"),
        ("accept-encoding", "identity"),
        ("x-daytona-source", "sdk-rust"),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(header(&headers, key), Some(value));
    }
    for key in ["idempotency-key", "x-daytona-region", "region"] {
        assert_eq!(header(&headers, key), None);
    }
    assert_eq!(
        body,
        serde_json::to_vec(&serde_json::json!({"name":name})).unwrap()
    );
}

#[tokio::test]
async fn validation_and_boundaries() {
    let (listener, base) = listen().await;
    let c = client(&base, KEY, WATCH, 100_000);
    for id in ["", " \t\n\u{1c}\u{1d}\u{1e}\u{1f}", ".", ".."] {
        let e = c
            .request_sandbox_snapshot_capture(id, "")
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidSandboxId);
        redact(&e, &base);
    }
    for name in ["", " \t\n\u{1c}\u{1d}\u{1e}\u{1f}"] {
        let e = c
            .request_sandbox_snapshot_capture(ID, name)
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidConfig);
        redact(&e, &base);
    }
    let name = "x".repeat(65_526);
    let e = c
        .request_sandbox_snapshot_capture(ID, &name)
        .await
        .unwrap_err();
    assert_eq!(e, Error::ResponseTooLarge);
    no_extra(listener);
    for name in [".", "..", "  雪  "] {
        let (r, _, b) = exchange(
            ID,
            name,
            reply(200, "Content-Type: application/json\r\n", br#"{"id":"ok"}"#),
            100_000,
        )
        .await;
        assert!(r.is_ok());
        assert_eq!(
            b,
            serde_json::to_vec(&serde_json::json!({"name":name})).unwrap()
        );
    }
    let name = "x".repeat(65_525);
    let (r, _, b) = exchange(
        ID,
        &name,
        reply(200, "Content-Type: application/json\r\n", br#"{"id":"ok"}"#),
        100_000,
    )
    .await;
    assert!(r.is_ok());
    assert_eq!(b.len(), 65_536);
}

struct ManyValues(std::cell::Cell<usize>);
impl Serialize for ManyValues {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        for i in 0..1_000_000 {
            self.0.set(i + 1);
            seq.serialize_element(&1u8)?;
        }
        seq.end()
    }
}

struct Failure;
impl Serialize for Failure {
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(S::Error::custom("secret serializer failure"))
    }
}

#[test]
fn bounded_serializer_seam() {
    // 11 bytes of object syntax, one six-byte JSON escape, and a three-byte UTF-8 character.
    let name = format!("\u{1c}雪{}", "x".repeat(65_516));
    let encoded = encode_capture_json(&CaptureRequest { name: &name }).unwrap();
    assert_eq!(encoded.len(), 65_536);
    let over = format!("{name}x");
    assert_eq!(
        encode_capture_json(&CaptureRequest { name: &over }).unwrap_err(),
        Error::ResponseTooLarge
    );
    assert_eq!(
        encode_capture_json(&Failure).unwrap_err(),
        Error::InvalidConfig
    );
    let many = ManyValues(std::cell::Cell::new(0));
    assert_eq!(
        encode_capture_json(&many).unwrap_err(),
        Error::ResponseTooLarge
    );
    assert!(many.0.get() < 40_000, "serializer continued after overflow");
    let huge = "x".repeat(2_000_000);
    assert_eq!(
        encode_capture_json(&CaptureRequest { name: &huge }).unwrap_err(),
        Error::ResponseTooLarge
    );
}

#[tokio::test]
async fn projection_validation_and_status_first() {
    for status in [
        "",
        ",\"status\":null",
        ",\"status\":\"unknown\"",
        ",\"status\":42",
        ",\"status\":{\"x\":true}",
    ] {
        let body = format!("{{\"id\":\" %/?#雪 \"{status},\"extra\":{{\"deep\":[1,2]}}}}");
        let (r, _, _) = exchange(
            ID,
            NAME,
            reply(
                201,
                "Content-Type: application/problem+json; charset=utf-8\r\n",
                body.as_bytes(),
            ),
            100_000,
        )
        .await;
        assert_eq!(r.unwrap().expose_snapshot_id(), " %/?#雪 ");
    }
    for body in [
        r#"{}"#,
        r#"{"id":null}"#,
        r#"{"id":1}"#,
        r#"{"id":""}"#,
        r#"{"id":"\u001c \u001f"}"#,
        r#"{"id":"."}"#,
        r#"{"id":".."}"#,
        "[]",
        r#"{"id":"ok","extra":{"a":1,"a":2}}"#,
        r#"{"id":"ok",}"#,
    ] {
        let (r, _, _) = exchange(
            ID,
            NAME,
            reply(202, "Content-Type: application/json\r\n", body.as_bytes()),
            100_000,
        )
        .await;
        assert_eq!(r.unwrap_err(), Error::InvalidResponse, "{body}");
    }
    for status in [400, 401, 403, 404, 409, 429, 500] {
        let (r, _, _) = exchange(
            ID,
            NAME,
            reply(
                status,
                "Content-Type: bad/type\r\nContent-Encoding: gzip\r\n",
                &vec![b'x'; 65_537],
            ),
            1,
        )
        .await;
        let e = r.unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        redact(&e, "unused-base-marker");
    }
}

#[tokio::test]
async fn strict_response_and_stream_limits() {
    let valid = br#"{"id":"ok"}"#;
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; broken\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n"] {
        let (r, _, _) = exchange(ID, NAME, reply(202, headers, valid), 100_000).await;
        assert_eq!(r.unwrap_err(), Error::InvalidResponse, "{headers}");
    }
    for body in [
        b"\xff".to_vec(),
        format!(
            "{{\"id\":\"ok\",\"ignored\":{}0{}}}",
            "[".repeat(200),
            "]".repeat(200)
        )
        .into_bytes(),
    ] {
        let (r, _, _) = exchange(
            ID,
            NAME,
            reply(202, "Content-Type: application/json\r\n", &body),
            100_000,
        )
        .await;
        assert_eq!(r.unwrap_err(), Error::InvalidResponse);
    }
    for size in [65_536, 65_537] {
        let (listener, base) = listen().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 202 Test\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut body = br#"{"id":"ok"}"#.to_vec();
            body.resize(size, b' ');
            for chunk in body.chunks(8192) {
                if stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if stream.write_all(chunk).await.is_err() {
                    break;
                }
                if stream.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            listener
        });
        let r = client(&base, KEY, WATCH, 100_000)
            .request_sandbox_snapshot_capture(ID, NAME)
            .await;
        if size == 65_536 {
            assert!(r.is_ok());
        } else {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        }
        no_extra(timeout(WATCH, server).await.unwrap().unwrap());
    }
    let (r, _, _) = exchange(
        ID,
        NAME,
        reply(202, "Content-Type: application/json\r\n", valid),
        valid.len() - 1,
    )
    .await;
    assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
}

#[tokio::test]
async fn independent_clients() {
    let (l1, b1) = listen().await;
    let (l2, b2) = listen().await;
    let server = |listener: TcpListener| {
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, _) = read_request(&mut stream).await;
            stream
                .write_all(&reply(
                    202,
                    "Content-Type: application/json\r\n",
                    br#"{"id":"ok"}"#,
                ))
                .await
                .unwrap();
            (listener, headers)
        })
    };
    let s1 = server(l1);
    let s2 = server(l2);
    let c1 = client(&b1, "key-one", WATCH, 100_000);
    let c2 = client(&b2, "key-two", WATCH, 100_000);
    let (r1, r2) = tokio::join!(
        c1.request_sandbox_snapshot_capture("one", "a"),
        c2.request_sandbox_snapshot_capture("two", "b")
    );
    assert!(r1.is_ok() && r2.is_ok());
    let (l1, h1) = s1.await.unwrap();
    let (l2, h2) = s2.await.unwrap();
    assert!(h1.starts_with("POST /prefix/sandboxes/one/snapshots "));
    assert!(h2.starts_with("POST /prefix/sandboxes/two/snapshots "));
    assert_eq!(header(&h1, "authorization"), Some("Bearer key-one"));
    assert_eq!(header(&h2, "authorization"), Some("Bearer key-two"));
    no_extra(l1);
    no_extra(l2);
    assert_eq!(
        DaytonaClient::new(DaytonaConfig {
            api_key: Some(String::new()),
            api_url: Some(b1)
        })
        .unwrap_err(),
        Error::InvalidConfig
    );
}

#[tokio::test]
async fn synchronized_cancellation_and_deadlines() {
    for body_phase in [false, true] {
        for cancel in [true, false] {
            let (listener, base) = listen().await;
            let (phase_tx, phase_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_request(&mut stream).await;
                if body_phase {
                    stream.write_all(b"HTTP/1.1 202 Test\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                }
                phase_tx.send(()).unwrap();
                release_rx.await.unwrap();
                let mut byte = [0u8; 1];
                let close = timeout(WATCH, stream.read(&mut byte)).await.unwrap();
                assert!(matches!(close, Ok(0) | Err(_)));
                no_extra(listener);
            });
            let mut c = client(&base, KEY, Duration::from_secs(300), 100_000);
            let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunk_tx);
            let mut task =
                tokio::spawn(async move { c.request_sandbox_snapshot_capture(ID, NAME).await });
            tokio::select! {
                result = &mut task => panic!("client completed before server phase: {result:?}"),
                result = timeout(WATCH, phase_rx) => result.unwrap().unwrap(),
            }
            if body_phase {
                tokio::select! {
                    result = &mut task => panic!("client completed before body phase: {result:?}"),
                    result = timeout(WATCH, chunk_rx.recv()) => assert!(result.unwrap().unwrap() > 0),
                }
            }
            assert!(!task.is_finished());
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(301)).await;
                tokio::time::resume();
                let e = timeout(WATCH, task).await.unwrap().unwrap().unwrap_err();
                assert_eq!(e, Error::Timeout);
                redact(&e, &base);
            }
            release_tx.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test]
async fn transport_errors_are_redacted() {
    let (listener, base) = listen().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await;
        drop(stream);
        listener
    });
    let e = client(&base, KEY, WATCH, 100_000)
        .request_sandbox_snapshot_capture(ID, NAME)
        .await
        .unwrap_err();
    assert_eq!(e, Error::Transport);
    redact(&e, &base);
    no_extra(server.await.unwrap());
    let (e, _, _) = exchange(
        ID,
        NAME,
        reply(
            202,
            "Content-Type: application/json\r\n",
            b"response-marker",
        ),
        100_000,
    )
    .await;
    let e = e.unwrap_err();
    assert_eq!(e, Error::InvalidResponse);
    redact(&e, &base);
}

#[test]
fn controlled_ambient_precedence_child() {
    const MARK: &str = "DAYTONA_CAPTURE_PRECEDENCE_CHILD_109";
    if std::env::var_os(MARK).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("controlled_ambient_precedence_child_109")
            .arg("--nocapture")
            .env(MARK, "yes")
            .env("DAYTONA_API_KEY", " \u{1c}ambient-private\u{1f} ")
            .env("DAYTONA_V2_API_URL", " http://127.0.0.1:1/ambient ")
            .status()
            .unwrap();
        assert!(status.success());
    }
}

#[test]
fn controlled_ambient_precedence_child_109() {
    if std::env::var_os("DAYTONA_CAPTURE_PRECEDENCE_CHILD_109").is_none() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (listener, base) = listen().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (h, _) = read_request(&mut s).await;
            assert_eq!(header(&h, "authorization"), Some("Bearer explicit-private"));
            assert!(!h.contains("ambient-private"));
            s.write_all(&reply(
                202,
                "Content-Type: application/json\r\n",
                br#"{"id":"ok"}"#,
            ))
            .await
            .unwrap();
            listener
        });
        let c = client(&base, "explicit-private", WATCH, 100_000);
        assert!(c.request_sandbox_snapshot_capture(ID, NAME).await.is_ok());
        no_extra(server.await.unwrap());
        assert_eq!(
            DaytonaClient::new(DaytonaConfig {
                api_key: Some("".into()),
                api_url: Some(base)
            })
            .unwrap_err(),
            Error::InvalidConfig
        );
    });
}

#[tokio::test]
async fn redirect_is_not_followed() {
    let (source, base) = listen().await;
    let (target, target_url) = listen().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = source.accept().await.unwrap();
        let _ = read_request(&mut s).await;
        s.write_all(&reply(
            302,
            &format!("Location: {target_url}/elsewhere\r\n"),
            b"redirect",
        ))
        .await
        .unwrap();
        source
    });
    let e = client(&base, KEY, WATCH, 100_000)
        .request_sandbox_snapshot_capture(ID, NAME)
        .await
        .unwrap_err();
    assert_eq!(e, Error::HttpStatus { status: 302 });
    no_extra(server.await.unwrap());
    no_extra(target);
}
