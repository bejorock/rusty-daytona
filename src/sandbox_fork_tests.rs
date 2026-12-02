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

const WATCH: Duration = Duration::from_secs(15);
const JSON: &str = "Content-Type: application/json\r\n";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, url)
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
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let headers = String::from_utf8(data[..split].to_vec()).unwrap();
    let length: usize = header(&headers, "content-length").unwrap().parse().unwrap();
    while data.len() - split < length {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
    }
    assert_eq!(data.len() - split, length);
    (headers, data[split..].to_vec())
}
fn header<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.lines()
        .filter_map(|x| x.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(key).then_some(v.trim()))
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
async fn no_extra(listener: &TcpListener) {
    // Inspect the already queued connection without turning a short timing interval into a proof.
    tokio::select! {
        biased;
        accepted = listener.accept() => panic!("unexpected extra connection: {:?}", accepted.map(|(_, addr)| addr)),
        _ = tokio::task::yield_now() => {}
    }
}
async fn exchange(
    id: &str,
    options: SandboxForkOptions,
    wire: Vec<u8>,
    cap: usize,
) -> (Result<SandboxForkAccepted, Error>, String, Vec<u8>) {
    let (l, url) = listener().await;
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let (headers, body) = request(&mut stream).await;
        let _ = stream.write_all(&wire).await;
        timeout(WATCH, released).await.unwrap().unwrap();
        no_extra(&l).await;
        (headers, body)
    });
    let c = client(&url, "key-private", WATCH, cap);
    let result = timeout(WATCH, c.request_sandbox_fork(id, options))
        .await
        .unwrap();
    release.send(()).unwrap();
    let (headers, body) = timeout(WATCH, server).await.unwrap().unwrap();
    (result, headers, body)
}
async fn response(raw: &[u8]) -> Result<SandboxForkAccepted, Error> {
    exchange(
        "source-private",
        SandboxForkOptions::default(),
        reply(202, JSON, raw),
        100_000,
    )
    .await
    .0
}
async fn value(v: Value) -> Result<SandboxForkAccepted, Error> {
    response(&serde_json::to_vec(&v).unwrap()).await
}
fn error(result: Result<SandboxForkAccepted, Error>, expected: Error) {
    assert_eq!(result.err(), Some(expected));
}

#[tokio::test]
async fn request_shapes_and_redaction() {
    let cases = [
        (None, None, "{}"),
        (Some(" name \"雪\n"), None, "{\"name\":\" name \\\"雪\\n\"}"),
        (None, Some(true), "{\"memory\":true}"),
        (None, Some(false), "{\"memory\":false}"),
        (
            Some(" . "),
            Some(false),
            "{\"name\":\" . \",\"memory\":false}",
        ),
    ];
    for (name, memory, expected) in cases {
        let options = SandboxForkOptions {
            name: name.map(str::to_owned),
            memory,
        };
        assert_eq!(format!("{options:?}"), "SandboxForkOptions([REDACTED])");
        let (result, h, body) = exchange(" /%?#雪 ", options, reply(202, &format!("{JSON}X-Daytona-Endpoint: https://ignored.invalid\r\n"), br#"{"id":"ack-private","status":"pending","forked_from":"source-other","toolbox_proxy_url":123,"labels":{"secret":"private"}}"#), 100_000).await;
        let accepted = result.unwrap();
        assert_eq!(accepted.expose_id(), "ack-private");
        assert_eq!(accepted.expose_status(), Some("pending"));
        assert_eq!(accepted.expose_forked_from(), "source-other");
        assert_eq!(accepted.state(), SandboxState::Creating);
        assert_eq!(format!("{accepted:?}"), "SandboxForkAccepted([REDACTED])");
        assert_eq!(
            h.lines().next().unwrap(),
            "POST /prefix/sandboxes/%20%2F%25%3F%23%E9%9B%AA%20/fork HTTP/1.1"
        );
        for (key, val) in [
            ("authorization", "Bearer key-private"),
            ("accept", "application/json"),
            ("accept-encoding", "identity"),
            ("content-type", "application/json"),
            ("x-daytona-source", "sdk-rust"),
            ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
            (
                "user-agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            ),
        ] {
            assert_eq!(header(&h, key), Some(val));
        }
        assert!(header(&h, "idempotency-key").is_none());
        assert!(!h.to_lowercase().contains("toolbox"));
        assert_eq!(body, expected.as_bytes());
    }
}

#[tokio::test]
async fn validation_is_id_first_and_local() {
    let (l, url) = listener().await;
    let c = client(&url, "key-private", WATCH, 100_000);
    for id in ["", "\t \n", "\u{1c}\u{1d}\u{1e}\u{1f}", ".", ".."] {
        error(
            c.request_sandbox_fork(
                id,
                SandboxForkOptions {
                    name: Some(" ".into()),
                    memory: None,
                },
            )
            .await,
            Error::InvalidSandboxId,
        );
    }
    for name in ["", "\t \n", "\u{1c}\u{1d}\u{1e}\u{1f}"] {
        error(
            c.request_sandbox_fork(
                "valid",
                SandboxForkOptions {
                    name: Some(name.into()),
                    memory: None,
                },
            )
            .await,
            Error::InvalidSandboxName,
        );
    }
    no_extra(&l).await;
    assert!(!format!("{c:?}").contains("key-private"));
    for e in [Error::InvalidSandboxId, Error::InvalidSandboxName] {
        assert!(!format!("{e:?} {e}").contains("private"));
    }
    for name in [".", "..", " 雪 "] {
        let (r, _, _) = exchange(
            "valid",
            SandboxForkOptions {
                name: Some(name.into()),
                memory: None,
            },
            reply(200, JSON, br#"{"id":"ok"}"#),
            100_000,
        )
        .await;
        assert!(r.is_ok());
    }
}

#[tokio::test]
async fn projection_id_status_and_source() {
    for v in [
        json!(null),
        json!([]),
        json!({}),
        json!({"id":null}),
        json!({"id":3}),
        json!({"id":""}),
        json!({"id":"\u{1c} \t"}),
        json!({"id":"."}),
        json!({"id":".."}),
    ] {
        error(value(v).await, Error::InvalidResponse);
    }
    let a = value(json!({"id":" /%?#雪 ","toolbox_proxy_url":{},"unrecognized":[1,true]}))
        .await
        .unwrap();
    assert_eq!(a.expose_id(), " /%?#雪 ");
    for (raw, expected) in [
        ("queued", SandboxState::Queued),
        ("pending", SandboxState::Creating),
        ("assigned", SandboxState::Creating),
        ("booting", SandboxState::Starting),
        ("running", SandboxState::Started),
        ("pausing", SandboxState::Pausing),
        ("paused", SandboxState::Paused),
        ("stopping", SandboxState::Stopping),
        ("stopped", SandboxState::Stopped),
        ("deleting", SandboxState::Destroying),
        ("deleted", SandboxState::Destroyed),
        ("failed", SandboxState::Error),
        ("lost", SandboxState::Error),
        ("Running", SandboxState::Unknown),
        ("", SandboxState::Unknown),
        (" ", SandboxState::Unknown),
        ("future", SandboxState::Unknown),
    ] {
        let a = value(json!({"id":"ok", "status":raw})).await.unwrap();
        assert_eq!(a.expose_status(), Some(raw));
        assert_eq!(a.state(), expected);
    }
    for status in [Value::Null, json!(false), json!({})] {
        let a = value(json!({"id":"ok","status":status})).await.unwrap();
        assert_eq!(a.expose_status(), None);
        assert_eq!(a.state(), SandboxState::Unknown);
    }
    assert_eq!(
        value(json!({"id":"ok"})).await.unwrap().expose_status(),
        None
    );
    for source in [Value::Null, json!(false), json!(""), json!([])] {
        assert_eq!(
            value(json!({"id":"ok","forked_from":source}))
                .await
                .unwrap()
                .expose_forked_from(),
            "source-private"
        );
    }
    assert_eq!(
        value(json!({"id":"ok"}))
            .await
            .unwrap()
            .expose_forked_from(),
        "source-private"
    );
    for source in [" ", "different", " . "] {
        assert_eq!(
            value(json!({"id":"ok","forked_from":source}))
                .await
                .unwrap()
                .expose_forked_from(),
            source
        );
    }
}

#[tokio::test]
async fn status_first_and_strict_response() {
    for status in [400, 401, 403, 404, 409, 429, 503, 500] {
        let wire = reply(
            status,
            "Content-Type: nope\r\nContent-Encoding: gzip\r\n",
            &vec![b'x'; 65_537],
        );
        error(
            exchange("source-private", SandboxForkOptions::default(), wire, 32)
                .await
                .0,
            Error::HttpStatus { status },
        );
    }
    assert!(exchange(
        "id",
        SandboxForkOptions::default(),
        reply(201, JSON, br#"{"id":"ok"}"#),
        100_000
    )
    .await
    .0
    .is_ok());
    for (headers, body) in [
        ("", br#"{"id":"ok"}"#.as_slice()),
        ("Content-Type: application/json\r\nContent-Type: application/json\r\n", br#"{"id":"ok"}"#.as_slice()),
        ("Content-Type: text/plain\r\n", br#"{"id":"ok"}"#.as_slice()),
        ("Content-Type: application/json; bad\r\n", br#"{"id":"ok"}"#.as_slice()),
        ("Content-Type: application/json\r\nContent-Encoding: gzip\r\n", br#"{"id":"ok"}"#.as_slice()),
        ("Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", br#"{"id":"ok"}"#.as_slice()),
        ("Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", br#"{"id":"ok"}"#.as_slice()),
        (JSON, b"\xff".as_slice()), (JSON, b"{".as_slice()), (JSON, br#"{"id":"ok","id":"other"}"#.as_slice())
    ] { error(exchange("id", SandboxForkOptions::default(), reply(200, headers, body), 100_000).await.0, Error::InvalidResponse); }
    let deep = format!(
        "{{\"id\":\"ok\",\"extra\":{}0{}}}",
        "[".repeat(130),
        "]".repeat(130)
    );
    error(response(deep.as_bytes()).await, Error::InvalidResponse);
}

#[tokio::test]
async fn streamed_limits() {
    for size in [65_536, 65_537, 101] {
        let (l, url) = listener().await;
        let c = client(
            &url,
            "key-private",
            WATCH,
            if size == 101 { 100 } else { 100_000 },
        );
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            let prefix = "{\"id\":\"ok\",\"pad\":\"";
            let suffix = "\"}";
            let body = format!(
                "{prefix}{}{suffix}",
                "x".repeat(size - prefix.len() - suffix.len())
            );
            assert_eq!(body.len(), size);
            s.write_all(format!("HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            for chunk in body.as_bytes().chunks(4096) {
                if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .is_err()
                    || s.write_all(chunk).await.is_err()
                    || s.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
            timeout(WATCH, released).await.unwrap().unwrap();
            no_extra(&l).await;
        });
        let result = timeout(
            WATCH,
            c.request_sandbox_fork("source", SandboxForkOptions::default()),
        )
        .await
        .unwrap();
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            error(result, Error::ResponseTooLarge);
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

fn safe(e: &Error, secrets: &[&str]) {
    let text = format!("{e:?} {e}");
    for secret in secrets {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn cancellation_and_timeout_after_observed_phase() {
    for body_phase in [false, true] {
        for cancel in [false, true] {
            let (l, url) = listener().await;
            let mut c = client(&url, "key-private", Duration::from_secs(300), 100_000);
            let (chunks, mut received_chunks) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunks);
            let (ready, ready_rx) = oneshot::channel();
            let (release, released) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                if body_phase {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\":").await.unwrap();
                }
                ready.send(()).unwrap();
                released.await.unwrap();
                let mut byte = [0];
                match timeout(WATCH, s.read(&mut byte)).await.unwrap() {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) => {}
                    other => panic!("unexpected peer read: {other:?}"),
                }
                no_extra(&l).await;
            });
            let mut call = tokio::spawn(async move {
                c.request_sandbox_fork(
                    "id-private",
                    SandboxForkOptions {
                        name: Some("name-private".into()),
                        memory: None,
                    },
                )
                .await
            });
            tokio::select! {
                result = &mut call => panic!("client completed before server phase: {result:?}"),
                result = timeout(WATCH, ready_rx) => result.expect("server phase watchdog").unwrap(),
            }
            if body_phase {
                tokio::select! {
                    result = &mut call => panic!("client completed before body observation: {result:?}"),
                    result = timeout(WATCH, received_chunks.recv()) => assert!(result.expect("body observation watchdog").expect("body observer dropped") > 0),
                }
            }
            assert!(!call.is_finished(), "client completed before phase action");
            if cancel {
                call.abort();
                assert!(call.await.unwrap_err().is_cancelled());
            } else {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(301)).await;
                tokio::time::resume();
                let err = timeout(WATCH, call).await.unwrap().unwrap().err().unwrap();
                assert_eq!(err, Error::Timeout);
                safe(&err, &["id-private", "name-private", "key-private", &url]);
            }
            release.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test]
async fn transport_and_invalid_response_are_safe() {
    let (l, url) = listener().await;
    let c = client(&url, "key-private", WATCH, 100_000);
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        drop(s);
        timeout(WATCH, released).await.unwrap().unwrap();
        no_extra(&l).await;
    });
    let options = SandboxForkOptions {
        name: Some("name-private".into()),
        memory: None,
    };
    let err = c
        .request_sandbox_fork("id-private", options)
        .await
        .err()
        .unwrap();
    assert_eq!(err, Error::Transport);
    safe(&err, &["id-private", "name-private", "key-private", &url]);
    release.send(()).unwrap();
    server.await.unwrap();
    let err = response(b"server-private{").await.err().unwrap();
    assert_eq!(err, Error::InvalidResponse);
    safe(
        &err,
        &[
            "id-private",
            "name-private",
            "key-private",
            "server-private",
        ],
    );
}

#[tokio::test]
async fn distinct_clients_use_own_endpoint_and_key() {
    let (a, ua) = listener().await;
    let (b, ub) = listener().await;
    let ca = client(&ua, "first-private", WATCH, 100_000);
    let cb = client(&ub, "second-private", WATCH, 100_000);
    let server = |l: TcpListener, expected: &'static str| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let (h, _) = request(&mut s).await;
            assert_eq!(header(&h, "authorization"), Some(expected));
            s.write_all(&reply(202, JSON, br#"{"id":"ok"}"#))
                .await
                .unwrap();
            l
        })
    };
    let sa = server(a, "Bearer first-private");
    let sb = server(b, "Bearer second-private");
    let (ra, rb) = tokio::join!(
        ca.request_sandbox_fork("a", SandboxForkOptions::default()),
        cb.request_sandbox_fork("b", SandboxForkOptions::default())
    );
    assert!(ra.is_ok() && rb.is_ok());
    let a = sa.await.unwrap();
    let b = sb.await.unwrap();
    no_extra(&a).await;
    no_extra(&b).await;
}

#[tokio::test]
async fn redirects_are_status_errors_without_following() {
    let (destination, target) = listener().await;
    let (source, url) = listener().await;
    let c = client(&url, "key-private", WATCH, 100_000);
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, source.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&reply(
            302,
            &format!("Location: {target}/elsewhere\r\n"),
            b"ignored",
        ))
        .await
        .unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        no_extra(&source).await;
    });
    error(
        c.request_sandbox_fork("id", SandboxForkOptions::default())
            .await,
        Error::HttpStatus { status: 302 },
    );
    no_extra(&destination).await;
    release.send(()).unwrap();
    server.await.unwrap();
}

#[test]
fn controlled_ambient_precedence_child() {
    const MARK: &str = "DAYTONA_FORK_PRECEDENCE_CHILD_102";
    if std::env::var_os(MARK).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("controlled_ambient_precedence_child")
            .arg("--nocapture")
            .env(MARK, "yes")
            .env("DAYTONA_API_KEY", "ambient-private")
            .env("DAYTONA_V2_API_URL", "http://127.0.0.1:1/ambient")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (l, url) = listener().await;
        let c = client(&url, "explicit-private", WATCH, 100_000);
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let (h, _) = request(&mut s).await;
            assert_eq!(header(&h, "authorization"), Some("Bearer explicit-private"));
            assert!(!h.contains("ambient-private"));
            s.write_all(&reply(202, JSON, br#"{"id":"ok"}"#))
                .await
                .unwrap();
            l
        });
        assert!(c
            .request_sandbox_fork("id", SandboxForkOptions::default())
            .await
            .is_ok());
        let l = server.await.unwrap();
        no_extra(&l).await;
    });
}
