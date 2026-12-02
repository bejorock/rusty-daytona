use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-bearer-marker";
const ID: &str = "id-marker/a %?#雪";
const TAG: &str = "W/\"etag-marker\"";
const GOOD: &str = r#"{"secrets":["name-marker","","name-marker"],"desired_revision":7,"applied_revision":3,"status":"pending-marker","error":"error-marker","capture_status":"capture-marker","capture_unresolved_count":2}"#;

fn client(base: &str, key: &str, duration: Duration) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_url: Some(base.into()),
            api_key: Some(key.into()),
        },
        duration,
        1_000_000,
    )
    .unwrap()
}
async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, url)
}
async fn read_request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    let end = loop {
        let n = timeout(Duration::from_secs(10), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|x| x == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap())
        })
        .unwrap();
    while bytes.len() - end < length {
        let n = timeout(Duration::from_secs(10), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    (head, bytes[end..].to_vec())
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
fn good(status: u16) -> Vec<u8> {
    reply(
        status,
        "Content-Type: application/json\r\nETag: \"response-marker\"\r\n",
        GOOD.as_bytes(),
    )
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}
async fn exchange(
    input: &[String],
    response: Vec<u8>,
) -> (Result<SandboxSecretsInfo, Error>, String, Vec<u8>) {
    exchange_with_tag(input, response, TAG).await
}

async fn exchange_with_tag(
    input: &[String],
    response: Vec<u8>,
    tag: &str,
) -> (Result<SandboxSecretsInfo, Error>, String, Vec<u8>) {
    let (listener, base) = listen().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let request = read_request(&mut stream).await;
        let _ = stream.write_all(&response).await;
        wait.await.unwrap();
        no_extra(&listener).await;
        request
    });
    let result = client(&base, KEY, Duration::from_secs(5))
        .replace_sandbox_secrets(ID, input, tag)
        .await;
    done.send(()).unwrap();
    let (head, body) = server.await.unwrap();
    (result, head, body)
}
fn redact(e: &Error) {
    for text in [format!("{e:?}"), format!("{e}")] {
        for marker in [
            KEY,
            ID,
            TAG,
            "name-marker",
            "server-marker",
            "response-marker",
            "127.0.0.1",
        ] {
            assert!(!text.contains(marker), "sensitive marker in error");
        }
    }
}
fn project(info: &SandboxSecretsInfo) {
    assert_eq!(info.expose_secrets(), ["name-marker", "", "name-marker"]);
    assert_eq!(info.desired_revision(), 7);
    assert_eq!(info.applied_revision(), Some(3));
    assert_eq!(info.etag(), "\"response-marker\"");
    assert_eq!(info.status(), Some("pending-marker"));
    assert_eq!(info.error(), Some("error-marker"));
    assert_eq!(info.capture_status(), Some("capture-marker"));
    assert_eq!(info.capture_unresolved_count(), Some(2));
}

#[tokio::test]
async fn wire_and_projection() {
    let input: Vec<String> = ["dup", "", " whitespace ", "dup", "x\"\n\\雪"]
        .iter()
        .map(|s| (*s).into())
        .collect();
    for (values, expected, status) in [
        (
            input.as_slice(),
            "{\"secrets\":[\"dup\",\"\",\" whitespace \",\"dup\",\"x\\\"\\n\\\\雪\"]}",
            202,
        ),
        (&[][..], "{\"secrets\":[]}", 200),
    ] {
        let (result, head, body) = exchange(values, good(status)).await;
        project(&result.unwrap());
        assert!(head.starts_with(
            "PUT /prefix/sandboxes/id-marker%2Fa%20%25%3F%23%E9%9B%AA/secrets HTTP/1.1\r\n"
        ));
        let lower = head.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
            format!("if-match: {TAG}"),
        ] {
            assert_eq!(
                lower
                    .lines()
                    .filter(|line| *line == header.to_ascii_lowercase())
                    .count(),
                1
            );
        }
        assert_eq!(body, expected.as_bytes());
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["secrets"], serde_json::to_value(values).unwrap());
    }
}

#[tokio::test]
async fn validation_precedence_headers_and_encoded_limits() {
    let (listener, base) = listen().await;
    let c = client(&base, KEY, Duration::from_secs(5));
    let huge = vec!["x".repeat(2_000_000)];
    for bad_id in ["", " \t", ".", ".."] {
        let e = c
            .replace_sandbox_secrets(bad_id, &huge, " bad")
            .await
            .unwrap_err();
        assert!(matches!(e, Error::InvalidSandboxId));
        redact(&e);
    }
    for bad in [
        "", " ", " a", "a ", "\ta", "a\tb", "a\rb", "a\nb", "a\u{7f}b", "é",
    ] {
        let e = c.replace_sandbox_secrets(ID, &huge, bad).await.unwrap_err();
        assert!(matches!(e, Error::InvalidConfig));
        redact(&e);
    }
    for valid in ["*", "opaque", "a b", "\"quoted\"", "W/\"weak\""] {
        let header = if_match_header(valid).unwrap();
        assert!(header.is_sensitive());
        assert_eq!(header.as_bytes(), valid.as_bytes());
        let (result, head, _) = exchange_with_tag(&[], good(202), valid).await;
        result.unwrap();
        let values: Vec<_> = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("if-match"))
            .map(|(_, value)| value.strip_prefix(' ').unwrap())
            .collect();
        assert_eq!(values, [valid]);
    }
    let input = |n| vec![format!("雪\"\n{}", "x".repeat(n))];
    let overhead = request_body(&input(0)).unwrap().len();
    let exact = input(REQUEST_LIMIT - overhead);
    assert_eq!(request_body(&exact).unwrap().len(), REQUEST_LIMIT);
    for data in [input(REQUEST_LIMIT - overhead + 1), huge] {
        let e = c.replace_sandbox_secrets(ID, &data, TAG).await.unwrap_err();
        assert!(matches!(e, Error::ResponseTooLarge));
        redact(&e);
    }
    no_extra(&listener).await;
    let (result, _, body) = exchange(&exact, good(202)).await;
    result.unwrap();
    assert_eq!(body.len(), REQUEST_LIMIT);
}

#[tokio::test]
async fn status_first_and_invalid_envelopes() {
    for status in [301, 400, 401, 403, 404, 409, 412, 428, 503] {
        let response = reply(
            status,
            "Content-Type: bad\r\nLocation: /redirect-marker\r\n",
            b"server-marker",
        );
        let (result, _, _) = exchange(&[], response).await;
        let e = result.unwrap_err();
        assert!(matches!(e, Error::HttpStatus { status: s } if s == status));
        redact(&e);
    }
    for response in [
        reply(202, "Content-Type: application/json\r\nETag: ok\r\n", b""),
        reply(202, "Content-Type: application/json\r\nETag: ok\r\n", b"{}"),
        reply(202, "Content-Type: application/json\r\n", GOOD.as_bytes()),
        reply(
            202,
            "Content-Type: application/json\r\nETag: ok\r\n",
            br#"{"secrets":[]}"#,
        ),
        reply(
            202,
            "Content-Type: application/json\r\nETag: ok\r\n",
            br#"{"secrets":[1],"desired_revision":1}"#,
        ),
        reply(
            202,
            "Content-Type: application/json\r\nETag: ok\r\n",
            br#"{"secrets":[],"desired_revision":1,"extra":{"x":1,"x":2}}"#,
        ),
        reply(
            202,
            "Content-Type: application/json\r\nETag: ok\r\n",
            b"\xff",
        ),
        reply(
            202,
            "Content-Type: text/plain\r\nETag: ok\r\n",
            GOOD.as_bytes(),
        ),
        reply(
            202,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\nETag: ok\r\n",
            GOOD.as_bytes(),
        ),
    ] {
        let (result, _, _) = exchange(&[], response).await;
        let e = result.unwrap_err();
        assert!(matches!(e, Error::InvalidResponse));
        redact(&e);
    }
}

#[tokio::test]
async fn independent_clients_and_listeners() {
    let (l1, b1) = listen().await;
    let (l2, b2) = listen().await;
    let server = |listener: TcpListener| {
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let request = read_request(&mut s).await;
            s.write_all(&good(202)).await.unwrap();
            (listener, request)
        })
    };
    let s1 = server(l1);
    let s2 = server(l2);
    let c1 = client(&b1, "key-one", Duration::from_secs(5));
    let c2 = client(&b2, "key-two", Duration::from_secs(5));
    let (r1, r2) = tokio::join!(
        c1.replace_sandbox_secrets("one", &[], "tag-one"),
        c2.replace_sandbox_secrets("two", &[], "tag-two")
    );
    r1.unwrap();
    r2.unwrap();
    let (l1, (h1, _)) = s1.await.unwrap();
    let (l2, (h2, _)) = s2.await.unwrap();
    for (h, id, key, tag) in [
        (h1, "one", "key-one", "tag-one"),
        (h2, "two", "key-two", "tag-two"),
    ] {
        assert!(h.starts_with(&format!("PUT /prefix/sandboxes/{id}/secrets ")));
        let h = h.to_ascii_lowercase();
        assert!(h.contains(&format!("authorization: bearer {key}\r\n")));
        assert!(h.contains(&format!("if-match: {tag}\r\n")));
    }
    no_extra(&l1).await;
    no_extra(&l2).await;
}

#[tokio::test]
async fn response_stream_cap_counts_actual_bytes() {
    for size in [65_536, 65_537] {
        let (listener, base) = listen().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut s).await;
            let prefix = b"{\"secrets\":[],\"desired_revision\":1,\"ignored\":\"";
            let suffix = b"\"}";
            let mut body = prefix.to_vec();
            body.extend(std::iter::repeat_n(
                b'x',
                size - prefix.len() - suffix.len(),
            ));
            body.extend_from_slice(suffix);
            s.write_all(b"HTTP/1.1 202 Test\r\nContent-Type: application/json\r\nETag: ok\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            for chunk in body.chunks(8192) {
                let _ = s
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await;
                let _ = s.write_all(chunk).await;
                let _ = s.write_all(b"\r\n").await;
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
            listener
        });
        let result = client(&base, KEY, Duration::from_secs(5))
            .replace_sandbox_secrets(ID, &[], TAG)
            .await;
        if size == 65_536 {
            let info = result.unwrap();
            assert_eq!(info.desired_revision(), 1);
            assert!(info.expose_secrets().is_empty());
        } else {
            let e = result.unwrap_err();
            assert!(matches!(e, Error::ResponseTooLarge));
            redact(&e);
        }
        let listener = server.await.unwrap();
        no_extra(&listener).await;
    }
}

#[tokio::test]
async fn synchronized_cancellation_and_timeout() {
    for body_phase in [false, true] {
        for cancel in [true, false] {
            let (listener, base) = listen().await;
            let (phase_tx, phase_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = read_request(&mut s).await;
                if body_phase {
                    s.write_all(b"HTTP/1.1 202 Test\r\nContent-Type: application/json\r\nETag: ok\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                }
                phase_tx.send(()).unwrap();
                release_rx.await.unwrap();
                let mut byte = [0u8; 1];
                let close = timeout(Duration::from_secs(5), s.read(&mut byte))
                    .await
                    .unwrap();
                assert!(matches!(close, Ok(0) | Err(_)));
                no_extra(&listener).await;
            });
            let mut c = client(&base, KEY, Duration::from_secs(300));
            let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunk_tx);
            let mut task = tokio::spawn(async move {
                c.replace_sandbox_secrets(ID, &["name-marker".into()], TAG)
                    .await
            });
            tokio::select! {
                result = &mut task => panic!("client completed before server phase: {result:?}"),
                result = timeout(Duration::from_secs(20), phase_rx) => result.expect("server phase watchdog").unwrap(),
            }
            if body_phase {
                tokio::select! {
                    result = &mut task => panic!("client completed before body observation: {result:?}"),
                    result = timeout(Duration::from_secs(20), chunk_rx.recv()) => assert!(result.expect("body watchdog").expect("observer dropped") > 0),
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
                let e = timeout(Duration::from_secs(20), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err();
                assert!(matches!(e, Error::Timeout));
                redact(&e);
            }
            release_tx.send(()).unwrap();
            timeout(Duration::from_secs(20), server)
                .await
                .unwrap()
                .unwrap();
        }
    }
}

#[tokio::test]
async fn transport_and_client_debug_are_redacted() {
    let (listener, base) = listen().await;
    let c = client(&base, KEY, Duration::from_secs(5));
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await;
        drop(stream);
        listener
    });
    let e = c
        .replace_sandbox_secrets(ID, &["name-marker".into()], TAG)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Transport));
    redact(&e);
    let listener = server.await.unwrap();
    no_extra(&listener).await;
    let debug = format!("{c:?}");
    for marker in [KEY, ID, TAG, "name-marker", "127.0.0.1"] {
        assert!(!debug.contains(marker));
    }
}
