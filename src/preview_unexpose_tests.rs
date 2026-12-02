use crate::{DaytonaClient, DaytonaConfig, Error};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "unexpose-synthetic-key";
const ID: &str = "unexpose-secret /%雪";
const BODY_SECRET: &str = "unexpose-body-secret";

async fn fixture(key: &str, request_timeout: Duration, cap: usize) -> (DaytonaClient, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
        },
        request_timeout,
        cap,
    )
    .unwrap();
    (client, listener)
}

async fn request(listener: &TcpListener) -> (String, TcpStream) {
    timeout(WATCH, async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        let mut buf = [0; 2048];
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            assert!(data.len() < 16384);
            if data.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(data.ends_with(b"\r\n\r\n"), "unexpected request body");
        (String::from_utf8(data).unwrap(), socket)
    })
    .await
    .expect("request watchdog")
}

async fn idle(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "unexpected follow-up"
    );
}

fn assert_request(head: &str, id: &str, port: u16, key: &str) {
    assert!(head.starts_with(&format!(
        "DELETE /prefix/sandboxes/{id}/ports/{port} HTTP/1.1\r\n"
    )));
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains(&format!(
        "authorization: bearer {}\r\n",
        key.to_ascii_lowercase()
    )));
    assert!(lower.contains("accept: application/json\r\n"));
    assert!(lower.contains("accept-encoding: identity\r\n"));
    assert!(lower.contains("x-daytona-source: sdk-rust\r\n"));
    assert!(lower.contains(&format!(
        "x-daytona-sdk-version: {}\r\n",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(lower.contains(&format!(
        "user-agent: sdk-rust/{}\r\n",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(!lower.contains("content-type:"));
    assert!(!lower.contains("transfer-encoding:"));
    assert!(!lower.contains("content-length:") || lower.contains("content-length: 0\r\n"));
}

async fn call(status: u16, headers: &str, body: &[u8], cap: usize) -> Result<(), Error> {
    let (client, listener) = fixture(KEY, WATCH, cap).await;
    let headers = headers.to_owned();
    let body = body.to_vec();
    let server = tokio::spawn(async move {
        let (head, mut socket) = request(&listener).await;
        assert_request(&head, "id", 8080, KEY);
        let head = format!(
            "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(&body).await.unwrap();
        drop(socket);
        idle(&listener).await;
    });
    let result = timeout(WATCH, client.unexpose_preview_port("id", 8080))
        .await
        .unwrap();
    server.await.unwrap();
    result
}

#[tokio::test]
async fn unexpose_wire_preflight_and_isolation() {
    let (client, listener) = fixture(KEY, WATCH, 65536).await;
    let (other, listener2) = fixture("unexpose-other-key", WATCH, 65536).await;
    assert_eq!(
        client.unexpose_preview_port(".", 0).await,
        Err(Error::InvalidConfig)
    );
    for id in ["", " \u{2003}", ".", ".."] {
        assert_eq!(
            client.unexpose_preview_port(id, 1).await,
            Err(Error::InvalidSandboxId)
        );
    }
    idle(&listener).await;
    idle(&listener2).await;
    let server = tokio::spawn(async move {
        for port in [1, 65535, 2280, 2281, 22220] {
            let (head, mut socket) = request(&listener).await;
            assert_request(&head, "unexpose-secret%20%2F%25%E9%9B%AA", port, KEY);
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
        idle(&listener).await;
    });
    let server2 = tokio::spawn(async move {
        let (head, mut socket) = request(&listener2).await;
        assert_request(&head, "second", 9, "unexpose-other-key");
        socket
            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        idle(&listener2).await;
    });
    for port in [1, 65535, 2280, 2281, 22220] {
        timeout(WATCH, client.unexpose_preview_port(ID, port))
            .await
            .unwrap()
            .unwrap();
    }
    timeout(WATCH, other.unexpose_preview_port("second", 9))
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    server2.await.unwrap();
}

#[tokio::test]
async fn unexpose_status_precedes_invalid_headers_and_stalled_body() {
    for status in [404, 409, 302] {
        let (client, listener) = fixture(KEY, WATCH, 65536).await;
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (head, mut socket) = request(&listener).await;
            assert_request(&head, "unexpose-secret%20%2F%25%E9%9B%AA", 8080, KEY);
            let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nLocation: http://127.0.0.1:1/unexpose-url-secret\r\nContent-Length: 1000\r\n\r\n{BODY_SECRET}");
            socket.write_all(wire.as_bytes()).await.unwrap();
            timeout(WATCH, wait).await.unwrap().unwrap();
            drop(socket);
            idle(&listener).await;
        });
        let error = timeout(
            Duration::from_secs(2),
            client.unexpose_preview_port(ID, 8080),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        let text = format!("{error} {error:?} {client:?}");
        for secret in [KEY, ID, BODY_SECRET, "unexpose-url-secret"] {
            assert!(!text.contains(secret));
        }
        release.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn unexpose_ack_media_json_and_encoding() {
    for (headers, body, expected) in [
        ("Content-Type: application/json\r\n", &b""[..], Ok(())),
        (
            "Content-Type: application/problem+json\r\nContent-Encoding: identity\r\n",
            &b"[1,true,null]"[..],
            Ok(()),
        ),
        (
            "Content-Type: application/octet-stream\r\nContent-Type: application/json\r\n",
            &b"\xff not json"[..],
            Ok(()),
        ),
        (
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            &b"{\"x\":1,\"x\":2}"[..],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            &b"true false"[..],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            &b"\xff"[..],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            &b"{"[..],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Encoding: gzip\r\n",
            &b""[..],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            &b""[..],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Encoding: identity, gzip\r\n",
            &b""[..],
            Err(Error::InvalidResponse),
        ),
        ("Content-Encoding: IdEnTiTy\r\n", &b"opaque"[..], Ok(())),
    ] {
        assert_eq!(call(200, headers, body, 1).await, expected);
    }
}

async fn chunked_limit(json: bool, len: usize) -> Result<(), Error> {
    let (mut client, listener) = fixture(KEY, WATCH, 1).await;
    let (observed_tx, mut observed_rx) = tokio::sync::mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(observed_tx);
    let server = tokio::spawn(async move {
        let (head, mut socket) = request(&listener).await;
        assert_request(&head, "id", 8080, KEY);
        let media = if json {
            "application/json"
        } else {
            "application/octet-stream"
        };
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        // Wait until the client actually consumes the first chunk before sending the rest.
        // The JSON is one valid number followed by whitespace.
        let first = if json { b'0' } else { b'x' };
        socket
            .write_all(&[b'1', b'\r', b'\n', first, b'\r', b'\n'])
            .await
            .unwrap();
        socket.flush().await.unwrap();
        assert_eq!(timeout(WATCH, observed_rx.recv()).await.unwrap(), Some(1));
        let rest = vec![if json { b' ' } else { b'x' }; len - 1];
        socket
            .write_all(format!("{:x}\r\n", rest.len()).as_bytes())
            .await
            .unwrap();
        socket.write_all(&rest).await.unwrap();
        socket.write_all(b"\r\n").await.unwrap();
        socket.flush().await.unwrap();
        // The client may close immediately upon observing overflow.
        let _ = socket.write_all(b"0\r\n\r\n").await;
        drop(socket);
        idle(&listener).await;
    });
    let result = timeout(WATCH, client.unexpose_preview_port("id", 8080))
        .await
        .unwrap();
    server.await.unwrap();
    result
}

#[tokio::test]
async fn unexpose_actual_stream_cap_is_inclusive_and_independent_of_json_cap() {
    for json in [false, true] {
        assert_eq!(chunked_limit(json, 65536).await, Ok(()));
        assert_eq!(
            chunked_limit(json, 65537).await,
            Err(Error::ResponseTooLarge)
        );
    }
}

#[tokio::test]
async fn unexpose_timeout_after_accepted_request_has_no_followup() {
    let (client, listener) = fixture(KEY, Duration::from_millis(500), 65536).await;
    let (accepted, seen) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (head, mut socket) = request(&listener).await;
        assert_request(&head, "id", 8080, KEY);
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100\r\n\r\nx").await.unwrap();
        accepted.send(()).unwrap();
        let mut byte = [0];
        let closed = timeout(WATCH, socket.read(&mut byte)).await.unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)), "expected peer closure");
        idle(&listener).await;
    });
    let task = tokio::spawn(async move { client.unexpose_preview_port("id", 8080).await });
    timeout(WATCH, seen).await.unwrap().unwrap();
    assert_eq!(
        timeout(WATCH, task).await.unwrap().unwrap(),
        Err(Error::Timeout)
    );
    server.await.unwrap();
}
