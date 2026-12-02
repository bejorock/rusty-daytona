use crate::{DaytonaClient, DaytonaConfig, Error};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "expire-synthetic-key";
const ID: &str = "id-secret/% 雪";
const WATCH: Duration = Duration::from_secs(3);

async fn make_listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, base)
}

fn client(base: &str, key: &str, duration: Duration, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(base.into()),
        },
        duration,
        cap,
    )
    .unwrap()
}

async fn request(listener: &TcpListener) -> (TcpStream, String) {
    timeout(WATCH, async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buf = [0; 1024];
        while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() < 16_384);
        }
        (stream, String::from_utf8(bytes).unwrap())
    })
    .await
    .expect("request watchdog")
}

async fn idle(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err(),
        "unexpected follow-up connection"
    );
}

fn assert_redacted(error: &Error) {
    let exposed = format!("{error} {error:?}");
    for secret in [KEY, ID, "secret-body", "secret-header", "secret-url"] {
        assert!(!exposed.contains(secret), "error leaked a sentinel");
    }
}

async fn exchange(status: u16, headers: &str, body: Vec<u8>, cap: usize) -> Result<(), Error> {
    let (listener, base) = make_listener().await;
    let headers = headers.to_owned();
    let server = tokio::spawn(async move {
        let (mut stream, _) = request(&listener).await;
        // Chunked framing exercises actual aggregate bytes without Content-Length.
        let head = format!("HTTP/1.1 {status} Test\r\n{headers}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        for part in body.chunks(8192) {
            let _ = stream
                .write_all(format!("{:x}\r\n", part.len()).as_bytes())
                .await;
            let _ = stream.write_all(part).await;
            let _ = stream.write_all(b"\r\n").await;
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        idle(&listener).await;
    });
    let result = timeout(
        WATCH,
        client(&base, KEY, WATCH, cap).expire_signed_preview_links(ID),
    )
    .await
    .expect("call watchdog");
    server.await.unwrap();
    if let Err(ref error) = result {
        assert_redacted(error);
    }
    result
}

#[tokio::test]
async fn expire_wire_preflight_and_client_isolation() {
    let (first, base1) = make_listener().await;
    let (second, base2) = make_listener().await;
    let a = client(&base1, KEY, WATCH, 65_536);
    let b = client(
        &format!("{base2}/other"),
        "second-synthetic-key",
        WATCH,
        65_536,
    );
    for bad in ["", " \t\n", "\u{2003}", ".", ".."] {
        assert_eq!(
            a.expire_signed_preview_links(bad).await,
            Err(Error::InvalidSandboxId)
        );
    }
    idle(&first).await;
    idle(&second).await;
    let task = tokio::spawn(async move {
        let (mut stream, wire) = request(&first).await;
        assert!(wire.starts_with("POST /prefix/sandboxes/id-secret%2F%25%20%E9%9B%AA/signed-preview-urls/revoke HTTP/1.1\r\n"), "{wire}");
        let lower = wire.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer expire-synthetic-key\r\n"));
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
        assert!(wire.ends_with("\r\n\r\n"));
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        idle(&first).await;
    });
    let task2 = tokio::spawn(async move {
        let (mut stream, wire) = request(&second).await;
        assert!(wire.starts_with(
            "POST /prefix/other/sandboxes/%20edge%20/signed-preview-urls/revoke HTTP/1.1\r\n"
        ));
        assert!(wire
            .to_ascii_lowercase()
            .contains("authorization: bearer second-synthetic-key\r\n"));
        assert!(!wire.contains(KEY));
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        idle(&second).await;
    });
    let (ra, rb) = tokio::join!(
        a.expire_signed_preview_links(ID),
        b.expire_signed_preview_links(" edge ")
    );
    assert_eq!(ra, Ok(()));
    assert_eq!(rb, Ok(()));
    task.await.unwrap();
    task2.await.unwrap();
}

#[tokio::test]
async fn expire_ack_media_strictness_and_streamed_limits() {
    for (status, header, body) in [
        (200, "Content-Type: application/json\r\n", ""),
        (
            201,
            "Content-Type: application/problem+json; charset=utf-8\r\n",
            "[true,null,1]",
        ),
        (200, "Content-Type: application/json\r\n", "\"string\""),
        (200, "Content-Type: application/json\r\n", "{\"x\":1}"),
        (200, "Content-Type: text/plain\r\n", "not json {"),
        (200, "", "secret-body not json"),
    ] {
        assert_eq!(
            exchange(status, header, body.as_bytes().to_vec(), 1).await,
            Ok(())
        );
    }
    for body in ["{", "true false", "{\"x\":1,\"x\":2}"] {
        assert_eq!(
            exchange(
                200,
                "Content-Type: application/json\r\n",
                body.as_bytes().to_vec(),
                1
            )
            .await,
            Err(Error::InvalidResponse)
        );
    }
    for headers in [
        "Content-Encoding: gzip\r\n",
        "Content-Encoding: identity, gzip\r\n",
        "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
    ] {
        assert_eq!(
            exchange(200, headers, b"secret-body".to_vec(), 1).await,
            Err(Error::InvalidResponse)
        );
    }
    for (header, json) in [
        ("Content-Type: application/json\r\n", true),
        ("Content-Type: application/octet-stream\r\n", false),
    ] {
        for (len, expected) in [(65_536, Ok(())), (65_537, Err(Error::ResponseTooLarge))] {
            let mut body = vec![b' '; len];
            if json {
                body[0] = b'0';
            }
            assert_eq!(exchange(200, header, body, 1).await, expected);
        }
    }
}

#[tokio::test]
async fn expire_non_success_status_precedes_stalled_diagnostic_and_headers() {
    for status in [301, 401, 403, 404, 500, 503] {
        let (listener, base) = make_listener().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = request(&listener).await;
            let head = format!("HTTP/1.1 {status} Test\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\nX-Secret: secret-header\r\nLocation: http://127.0.0.1:1/secret-url\r\nContent-Length: 9999\r\n\r\nsecret-body");
            stream.write_all(head.as_bytes()).await.unwrap();
            idle(&listener).await;
        });
        let result = timeout(
            Duration::from_secs(1),
            client(&base, KEY, WATCH, 1).expire_signed_preview_links(ID),
        )
        .await
        .expect("status must not await body");
        assert_eq!(result, Err(Error::HttpStatus { status }));
        assert_redacted(result.as_ref().unwrap_err());
        server.await.unwrap();
    }
}

#[tokio::test]
async fn expire_timeout_and_cancellation_after_accepted_request() {
    let (listener, base) = make_listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = request(&listener).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n",
            )
            .await
            .unwrap();
        idle(&listener).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let result = client(&base, KEY, Duration::from_millis(100), 1)
        .expire_signed_preview_links(ID)
        .await;
    assert_eq!(result, Err(Error::Timeout));
    assert_redacted(result.as_ref().unwrap_err());
    server.await.unwrap();

    let (listener, base) = make_listener().await;
    let c = client(&base, KEY, WATCH, 1);
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = request(&listener).await;
        accepted_tx.send(()).unwrap();
        let mut buf = [0; 1];
        let closed = timeout(WATCH, stream.read(&mut buf))
            .await
            .expect("cancellation watchdog");
        assert!(matches!(closed, Ok(0) | Err(_)));
        idle(&listener).await;
    });
    let operation = tokio::spawn(async move { c.expire_signed_preview_links(ID).await });
    timeout(WATCH, accepted_rx).await.unwrap().unwrap();
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}

#[tokio::test]
async fn expire_transport_failure_is_redacted_and_not_retried() {
    let (listener, base) = make_listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = request(&listener).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\nsecret-body")
            .await
            .unwrap();
        drop(stream);
        idle(&listener).await;
    });
    let result = client(&base, KEY, WATCH, 1)
        .expire_signed_preview_links(ID)
        .await;
    assert_eq!(result, Err(Error::Transport));
    assert_redacted(result.as_ref().unwrap_err());
    server.await.unwrap();
}

#[tokio::test]
async fn expire_first_media_type_and_identity_headers() {
    assert_eq!(
        exchange(
            200,
            "Content-Type: text/plain\r\nContent-Type: application/json\r\nContent-Encoding: Identity\r\nContent-Encoding: identity\r\n",
            b"invalid json".to_vec(),
            1,
        )
        .await,
        Ok(())
    );
    assert_eq!(
        exchange(
            200,
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"invalid json".to_vec(),
            1,
        )
        .await,
        Err(Error::InvalidResponse)
    );
}

#[tokio::test]
async fn expire_cancellation_after_observed_ack_chunk() {
    let (listener, base) = make_listener().await;
    let mut c = client(&base, KEY, WATCH, 1);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    c.test_body_chunk_observer = Some(tx);
    let server = tokio::spawn(async move {
        let (mut stream, _) = request(&listener).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0; 1];
        let closed = timeout(WATCH, stream.read(&mut buf))
            .await
            .expect("cancellation watchdog");
        assert!(matches!(closed, Ok(0) | Err(_)));
        idle(&listener).await;
    });
    let operation = tokio::spawn(async move { c.expire_signed_preview_links(ID).await });
    assert_eq!(timeout(WATCH, rx.recv()).await.unwrap(), Some(1));
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}
