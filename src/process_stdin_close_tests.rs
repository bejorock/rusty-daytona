use crate::{Error, PreparedToolbox};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn prepared(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/origin-secret/prefix%2Fpart",
            listener.local_addr().unwrap()
        ),
        token: "bearer-secret".into(),
        expires_at: "expiry".into(),
    }
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let (end, len) = loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = pos + 4;
            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
            assert!(header(headers, "transfer-encoding").is_none());
            let len = header(headers, "content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap();
            break (end, len);
        }
    };
    while bytes.len() < end + len {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    assert_eq!(bytes.len(), end + len);
    (
        String::from_utf8(bytes[..end].to_vec()).unwrap(),
        bytes[end..].to_vec(),
    )
}

fn assert_close(request: &(String, Vec<u8>), path: &str) {
    let (headers, body) = request;
    assert_eq!(
        headers.lines().next(),
        Some(format!("POST {path} HTTP/1.1").as_str())
    );
    for (name, expected) in [
        ("authorization", "Bearer bearer-secret"),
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
        assert_eq!(header(headers, name), Some(expected));
    }
    assert!(!headers.contains("platform-secret"));
    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body, serde_json::json!({"eof": true, "data": ""}));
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

#[tokio::test]
async fn close_posts_encoded_original_id_and_exact_eof_with_headers() {
    let listener = listener().await;
    let toolbox = prepared(&listener);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        stream.write_all(&reply(204, "", b"")).await.unwrap();
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
        request
    });
    toolbox
        .request_process_stdin_close(" 雪😀/%2F% ?# ")
        .await
        .unwrap();
    let request = server.await.unwrap();
    assert_close(&request, "/origin-secret/prefix%2Fpart/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20/stdin");
}

#[tokio::test]
async fn invalid_id_and_unpolled_future_do_not_send() {
    let listener = listener().await;
    let toolbox = prepared(&listener);
    drop(toolbox.request_process_stdin_close("valid"));
    for id in ["", " ", "\u{1c}\u{85}\u{a0}", ".", ".."] {
        assert_eq!(
            toolbox.request_process_stdin_close(id).await,
            Err(Error::InvalidProcessId)
        );
    }
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn second_explicit_close_posts_again_and_conflict_is_error() {
    let listener = listener().await;
    let toolbox = prepared(&listener);
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for status in [204, 409] {
            let (mut stream, _) = listener.accept().await.unwrap();
            requests.push(read_request(&mut stream).await);
            stream
                .write_all(&reply(status, "Content-Type: application/json\r\n", b""))
                .await
                .unwrap();
        }
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
        requests
    });
    assert_eq!(
        toolbox.request_process_stdin_close("id-secret").await,
        Ok(())
    );
    assert_eq!(
        toolbox.request_process_stdin_close("id-secret").await,
        Err(Error::HttpStatus { status: 409 })
    );
    for request in server.await.unwrap() {
        assert_close(
            &request,
            "/origin-secret/prefix%2Fpart/processes/id-secret/stdin",
        );
    }
}

#[tokio::test]
async fn close_acknowledgement_smoke_opaque_and_selected_json() {
    let listener = listener().await;
    let toolbox = prepared(&listener);
    let server = tokio::spawn(async move {
        for (headers, body) in [
            (
                "Content-Type: application/octet-stream\r\n",
                &b"\xffopaque"[..],
            ),
            ("Content-Type: application/json\r\n", &b""[..]),
            (
                "Content-Type: Application/x+json; charset=utf-8\r\n",
                &b"[true,42]"[..],
            ),
            ("Content-Type: application/json\r\n", &b"not-json"[..]),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            assert_close(
                &request,
                "/origin-secret/prefix%2Fpart/processes/id-secret/stdin",
            );
            stream.write_all(&reply(200, headers, body)).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    });
    for expected in [Ok(()), Ok(()), Ok(()), Err(Error::InvalidResponse)] {
        assert_eq!(
            toolbox.request_process_stdin_close("id-secret").await,
            expected
        );
    }
    server.await.unwrap();
}

#[tokio::test]
async fn cancellation_after_observed_public_post_has_no_followup() {
    let listener = listener().await;
    let toolbox = prepared(&listener);
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        seen_tx.send(request).unwrap();
        // Retain the connection without acknowledging while checking for extra traffic.
        assert!(timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err());
        drop(stream);
    });
    let call = tokio::spawn(async move { toolbox.request_process_stdin_close("id-secret").await });
    let request = seen_rx.await.unwrap();
    assert_close(
        &request,
        "/origin-secret/prefix%2Fpart/processes/id-secret/stdin",
    );
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}
