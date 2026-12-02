use super::*;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn prepared(endpoint: String, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: token.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..i]).unwrap();
            let len = headers
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            if data.len() >= i + 4 + len {
                return data;
            }
        }
    }
}

fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

async fn serve(
    response: Vec<u8>,
    token: &str,
) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = prepared(
        format!(
            "http://{}/origin-secret/prefix%2Fpart",
            listener.local_addr().unwrap()
        ),
        token,
    );
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        let _ = stream.write_all(&response).await;
        assert!(timeout(Duration::from_millis(40), listener.accept())
            .await
            .is_err());
        request
    });
    (toolbox, server)
}

fn assert_safe(error: &Error) {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = current {
        for text in [format!("{e:?}"), e.to_string()] {
            for marker in ["id-secret", "origin-secret", "token-secret", "body-secret"] {
                assert!(!text.contains(marker), "leaked {marker}");
            }
        }
        current = e.source();
    }
}

async fn request(response: Vec<u8>) -> Result<(), Error> {
    let (toolbox, server) = serve(response, "token-secret").await;
    let result = toolbox
        .request_pty_resize("id-secret", PtyTerminalSize { cols: 1, rows: 1 })
        .await;
    server.await.unwrap();
    if let Err(e) = &result {
        assert_safe(e);
    }
    result
}

#[tokio::test]
async fn wire_extremes_and_preflight() {
    for (cols, rows, token) in [
        (1, u16::MAX, "token-secret-one"),
        (u16::MAX, 1, "token-secret-two"),
    ] {
        let (toolbox, server) = serve(reply(204, "", b""), token).await;
        toolbox
            .request_pty_resize(" 雪😀/%2F% ?# ", PtyTerminalSize { cols, rows })
            .await
            .unwrap();
        let bytes = server.await.unwrap();
        let request = std::str::from_utf8(&bytes).unwrap();
        let (headers, body) = request.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("POST /origin-secret/prefix%2Fpart/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20/resize HTTP/1.1\r\n"));
        let headers = headers.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {token}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(headers.lines().any(|line| line == header));
        }
        assert!(!headers.contains("api-secret"));
        assert_eq!(body, format!(r#"{{"cols":{cols},"rows":{rows}}}"#));
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = prepared(
        format!("http://{}", listener.local_addr().unwrap()),
        "token-secret",
    );
    drop(toolbox.request_pty_resize("id-secret", PtyTerminalSize { cols: 1, rows: 1 }));
    for (id, cols, rows, expected) in [
        ("valid", 0, 1, Error::InvalidConfig),
        ("valid", 1, 0, Error::InvalidConfig),
        ("", 0, 0, Error::InvalidProcessId),
        (".", 1, 1, Error::InvalidProcessId),
        ("..", 1, 1, Error::InvalidProcessId),
        (" \u{1c}\u{85}", 1, 1, Error::InvalidProcessId),
    ] {
        let error = toolbox
            .request_pty_resize(id, PtyTerminalSize { cols, rows })
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        assert_safe(&error);
    }
    assert!(timeout(Duration::from_millis(80), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn acknowledgements_status_and_redaction() {
    for (headers, body) in [
        ("", &b"\xffbody-secret"[..]),
        ("Content-Type: application/json\r\n", b""),
        ("Content-Type: application/json\r\n", b"null"),
        ("Content-Type: application/problem+json\r\n", b"[1,true]"),
        ("Content-Type: application/+json\r\n", b"\xff"),
        (
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"{",
        ),
        (
            "Content-Encoding: Identity\r\nContent-Encoding: identity\r\n",
            b"ok",
        ),
    ] {
        assert_eq!(request(reply(200, headers, body)).await, Ok(()));
    }
    assert_eq!(request(reply(204, "", b"")).await, Ok(()));
    let depth = format!("{}0{}", "[".repeat(130), "]".repeat(130));
    for body in [
        &b"\xff"[..],
        b"{",
        br#"{"x":{"a":1,"a":2}}"#,
        depth.as_bytes(),
    ] {
        assert_eq!(
            request(reply(200, "Content-Type: application/json\r\n", body)).await,
            Err(Error::InvalidResponse)
        );
    }
    assert_eq!(
        request(reply(200, "Content-Type: application/x+json\r\n", b"{")).await,
        Err(Error::InvalidResponse)
    );
    for headers in [
        "Content-Encoding: gzip\r\n",
        "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
    ] {
        assert_eq!(
            request(reply(200, headers, b"body-secret")).await,
            Err(Error::InvalidResponse)
        );
    }
    for status in [301, 403, 404, 409] {
        assert_eq!(
            request(reply(
                status,
                "Content-Encoding: gzip\r\nLocation: http://127.0.0.1:1/\r\n",
                b"body-secret"
            ))
            .await,
            Err(Error::HttpStatus { status })
        );
    }
    assert_eq!(request(reply(200, "", &vec![b'x'; 65_536])).await, Ok(()));
    assert_eq!(
        request(reply(200, "", &vec![b'x'; 65_537])).await,
        Err(Error::ResponseTooLarge)
    );
    for (sizes, expected) in [
        (vec![32768, 32768], Ok(())),
        (vec![32768, 32768, 1], Err(Error::ResponseTooLarge)),
    ] {
        let mut response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for size in sizes {
            response.extend_from_slice(format!("{size:X}\r\n").as_bytes());
            response.extend(vec![b'x'; size]);
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(request(response).await, expected);
    }
}

#[tokio::test]
async fn cancel_actual_request_closes_peer_and_does_not_replay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = prepared(
        format!("http://{}/origin-secret", listener.local_addr().unwrap()),
        "token-secret",
    );
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let req = read_request(&mut stream).await;
        assert!(req.starts_with(b"POST /origin-secret/processes/id-secret/resize HTTP/1.1\r\n"));
        tx.send(()).unwrap();
        let mut byte = [0; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    });
    let task = tokio::spawn(async move {
        toolbox
            .request_pty_resize("id-secret", PtyTerminalSize { cols: 1, rows: 1 })
            .await
    });
    timeout(Duration::from_secs(2), rx).await.unwrap().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}

#[tokio::test]
async fn status_precedes_body_and_read_failure_is_sanitized() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = prepared(
        format!("http://{}/origin-secret", listener.local_addr().unwrap()),
        "token-secret",
    );
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 999999\r\nContent-Encoding: gzip\r\n\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err());
    });
    let result = timeout(
        Duration::from_millis(150),
        toolbox.request_pty_resize("id-secret", PtyTerminalSize { cols: 1, rows: 1 }),
    )
    .await
    .unwrap();
    assert_eq!(result, Err(Error::HttpStatus { status: 409 }));
    assert_safe(result.as_ref().unwrap_err());
    server.await.unwrap();

    let (toolbox, server) = serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\na".to_vec(),
        "token-secret",
    )
    .await;
    let error = toolbox
        .request_pty_resize("id-secret", PtyTerminalSize { cols: 1, rows: 1 })
        .await
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    assert_safe(&error);
    server.await.unwrap();
}
