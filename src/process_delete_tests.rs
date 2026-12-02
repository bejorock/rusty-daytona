use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn prepared(endpoint: String, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: token.into(),
        expires_at: "expiry".into(),
    }
}
async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
fn endpoint(l: &TcpListener) -> String {
    format!(
        "http://{}/url-secret/prefix%2Fpart",
        l.local_addr().unwrap()
    )
}
async fn read_request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            assert_eq!(bytes.len(), i + 4);
            let h = String::from_utf8(bytes).unwrap();
            assert_eq!(header(&h, "content-length").unwrap_or("0"), "0");
            assert!(header(&h, "transfer-encoding").is_none());
            return h;
        }
    }
}
fn header<'a>(h: &'a str, key: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(key).then_some(v.trim()))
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
async fn serve(response: Vec<u8>) -> (PreparedToolbox, tokio::task::JoinHandle<String>) {
    let l = listener().await;
    let p = prepared(endpoint(&l), "token-secret");
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = read_request(&mut s).await;
        let _ = s.write_all(&response).await;
        assert!(timeout(Duration::from_millis(30), l.accept())
            .await
            .is_err());
        req
    });
    (p, task)
}
fn assert_safe(e: &Error) {
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = next {
        for text in [format!("{err:?}"), err.to_string()] {
            for marker in [
                "id-secret",
                "url-secret",
                "token-secret",
                "api-secret",
                "body-secret",
            ] {
                assert!(!text.contains(marker), "leaked {marker}");
            }
        }
        next = err.source();
    }
}
async fn exchange(response: Vec<u8>) -> Result<(), Error> {
    let (p, task) = serve(response).await;
    let result = p.request_process_delete("id-secret").await;
    task.await.unwrap();
    if let Err(e) = &result {
        assert_safe(e);
    }
    result
}
#[tokio::test]
async fn wire_is_bodyless_encoded_and_isolated() {
    let (a, ta) = serve(reply(204, "", b"")).await;
    let (mut b, tb) = serve(reply(200, "", b"")).await;
    b.token = "other-token".into();
    a.request_process_delete(" 雪😀/%2F% ?# ").await.unwrap();
    b.request_process_delete("second").await.unwrap();
    let first = ta.await.unwrap();
    let second = tb.await.unwrap();
    assert_eq!(first.lines().next().unwrap(), "DELETE /url-secret/prefix%2Fpart/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20 HTTP/1.1");
    assert_eq!(
        second.lines().next().unwrap(),
        "DELETE /url-secret/prefix%2Fpart/processes/second HTTP/1.1"
    );
    for (key, value) in [
        ("authorization", "Bearer token-secret"),
        ("accept", "application/json"),
        ("accept-encoding", "identity"),
        ("x-daytona-source", "sdk-rust"),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(header(&first, key), Some(value));
    }
    assert_eq!(header(&second, "authorization"), Some("Bearer other-token"));
    assert!(!second.contains("token-secret"));
    assert!(!first.contains("api-secret"));
    assert!(header(&first, "content-type").is_none());
}
#[tokio::test]
async fn invalid_and_unpolled_have_no_traffic() {
    let l = listener().await;
    let p = prepared(endpoint(&l), "token-secret");
    drop(p.request_process_delete("valid"));
    for id in ["", " ", "\u{1c}\u{85}\u{a0}", ".", ".."] {
        let e = p.request_process_delete(id).await.unwrap_err();
        assert_eq!(e, Error::InvalidProcessId);
        assert_safe(&e);
    }
    assert!(timeout(Duration::from_millis(50), l.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn acknowledgements_media_json_encoding_and_redaction() {
    let deep = format!("{}0{}", "[".repeat(140), "]".repeat(140));
    let cases: Vec<(&str, &[u8], bool)> = vec![
        ("", b"", true),
        ("Content-Type: application/json\r\n", b"", true),
        ("Content-Type: application/json\r\n", b"null", true),
        (
            "Content-Type: Application/JSON; charset=utf-8\r\n",
            b"[1,{},true]",
            true,
        ),
        // No subtype prefix: this is opaque, unlike the selected x+json cases below.
        ("Content-Type: application/+json\r\n", b"not-json", true),
        ("Content-Type: application/x+json\r\n", b"\"text\"", true),
        ("Content-Type: application/x+json\r\n", b"not-json", false),
        (
            "Content-Type: application/json\r\n",
            b"{\"nested\":{\"x\":1,\"x\":2}}",
            false,
        ),
        ("Content-Type: application/json\r\n", b"body-secret", false),
        ("Content-Type: application/json\r\n", b"\xff", false),
        ("Content-Type: application/json\r\n", b"NaN", false),
        ("Content-Type: application/json\r\n", b"1e999999", false),
        ("Content-Type: application/json\r\n", deep.as_bytes(), false),
        ("Content-Type: text/plain\r\n", b"\xffbody-secret", true),
        (
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"bad",
            true,
        ),
        (
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"bad",
            false,
        ),
        (
            "Content-Encoding: identity\r\nContent-Encoding:  IDENTITY \r\n",
            b"bad",
            true,
        ),
        ("Content-Encoding: gzip\r\n", b"bad", false),
        (
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            b"bad",
            false,
        ),
    ];
    for (headers, body, ok) in cases {
        let result = exchange(reply(200, headers, body)).await;
        if ok {
            assert_eq!(result, Ok(()), "{headers}");
        } else {
            assert_eq!(result, Err(Error::InvalidResponse), "{headers}");
        }
    }
}
#[tokio::test]
async fn status_precedes_encoding_body_and_redirects() {
    let target = listener().await;
    let location = format!("Location: http://{}/redirect-secret\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\n",target.local_addr().unwrap());
    for status in [301, 302, 303, 307, 308, 400, 401, 403, 404, 409, 500] {
        assert_eq!(
            exchange(reply(status, &location, &vec![b'x'; 70_000])).await,
            Err(Error::HttpStatus { status })
        );
    }
    assert!(timeout(Duration::from_millis(50), target.accept())
        .await
        .is_err());
}
async fn chunked(size: usize, json: bool) -> Result<(), Error> {
    let l = listener().await;
    let p = prepared(endpoint(&l), "token-secret");
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        let media = if json {
            "application/json"
        } else {
            "application/octet-stream"
        };
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut data = vec![if json { b' ' } else { b'x' }; size];
        if json {
            data[0] = b'0';
        }
        for chunk in data.chunks(4096) {
            if s.write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                .await
                .is_err()
            {
                break;
            }
            if s.write_all(chunk).await.is_err() {
                break;
            }
            if s.write_all(b"\r\n").await.is_err() {
                break;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
        assert!(timeout(Duration::from_millis(30), l.accept())
            .await
            .is_err());
    });
    let r = p.request_process_delete("id-secret").await;
    task.await.unwrap();
    if let Err(e) = &r {
        assert_safe(e);
    }
    r
}
#[tokio::test]
async fn streamed_cap_is_inclusive_for_json_and_opaque() {
    for json in [false, true] {
        assert_eq!(chunked(65_536, json).await, Ok(()));
        assert_eq!(chunked(65_537, json).await, Err(Error::ResponseTooLarge));
    }
}
#[tokio::test]
async fn timeout_headers_body_and_disconnect_are_sanitized_without_retry() {
    for mode in 0..3 {
        let l = listener().await;
        let p = prepared(endpoint(&l), "token-secret");
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let request = read_request(&mut s).await;
            seen_tx.send(request).unwrap();
            if mode == 1 {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\nbody-secret").await.unwrap();
            }
            if mode == 2 {
                drop(s);
            } else {
                let mut byte = [0; 1];
                let closed = timeout(Duration::from_secs(5), s.read(&mut byte))
                    .await
                    .unwrap();
                assert!(
                    matches!(closed, Ok(0))
                        || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
                );
                drop(s);
            }
            assert!(timeout(Duration::from_millis(50), l.accept())
                .await
                .is_err());
        });
        let call = tokio::spawn(async move {
            p.request_process_delete_observed("id-secret", Duration::from_millis(500), &chunk_tx)
                .await
        });
        let request = timeout(Duration::from_secs(5), seen_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(request.starts_with("DELETE "));
        if mode == 1 {
            assert!(
                timeout(Duration::from_secs(5), chunk_rx.recv())
                    .await
                    .unwrap()
                    .unwrap()
                    > 0
            );
            assert!(
                !call.is_finished(),
                "client must still be waiting for the rest of the body"
            );
        }
        let e = timeout(Duration::from_secs(5), call)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(
            e,
            if mode == 2 {
                Error::Transport
            } else {
                Error::Timeout
            }
        );
        assert_safe(&e);
        task.await.unwrap();
    }
}
#[tokio::test]
async fn cancellation_after_observed_delete_never_sends_followup() {
    let l = listener().await;
    let p = prepared(endpoint(&l), "token-secret");
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let request = read_request(&mut s).await;
        seen_tx.send(request).unwrap();
        assert!(timeout(Duration::from_millis(200), l.accept())
            .await
            .is_err());
    });
    let call = tokio::spawn(async move { p.request_process_delete("id-secret").await });
    let request = seen_rx.await.unwrap();
    assert_eq!(
        request.lines().next(),
        Some("DELETE /url-secret/prefix%2Fpart/processes/id-secret HTTP/1.1")
    );
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    task.await.unwrap();
}
