use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);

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
        "http://{}/endpoint-secret/prefix%2Fpart",
        l.local_addr().unwrap()
    )
}
async fn read_request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, s.read(&mut buf)).await.unwrap().unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            assert_eq!(bytes.len(), i + 4);
            let h = String::from_utf8(bytes).unwrap();
            assert_eq!(header(&h, "content-length").unwrap_or("0"), "0");
            assert!(header(&h, "transfer-encoding").is_none());
            assert!(header(&h, "content-type").is_none());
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
async fn serve(
    response: Vec<u8>,
    token: &str,
) -> (PreparedToolbox, tokio::task::JoinHandle<String>) {
    let l = listener().await;
    let p = prepared(endpoint(&l), token);
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCHDOG, l.accept()).await.unwrap().unwrap();
        let req = read_request(&mut s).await;
        let _ = s.write_all(&response).await;
        drop(s);
        assert!(timeout(QUIET, l.accept()).await.is_err());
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
                "language-secret",
                "endpoint-secret",
                "bearer-secret",
                "platform-secret",
                "response-secret",
            ] {
                assert!(!text.contains(marker), "leaked {marker}");
            }
        }
        next = err.source();
    }
}
async fn exchange(response: Vec<u8>) -> Result<(), Error> {
    let (p, task) = serve(response, "bearer-secret").await;
    let result = p.request_interpreter_context_delete("id-secret").await;
    timeout(WATCHDOG, task).await.unwrap().unwrap();
    if let Err(e) = &result {
        assert_safe(e);
    }
    result
}

#[tokio::test]
async fn direct_and_bound_paths_are_bodyless_encoded_and_isolated() {
    let (a, ta) = serve(reply(204, "", b""), "bearer-secret-a").await;
    let (b, tb) = serve(reply(204, "", b""), "bearer-secret-b").await;
    let id = " id-secret 雪😀/%2F% ?# ";
    let ctx = b
        .connect_interpreter_context(id, "language-secret")
        .unwrap();
    assert_eq!(ctx.expose_id(), id);
    assert_eq!(ctx.expose_language(), "language-secret");
    let debug = format!("{ctx:?}");
    for secret in [
        id,
        "id-secret",
        "language-secret",
        "endpoint-secret",
        "bearer-secret",
    ] {
        assert!(!debug.contains(secret));
    }
    a.request_interpreter_context_delete(id).await.unwrap();
    ctx.request_delete().await.unwrap();
    drop(ctx);
    let first = timeout(WATCHDOG, ta).await.unwrap().unwrap();
    let second = timeout(WATCHDOG, tb).await.unwrap().unwrap();
    let expected = "DELETE /endpoint-secret/prefix%2Fpart/sessions/%20id-secret%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20 HTTP/1.1";
    for (request, bearer, other) in [
        (&first, "Bearer bearer-secret-a", "bearer-secret-b"),
        (&second, "Bearer bearer-secret-b", "bearer-secret-a"),
    ] {
        assert_eq!(request.lines().next(), Some(expected));
        for (key, value) in [
            ("authorization", bearer),
            ("accept", "application/json"),
            ("accept-encoding", "identity"),
            ("x-daytona-source", "sdk-rust"),
            ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
            (
                "user-agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            ),
        ] {
            assert_eq!(header(request, key), Some(value));
        }
        assert!(!request.contains(other));
        assert!(!request.contains("platform-secret"));
    }
}

#[tokio::test]
async fn invalid_ids_unpolled_future_and_handle_drop_do_not_send() {
    let l = listener().await;
    let p = prepared(endpoint(&l), "bearer-secret");
    drop(p.request_interpreter_context_delete("id-secret"));
    let ctx = p
        .connect_interpreter_context("id-secret", "language-secret")
        .unwrap();
    drop(ctx.request_delete());
    drop(ctx);
    for id in ["", " ", "\u{1c}\u{85}\u{a0}", ".", ".."] {
        let e = p.request_interpreter_context_delete(id).await.unwrap_err();
        assert_eq!(e, Error::InvalidProcessId);
        assert_safe(&e);
        let e = p
            .connect_interpreter_context(id, "language-secret")
            .unwrap_err();
        assert_eq!(e, Error::InvalidProcessId);
        assert_safe(&e);
    }
    assert!(timeout(QUIET, l.accept()).await.is_err());
}

#[tokio::test]
async fn public_ack_status_and_redaction() {
    for status in [301, 403, 404, 500] {
        assert_eq!(
            exchange(reply(
                status,
                "Content-Encoding: gzip\r\nContent-Type: application/json\r\n",
                b"response-secret"
            ))
            .await,
            Err(Error::HttpStatus { status })
        );
    }
    for (headers, body, expected) in [
        ("Content-Type: application/json\r\n", b"".as_slice(), Ok(())),
        (
            "Content-Type: text/plain\r\n",
            b"response-secret".as_slice(),
            Ok(()),
        ),
        (
            "Content-Type: application/problem+json\r\n",
            b"response-secret".as_slice(),
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Encoding: gzip\r\n",
            b"response-secret".as_slice(),
            Err(Error::InvalidResponse),
        ),
    ] {
        assert_eq!(exchange(reply(200, headers, body)).await, expected);
    }
}

async fn chunked(size: usize, json: bool) -> Result<(), Error> {
    let l = listener().await;
    let p = prepared(endpoint(&l), "bearer-secret");
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCHDOG, l.accept()).await.unwrap().unwrap();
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
        drop(s);
        assert!(timeout(QUIET, l.accept()).await.is_err());
    });
    let result = timeout(WATCHDOG, p.request_interpreter_context_delete("id-secret"))
        .await
        .unwrap();
    timeout(WATCHDOG, task).await.unwrap().unwrap();
    if let Err(e) = &result {
        assert_safe(e);
    }
    result
}
#[tokio::test]
async fn actual_chunked_body_cap_is_inclusive() {
    for json in [false, true] {
        assert_eq!(chunked(65_536, json).await, Ok(()));
        assert_eq!(chunked(65_537, json).await, Err(Error::ResponseTooLarge));
    }
    assert_eq!(TIMEOUT, Duration::from_secs(60));
}

#[tokio::test]
async fn observed_inflight_delete_cancellation_never_retries() {
    let l = listener().await;
    let p = prepared(endpoint(&l), "bearer-secret");
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCHDOG, l.accept()).await.unwrap().unwrap();
        let request = read_request(&mut s).await;
        seen_tx.send(request).unwrap();
        let mut byte = [0; 1];
        let closed = timeout(WATCHDOG, s.read(&mut byte)).await.unwrap();
        assert!(
            matches!(closed, Ok(0))
                || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
        );
        assert!(timeout(QUIET, l.accept()).await.is_err());
    });
    let call = tokio::spawn(async move { p.request_interpreter_context_delete("id-secret").await });
    let request = timeout(WATCHDOG, seen_rx).await.unwrap().unwrap();
    assert_eq!(
        request.lines().next(),
        Some("DELETE /endpoint-secret/prefix%2Fpart/sessions/id-secret HTTP/1.1")
    );
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    timeout(WATCHDOG, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn short_timeout_covers_observed_headers_and_body() {
    for body_phase in [false, true] {
        let l = listener().await;
        let p = prepared(endpoint(&l), "bearer-secret");
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCHDOG, l.accept()).await.unwrap().unwrap();
            let request = read_request(&mut s).await;
            seen_tx.send(request).unwrap();
            if body_phase {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\nresponse-secret").await.unwrap();
            }
            let mut byte = [0; 1];
            let closed = timeout(WATCHDOG, s.read(&mut byte)).await.unwrap();
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            assert!(timeout(QUIET, l.accept()).await.is_err());
        });
        let call = tokio::spawn(async move {
            p.request_interpreter_context_delete_observed(
                "id-secret",
                Duration::from_millis(800),
                &chunk_tx,
            )
            .await
        });
        let request = timeout(WATCHDOG, seen_rx).await.unwrap().unwrap();
        assert!(request.starts_with("DELETE "));
        if body_phase {
            assert!(timeout(WATCHDOG, chunk_rx.recv()).await.unwrap().unwrap() > 0);
            assert!(!call.is_finished());
        }
        let e = timeout(WATCHDOG, call).await.unwrap().unwrap().unwrap_err();
        assert_eq!(e, Error::Timeout);
        assert_safe(&e);
        timeout(WATCHDOG, task).await.unwrap().unwrap();
    }
}

// Preparation uses the platform key only on the platform connection; subsequent
// deletion uses the returned exec bearer against the discovered toolbox endpoint.
#[tokio::test]
async fn real_preparation_then_delete_does_not_forward_platform_key() {
    let platform = listener().await;
    let toolbox = listener().await;
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    // Discovery rejects percent-encoded base paths; preparation appends the sandbox ID.
    let toolbox_url = format!(
        "http://{}/endpoint-secret/prefix",
        toolbox.local_addr().unwrap()
    );
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        for step in 0..2 {
            let (mut s, _) = timeout(WATCHDOG, platform.accept()).await.unwrap().unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0; 4096];
            loop {
                let n = timeout(WATCHDOG, s.read(&mut buf)).await.unwrap().unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let h = std::str::from_utf8(&bytes[..i]).unwrap();
                    let len =
                        header(h, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
                    if bytes.len() >= i + 4 + len {
                        break;
                    }
                }
            }
            let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let h = std::str::from_utf8(&bytes[..split]).unwrap();
            assert_eq!(header(h, "authorization"), Some("Bearer platform-secret"));
            let value = if step == 0 {
                assert!(h.starts_with("GET /sandboxes/preparation-id HTTP/1.1\r\n"));
                serde_json::json!({"id":"preparation-id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url})
            } else {
                assert!(h.starts_with("POST /sandboxes/preparation-id/access-token HTTP/1.1\r\n"));
                assert_eq!(
                    &bytes[split..],
                    br#"{"operations":["toolbox:exec"],"ports":[]}"#
                );
                serde_json::json!({"access_token":"bearer-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
            };
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                value.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
        assert!(timeout(QUIET, platform.accept()).await.is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let prepared = timeout(WATCHDOG, client.prepare_toolbox("preparation-id"))
        .await
        .unwrap()
        .unwrap();
    let toolbox_task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCHDOG, toolbox.accept()).await.unwrap().unwrap();
        let request = read_request(&mut s).await;
        assert_eq!(
            request.lines().next(),
            Some("DELETE /endpoint-secret/prefix/preparation-id/sessions/id-secret HTTP/1.1")
        );
        assert_eq!(
            header(&request, "authorization"),
            Some("Bearer bearer-secret")
        );
        assert!(!request.contains("platform-secret"));
        s.write_all(&reply(204, "", b"")).await.unwrap();
        drop(s);
        assert!(timeout(QUIET, toolbox.accept()).await.is_err());
    });
    timeout(
        WATCHDOG,
        prepared.request_interpreter_context_delete("id-secret"),
    )
    .await
    .unwrap()
    .unwrap();
    drop(prepared);
    release_tx.send(()).unwrap();
    timeout(WATCHDOG, toolbox_task).await.unwrap().unwrap();
    timeout(WATCHDOG, task).await.unwrap().unwrap();
}
