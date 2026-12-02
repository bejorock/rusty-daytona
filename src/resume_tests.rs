use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("api-secret".into()),
        api_url: Some(url.into()),
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn read_request(s: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..i]).unwrap();
            let len = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= i + 4 + len {
                return data;
            }
        }
    }
}
fn reply(status: u16, typ: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    )
    .into_bytes();
    if let Some(typ) = typ {
        result.extend_from_slice(format!("Content-Type: {typ}\r\n").as_bytes());
    }
    result.extend_from_slice(b"\r\n");
    result.extend_from_slice(body);
    result
}
async fn scripted(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut s, _) = l.accept().await.unwrap();
            requests.push(read_request(&mut s).await);
            s.write_all(&reply).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
        requests
    });
    (url, task)
}
async fn result(status: u16, typ: Option<&str>, body: &[u8], cap: usize) -> Result<(), Error> {
    let (url, server) = scripted(vec![reply(status, typ, body)]).await;
    let c = DaytonaClient::build(config(&url), Duration::from_secs(2), cap).unwrap();
    let result = c.request_sandbox_resume("id-secret").await;
    server.await.unwrap();
    if let Err(e) = &result {
        for text in [e.to_string(), format!("{e:?}")] {
            for secret in ["api-secret", "id-secret", "body-secret", &url] {
                assert!(!text.contains(secret));
            }
        }
    }
    result
}
#[tokio::test]
async fn wire_and_validation() {
    let (url, server) = scripted(vec![reply(
        202,
        Some("application/json"),
        br#"{"id":"x","status":"queued"}"#,
    )])
    .await;
    let c = DaytonaClient::new(config(&format!("{url}/prefix/"))).unwrap();
    c.request_sandbox_resume(" a/%?#雪😀\u{1}").await.unwrap();
    let requests = server.await.unwrap();
    let req = String::from_utf8(requests[0].clone()).unwrap();
    assert!(req.starts_with(
        "POST /prefix/sandboxes/%20a%2F%25%3F%23%E9%9B%AA%F0%9F%98%80%01/resume HTTP/1.1\r\n"
    ));
    assert!(req.ends_with("\r\n\r\n"));
    let lower = req.to_ascii_lowercase();
    for h in [
        "authorization: bearer api-secret".into(),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.lines().any(|line| line == h), "{h}");
    }
    assert!(
        !lower.contains("content-type:")
            && !lower.contains("idempotency-key:")
            && !lower.contains("transfer-encoding:")
    );
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url)).unwrap();
    for id in ["", " \u{1c}\u{1f}\u{85}", ".", ".."] {
        assert_eq!(
            c.request_sandbox_resume(id).await,
            Err(Error::InvalidSandboxId)
        );
    }
    assert!(timeout(Duration::from_millis(80), l.accept())
        .await
        .is_err());
    let (url, server) = scripted(vec![reply(204, None, b"")]).await;
    DaytonaClient::new(config(&url))
        .unwrap()
        .request_sandbox_resume(" \u{1c}x ")
        .await
        .unwrap();
    let req = String::from_utf8(server.await.unwrap().remove(0)).unwrap();
    assert!(req.starts_with("POST /sandboxes/%20%1Cx%20/resume HTTP/1.1"));
}
#[tokio::test]
async fn successful_response_decoding_and_limits() {
    for (status, typ, body) in [
        (
            202,
            Some("application/json"),
            br#"{"id":"op","status":"future"}"#.as_slice(),
        ),
        (
            200,
            Some("Application/Problem+JSON; charset=utf-8"),
            br#"{}"#.as_slice(),
        ),
        (201, Some("application/json"), br#"null"#.as_slice()),
        (200, Some("application/json"), br#"true"#.as_slice()),
        (200, Some("application/json"), br#"42"#.as_slice()),
        (200, Some("application/json"), br#""text""#.as_slice()),
        (
            206,
            Some("application/json"),
            br#"[1,"body-secret",true]"#.as_slice(),
        ),
        (204, None, b"".as_slice()),
        (200, Some("text/plain"), b"\xffbody-secret".as_slice()),
        (200, None, b"body-secret".as_slice()),
    ] {
        assert_eq!(result(status, typ, body, 1024).await, Ok(()));
    }
    let deep = format!("{}0{}", "[".repeat(130), "]".repeat(130));
    for body in [
        b"".as_slice(),
        b"{body-secret",
        b"\xff",
        br#"{"x":1,"x":2}"#,
        b"1e9999",
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"01",
        deep.as_bytes(),
    ] {
        assert_eq!(
            result(202, Some("application/json"), body, 1024).await,
            Err(Error::InvalidResponse)
        );
    }
    // The pinned Python transport discards problem+json as opaque; Rust deliberately
    // recognizes the suffix and rejects malformed JSON instead.
    assert_eq!(
        result(202, Some("application/problem+json"), b"{broken", 1024).await,
        Err(Error::InvalidResponse)
    );
    assert_eq!(
        result(202, Some("text/plain"), b"{broken", 1024).await,
        Ok(())
    );
    for typ in [None, Some("application/json")] {
        assert_eq!(result(200, typ, b"null", 4).await, Ok(()));
        assert_eq!(
            result(200, typ, b"null ", 4).await,
            Err(Error::ResponseTooLarge)
        );
    }
}
// Hold each HTTP chunk until the client has had an opportunity to read the
// preceding one, so the response cannot arrive as one pre-buffered write.
#[tokio::test]
async fn streamed_body_limit_is_cumulative_for_json_and_non_json() {
    const CAP: usize = 8;
    for is_json in [false, true] {
        for delta in [-1isize, 0, 1] {
            for misleading in [false, true] {
                let chunks: [&[u8]; 3] = match (is_json, delta) {
                    (true, -1) => [b"\"ab", b"cde", b"\""],
                    (true, 0) => [b"\"ab", b"cde", b"f\""],
                    (true, _) => [b"\"ab", b"cde", b"fg\""],
                    (false, -1) => [b"abc", b"def", b"g"],
                    (false, 0) => [b"abc", b"def", b"gh"],
                    (false, _) => [b"abc", b"def", b"ghi"],
                };
                assert!(chunks.iter().all(|chunk| chunk.len() < CAP));
                assert_eq!(
                    chunks.iter().map(|chunk| chunk.len()).sum::<usize>(),
                    CAP.checked_add_signed(delta).unwrap()
                );
                let (listener, url) = listener().await;
                let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel(1);
                let (advance_tx, mut advance_rx) = tokio::sync::mpsc::channel(1);
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    assert!(read_request(&mut stream)
                        .await
                        .starts_with(b"POST /sandboxes/id-secret/resume "));
                    let content_type = if is_json {
                        "application/json"
                    } else {
                        "application/octet-stream"
                    };
                    let length = if misleading {
                        "Content-Length: 1\r\n"
                    } else {
                        ""
                    };
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    for (index, chunk) in chunks.iter().enumerate() {
                        stream
                            .write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                            .await
                            .unwrap();
                        stream.write_all(chunk).await.unwrap();
                        stream.write_all(b"\r\n").await.unwrap();
                        if index < 2 {
                            ready_tx.send(()).await.unwrap();
                            advance_rx.recv().await.unwrap();
                        }
                    }
                    // On an over-limit response the client may close immediately.
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                    assert!(timeout(Duration::from_millis(80), listener.accept())
                        .await
                        .is_err());
                });
                let client =
                    DaytonaClient::build(config(&url), Duration::from_secs(2), CAP).unwrap();
                let mut request =
                    tokio::spawn(async move { client.request_sandbox_resume("id-secret").await });
                for _ in 0..2 {
                    timeout(Duration::from_secs(1), ready_rx.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(timeout(Duration::from_millis(30), &mut request)
                        .await
                        .is_err());
                    advance_tx.send(()).await.unwrap();
                }
                let result = timeout(Duration::from_secs(1), request)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    result,
                    if delta > 0 {
                        Err(Error::ResponseTooLarge)
                    } else {
                        Ok(())
                    }
                );
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn statuses_and_redirects_are_status_only() {
    let (destination, target) = listener().await;
    for status in [
        301, 302, 303, 304, 305, 306, 307, 308, 400, 401, 402, 403, 404, 409, 429, 500, 503,
    ] {
        let (l, url) = listener().await;
        let location = format!("{target}/location-secret");
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {location}\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbody-secret").as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(50), l.accept())
                .await
                .is_err());
        });
        let e = DaytonaClient::new(config(&url))
            .unwrap()
            .request_sandbox_resume("id-secret")
            .await
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        for text in [e.to_string(), format!("{e:?}")] {
            for secret in [
                "body-secret",
                "location-secret",
                "id-secret",
                "api-secret",
                &url,
                &target,
            ] {
                assert!(!text.contains(secret));
            }
        }
        task.await.unwrap();
    }
    assert!(timeout(Duration::from_millis(80), destination.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn disconnect_and_broken_body_are_not_retried() {
    for partial in [false, true] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            if partial {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\n\r\nbody-secret").await.unwrap();
            }
            drop(s);
            assert!(timeout(Duration::from_millis(100), l.accept())
                .await
                .is_err());
        });
        let e = DaytonaClient::new(config(&url))
            .unwrap()
            .request_sandbox_resume("id-secret")
            .await
            .unwrap_err();
        assert_eq!(e, Error::Transport);
        for text in [e.to_string(), format!("{e:?}")] {
            for secret in ["body-secret", "id-secret", "api-secret", &url] {
                assert!(!text.contains(secret));
            }
        }
        server.await.unwrap();
    }
}
#[tokio::test]
async fn timeout_and_cancellation_after_transmission() {
    for cancel in [false, true] {
        let (l, url) = listener().await;
        let (sent, received) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let r = read_request(&mut s).await;
            assert!(r.starts_with(b"POST /sandboxes/id-secret/resume "));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n")
                .await
                .unwrap();
            sent.send(()).unwrap();
            sleep(Duration::from_millis(180)).await;
            assert!(timeout(Duration::from_millis(100), l.accept())
                .await
                .is_err());
        });
        let c = DaytonaClient::build(config(&url), Duration::from_millis(100), 1024).unwrap();
        let task = tokio::spawn(async move { c.request_sandbox_resume("id-secret").await });
        received.await.unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert_eq!(task.await.unwrap(), Err(Error::Timeout));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn unpolled_future_does_not_send_and_production_cap_is_used() {
    let (listener, url) = listener().await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    assert_eq!(client.max_body, 1_073_741_824);
    drop(client.request_sandbox_resume("id-secret"));
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn encoding_is_checked_without_changing_delete() {
    for (encoding, expected) in [
        ("identity", Ok(())),
        ("IdEnTiTy", Ok(())),
        ("identity\r\nContent-Encoding: IDENTITY", Ok(())),
        ("gzip", Err(Error::InvalidResponse)),
        (
            "identity\r\nContent-Encoding: gzip",
            Err(Error::InvalidResponse),
        ),
        ("identity, gzip", Err(Error::InvalidResponse)),
    ] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = l.accept().await.unwrap();
            read_request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Encoding: {encoding}\r\nContent-Length: 4\r\n\r\nnull").as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(80), l.accept())
                .await
                .is_err());
        });
        let client = DaytonaClient::new(config(&url)).unwrap();
        assert_eq!(client.request_sandbox_resume("id-secret").await, expected);
        server.await.unwrap();
    }
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = l.accept().await.unwrap();
        read_request(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nnull",
            )
            .await
            .unwrap();
    });
    let client = DaytonaClient::new(config(&url)).unwrap();
    assert_eq!(client.request_sandbox_delete("id-secret").await, Ok(()));
    server.await.unwrap();
}

#[tokio::test]
async fn explicit_resume_then_separate_started_wait() {
    let detail = br#"{"id":"id","name":"n","status":"running","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]}"#;
    let (url, server) = scripted(vec![
        reply(202, Some("application/json"), b"{}"),
        reply(200, Some("application/json"), detail),
    ])
    .await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    client.request_sandbox_resume("id").await.unwrap();
    let detail = client
        .wait_sandbox_started("id", WaitSandboxOptions::default())
        .await
        .unwrap();
    assert_eq!(detail.state, SandboxState::Started);
    let requests = server.await.unwrap();
    assert!(requests[0].starts_with(b"POST /sandboxes/id/resume HTTP/1.1\r\n"));
    assert!(requests[1].starts_with(b"GET /sandboxes/id HTTP/1.1\r\n"));
}
