use super::*;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(pos) = data.windows(4).position(|x| x == b"\r\n\r\n") {
            let h = String::from_utf8_lossy(&data[..pos]);
            let len = h
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            if data.len() >= pos + 4 + len {
                return String::from_utf8(data).unwrap();
            }
        }
    }
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}
fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "fs-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn server(reply: Vec<u8>) -> (PreparedFilesystem, tokio::task::JoinHandle<String>) {
    let (l, u) = listener().await;
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let r = request(&mut s).await;
        s.write_all(&reply).await.unwrap();
        assert!(timeout(Duration::from_millis(30), l.accept())
            .await
            .is_err());
        r
    });
    (fs(format!("{u}/private/box%2Fid")), t)
}
fn config(u: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(u.into()),
    }
}
fn detail(id: &str, url: &str) -> serde_json::Value {
    json!({"id":id,"name":"n","status":"future","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
}
fn token() -> serde_json::Value {
    json!({"access_token":"fs-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[]})
}
fn json_response(v: &serde_json::Value) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        v.to_string().as_bytes(),
    )
}
async fn prepare_with(body: Vec<u8>) -> Result<PreparedFilesystem, Error> {
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        for r in [
            json_response(&detail("id", "https://example.test/base")),
            body,
        ] {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&r).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(20), l.accept())
            .await
            .is_err());
    });
    let result = DaytonaClient::new(config(&u))
        .unwrap()
        .prepare_filesystem("id")
        .await;
    task.await.unwrap();
    result
}
#[tokio::test]
async fn preparation_sequence_isolated_grant() {
    let (target, target_url) = listener().await;
    let (l, u) = listener().await;
    let endpoint = format!("{target_url}/prefix/{{sandboxId}}");
    let task = tokio::spawn(async move {
        let mut reqs = Vec::new();
        for r in [
            json_response(&detail("id/雪", &endpoint)),
            json_response(&token()),
        ] {
            let (mut s, _) = l.accept().await.unwrap();
            reqs.push(request(&mut s).await);
            s.write_all(&r).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(40), l.accept())
            .await
            .is_err());
        reqs
    });
    let p = DaytonaClient::new(config(&format!("{u}/api")))
        .unwrap()
        .prepare_filesystem("id/雪")
        .await
        .unwrap();
    assert_eq!(p.endpoint(), format!("{target_url}/prefix/id%2F%E9%9B%AA"));
    assert_eq!(p.expose_access_token(), "fs-secret");
    assert_eq!(p.expires_at(), "2030-01-01T00:00:00Z");
    assert!(!format!("{p:?}").contains("secret"));
    let r = task.await.unwrap();
    assert!(r[0].starts_with("GET /api/sandboxes/id%2F%E9%9B%AA HTTP/1.1"));
    assert!(r[1].starts_with("POST /api/sandboxes/id%2F%E9%9B%AA/access-token HTTP/1.1"));
    for x in &r {
        let x = x.to_ascii_lowercase();
        for h in [
            "authorization: bearer platform-secret",
            "accept: application/json",
            "accept-encoding: identity",
            "x-daytona-source: sdk-rust",
            "x-daytona-sdk-version:",
            "user-agent: sdk-rust/",
        ] {
            assert!(x.contains(h));
        }
        assert!(!x.contains("idempotency"));
        assert!(!x.contains("region"));
    }
    assert_eq!(
        r[1].split_once("\r\n\r\n").unwrap().1,
        r#"{"operations":["toolbox:fs"],"ports":[]}"#
    );
    assert!(timeout(Duration::from_millis(30), target.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn preparation_rejects_bad_grants_and_json() {
    let mut variants = Vec::new();
    for (k, v) in [
        ("operations", json!(["toolbox:exec"])),
        ("operations", json!(["toolbox:fs", "toolbox:exec"])),
        ("operations", json!(null)),
        ("ports", json!([80])),
        ("ports", json!(null)),
        ("token_type", json!("Basic")),
        ("access_token", json!("bad\nsecret")),
        ("expires_at", json!("invalid")),
    ] {
        let mut t = token();
        t[k] = v;
        variants.push(t);
    }
    for k in ["operations", "ports"] {
        let mut t = token();
        t.as_object_mut().unwrap().remove(k);
        variants.push(t);
    }
    for v in variants {
        assert!(matches!(
            prepare_with(json_response(&v)).await,
            Err(Error::InvalidResponse)
        ));
    }
    for body in [
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"access_token":"x","access_token":"y"}"#,
        ),
        response(
            200,
            "Content-Type: text/plain\r\n",
            token().to_string().as_bytes(),
        ),
        response(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            token().to_string().as_bytes(),
        ),
    ] {
        assert!(matches!(
            prepare_with(body).await,
            Err(Error::InvalidResponse)
        ));
    }
}
#[tokio::test]
async fn route_binary_validation_and_debug() {
    let (p, t) = server(response(
        206,
        "Content-Type: Application/Octet-Stream; charset=utf-8\r\nContent-Encoding: identity\r\n",
        b"\0\xff{secret}",
    ))
    .await;
    let result = p.read_bytes("//./../ a+%?#雪\0\r\n", 32).await.unwrap();
    assert_eq!(result.expose_bytes(), b"\0\xff{secret}");
    assert!(!format!("{result:?}").contains("secret"));
    let req = t.await.unwrap();
    assert!(req.starts_with("GET /private/box%2Fid/files/download?path=%2F%2F.%2F..%2F%20a%2B%25%3F%23%E9%9B%AA%00%0D%0A HTTP/1.1\r\n"));
    let lower = req.to_lowercase();
    for h in [
        "authorization: bearer fs-secret",
        "accept: application/octet-stream",
        "accept-encoding: identity",
        "x-daytona-source: sdk-rust",
        "x-daytona-sdk-version:",
        "user-agent: sdk-rust/",
    ] {
        assert!(lower.contains(h));
    }
    for h in ["platform-secret", "content-length:", "range:", "region:"] {
        assert!(!lower.contains(h));
    }
    assert!(req.ends_with("\r\n\r\n"));
    let p = fs("http://127.0.0.1:1".into());
    for (path, limit) in [("", 0), ("relative", 1), ("/", 0), ("/", 1_048_577)] {
        assert!(matches!(
            p.read_bytes(path, limit).await,
            Err(Error::InvalidConfig)
        ));
    }
}
#[tokio::test]
async fn byte_caps_and_empty() {
    for (size, limit, ok) in [
        (0, 1, true),
        (1, 1, true),
        (2, 1, false),
        (1_048_576, 1_048_576, true),
        (1_048_577, 1_048_576, false),
    ] {
        let bytes = vec![255; size];
        let (p, t) = server(response(
            200,
            "Content-Type: application/octet-stream\r\n",
            &bytes,
        ))
        .await;
        let r = p.read_bytes("/", limit).await;
        if ok {
            assert_eq!(r.unwrap().expose_bytes(), bytes);
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
        t.await.unwrap();
    }
}
#[tokio::test]
async fn media_encoding_and_status_errors_are_redacted() {
    for headers in ["", "Content-Type: application/json\r\n", "Content-Type: application/octet-stream, text/plain\r\n", "Content-Type: application/octet-stream; bad\r\n", "Content-Type: application/octet-stream\r\nContent-Type: application/octet-stream\r\n", "Content-Type: application/octet-stream\r\nContent-Encoding: gzip\r\n", "Content-Type: application/octet-stream\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/octet-stream\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n"] {
        let (p,t)=server(response(200,headers,b"server-secret")).await; let e=p.read_bytes("/path-secret",100).await.unwrap_err(); assert_eq!(e,Error::InvalidResponse); assert!(!format!("{e:?} {e}").contains("secret")); t.await.unwrap();
    }
    for status in [301, 400, 401, 403, 404, 500] {
        let (p, t) = server(response(
            status,
            "Location: http://127.0.0.1:1/secret\r\n",
            b"server-secret",
        ))
        .await;
        let e = p.read_bytes("/path-secret", 1).await.unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        assert!(!format!("{e:?} {e}").contains("secret"));
        t.await.unwrap();
    }
}
#[tokio::test]
async fn chunked_aggregate_and_framing() {
    for (wire,expected) in [(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n".as_slice(),true),(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n".as_slice(),false)] { let (p,t)=server(wire.to_vec()).await; let r=p.read_bytes("/",4).await; if expected { assert_eq!(r.unwrap().expose_bytes(),b"abcd"); } else { assert!(matches!(r,Err(Error::ResponseTooLarge))); } t.await.unwrap(); }
    let (p,t)=server(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 20\r\nConnection: close\r\n\r\nabc".to_vec()).await;
    assert!(matches!(p.read_bytes("/", 30).await, Err(Error::Transport)));
    t.await.unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn timeout_and_inflight_cancellation() {
    for body in [false, true] {
        let (l, u) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut s = timeout(Duration::from_secs(20), async {
                let (mut s, _) = l.accept().await.unwrap();
                request(&mut s).await;
                if body {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 10\r\n\r\na").await.unwrap();
                }
                s
            }).await.expect("socket handshake and partial response watchdog");
            tx.send(()).unwrap();
            release_rx.await.unwrap();
            // Keep the actual connection alive until the client has returned.
            let _ = &mut s;
        });
        let chunk_rx = if body {
            let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
            filesystem::READ_CHUNK_OBSERVER.with(|observer| {
                assert!(observer.borrow_mut().replace(chunk_tx).is_none());
            });
            Some(chunk_rx)
        } else {
            None
        };
        let p = fs(u);
        let mut r =
            tokio::spawn(
                async move { p.read_bytes_inner("/", 10, Duration::from_secs(300)).await },
            );
        tokio::select! {
            result = &mut r => panic!("client completed before observation: {result:?}"),
            result = timeout(Duration::from_secs(20), rx) => result.expect("observation watchdog").unwrap(),
        }
        if let Some(chunk_rx) = chunk_rx {
            tokio::select! {
                result = &mut r => panic!("client completed before chunk observation: {result:?}"),
                result = timeout(Duration::from_secs(20), chunk_rx) => result.expect("chunk observation watchdog").expect("chunk observer dropped"),
            }
        }
        assert!(
            !r.is_finished(),
            "client completed before clock advancement"
        );
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(301)).await;
        assert!(matches!(r.await.unwrap(), Err(Error::Timeout)));
        tokio::time::resume();
        release_tx.send(()).unwrap();
        task.await.unwrap();
    }
    let (l, u) = listener().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut s = timeout(Duration::from_secs(20), async {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s
        })
        .await
        .expect("cancellation handshake watchdog");
        tx.send(()).unwrap();
        let mut b = [0; 1];
        match timeout(Duration::from_secs(1), s.read(&mut b)).await {
            Ok(Ok(0)) => {}
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("expected EOF or connection reset after cancellation, got {other:?}"),
        }
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
    });
    let p = fs(u);
    let mut r = tokio::spawn(async move { p.read_bytes("/", 10).await });
    tokio::select! {
        result = &mut r => panic!("client completed before cancellation observation: {result:?}"),
        result = timeout(Duration::from_secs(20), rx) => result.expect("cancellation observation watchdog").unwrap(),
    }
    assert!(!r.is_finished(), "client completed before cancellation");
    r.abort();
    assert!(r.await.unwrap_err().is_cancelled());
    task.await.unwrap();
}

#[tokio::test]
async fn mint_stream_limit_and_unsafe_detail() {
    for size in [65_536, 65_537] {
        let mut payload = token().to_string().into_bytes();
        payload.extend(std::iter::repeat_n(b' ', size - payload.len()));
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in payload.chunks(16_000) {
            wire.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let result = prepare_with(wire).await;
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    for (id, endpoint) in [
        ("different", "https://example.test/path"),
        ("id", "http://user:password@example.test/path"),
        ("id", "https://example.test/prefix%2Fbad"),
    ] {
        let (l, u) = listener().await;
        let r = json_response(&detail(id, endpoint));
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&r).await.unwrap();
            assert!(timeout(Duration::from_millis(40), l.accept())
                .await
                .is_err());
        });
        let e = DaytonaClient::new(config(&u))
            .unwrap()
            .prepare_filesystem("id")
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidResponse);
        assert!(!format!("{e:?} {e}").contains("password"));
        task.await.unwrap();
    }
    let p = DaytonaClient::new(config("http://127.0.0.1:1")).unwrap();
    assert!(matches!(
        p.prepare_filesystem("..").await,
        Err(Error::InvalidSandboxId)
    ));
}

#[tokio::test]
async fn status_returns_without_waiting_for_body_and_mint_cancellation_no_retry() {
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 999999999\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(timeout(Duration::from_millis(30), l.accept())
            .await
            .is_err());
    });
    let p = fs(u);
    assert!(matches!(
        timeout(Duration::from_millis(80), p.read_bytes("/secret", 1))
            .await
            .unwrap(),
        Err(Error::HttpStatus { status: 403 })
    ));
    task.await.unwrap();
    let (l, u) = listener().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(&json_response(&detail("id", "https://example.test/")))
            .await
            .unwrap();
        let (mut s, _) = l.accept().await.unwrap();
        let r = request(&mut s).await;
        assert!(r.contains("toolbox:fs"));
        tx.send(()).unwrap();
        let mut b = [0; 1];
        assert_eq!(
            timeout(Duration::from_secs(1), s.read(&mut b))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::new(config(&u)).unwrap();
    let r = tokio::spawn(async move { c.prepare_filesystem("id").await });
    rx.await.unwrap();
    r.abort();
    assert!(r.await.unwrap_err().is_cancelled());
    task.await.unwrap();
}

#[tokio::test]
async fn prepared_objects_are_independent_and_identity_headers_are_checked() {
    let (p1,t1)=server(response(200,"Content-Type: application/octet-stream\r\nContent-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",b"first")).await;
    let (mut p2, t2) = server(response(
        200,
        "Content-Type: application/octet-stream\r\n",
        b"second",
    ))
    .await;
    p2.token = "other-secret".into();
    assert_eq!(
        p1.read_bytes("/", 20).await.unwrap().expose_bytes(),
        b"first"
    );
    assert_eq!(
        p2.read_bytes("/", 20).await.unwrap().expose_bytes(),
        b"second"
    );
    let a = t1.await.unwrap();
    let b = t2.await.unwrap();
    assert!(a.contains("Bearer fs-secret"));
    assert!(!a.contains("other-secret"));
    assert!(b.contains("Bearer other-secret"));
    assert!(!b.contains("fs-secret"));
}

#[tokio::test]
async fn dishonest_content_length_and_connection_close_body() {
    let wire=b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabcdef";
    let (p, t) = server(wire.to_vec()).await;
    assert_eq!(p.read_bytes("/", 3).await.unwrap().expose_bytes(), b"abc");
    t.await.unwrap();
    let wire=b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\nabcde";
    let (p, t) = server(wire.to_vec()).await;
    assert!(matches!(
        p.read_bytes("/", 4).await,
        Err(Error::ResponseTooLarge)
    ));
    t.await.unwrap();
}

#[tokio::test]
async fn mint_status_and_timeout_are_not_retried() {
    for status in [302, 401, 403, 404, 500] {
        let (l, u) = listener().await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&json_response(&detail("id", "https://example.test")))
                .await
                .unwrap();
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&response(
                status,
                "Location: http://127.0.0.1:1/secret\r\n",
                b"secret",
            ))
            .await
            .unwrap();
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
        });
        let e = DaytonaClient::new(config(&u))
            .unwrap()
            .prepare_filesystem("id")
            .await
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        assert!(!format!("{e:?} {e}").contains("secret"));
        task.await.unwrap();
    }
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(&json_response(&detail("id", "https://example.test")))
            .await
            .unwrap();
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n{",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(timeout(Duration::from_millis(30), l.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::build(config(&u), Duration::from_millis(30), MAX_BODY).unwrap();
    assert!(matches!(
        c.prepare_filesystem("id").await,
        Err(Error::Timeout)
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn compressed_response_is_not_transparently_decoded() {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"file-secret").unwrap();
    let gzip = encoder.finish().unwrap();
    let (p, t) = server(response(
        200,
        "Content-Type: application/octet-stream\r\nContent-Encoding: gzip\r\n",
        &gzip,
    ))
    .await;
    assert!(matches!(
        p.read_bytes("/secret", 100).await,
        Err(Error::InvalidResponse)
    ));
    t.await.unwrap();
}

#[tokio::test]
async fn read_transport_disconnect_and_json_looking_bytes() {
    let (p, t) = server(response(
        200,
        "Content-Type: application/octet-stream\r\n",
        br#"{"secret":true}"#,
    ))
    .await;
    assert_eq!(
        p.read_bytes("/", 20).await.unwrap().expose_bytes(),
        br#"{"secret":true}"#
    );
    t.await.unwrap();
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        drop(s);
    });
    let e = fs(u).read_bytes("/path-secret", 20).await.unwrap_err();
    assert_eq!(e, Error::Transport);
    assert!(!format!("{e:?} {e}").contains("secret"));
    task.await.unwrap();
}

#[tokio::test]
async fn valid_fs_mint_rejects_duplicate_security_and_nested_fields() {
    let valid = br#"{"access_token":"fs-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[],"extra":{"key":"value"}}"#;
    let with_duplicate_token = br#"{"access_token":"other-secret","access_token":"fs-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[],"extra":{"key":"value"}}"#;
    let with_duplicate_operations = br#"{"access_token":"fs-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"operations":["toolbox:fs"],"ports":[],"extra":{"key":"value"}}"#;
    let with_duplicate_nested = br#"{"access_token":"fs-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[],"extra":{"key":"other","key":"value"}}"#;
    let response_for = |body: &[u8]| response(200, "Content-Type: application/json\r\n", body);
    assert!(prepare_with(response_for(valid)).await.is_ok());
    for duplicate in [
        with_duplicate_token.as_slice(),
        with_duplicate_operations.as_slice(),
        with_duplicate_nested.as_slice(),
    ] {
        // Without strict duplicate rejection, last-wins JSON parsing produces the
        // otherwise valid grant above, including the ignored extra object.
        let parsed: Value = serde_json::from_slice(duplicate).unwrap();
        assert_eq!(parsed, serde_json::from_slice::<Value>(valid).unwrap());
        assert!(matches!(
            prepare_with(response_for(duplicate)).await,
            Err(Error::InvalidResponse)
        ));
    }
}
