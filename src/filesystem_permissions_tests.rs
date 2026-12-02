use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "fs-secret".into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = String::from_utf8(data[..p].to_vec()).unwrap();
            let len = h
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map(|(_, v)| v.trim().parse::<usize>().unwrap())
                .unwrap_or(0);
            assert_eq!(len, 0);
            assert_eq!(data.len(), p + 4);
            assert!(!h.to_ascii_lowercase().contains("transfer-encoding:"));
            return h;
        }
    }
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
async fn exchange(
    path: &str,
    options: FilesystemPermissionsOptions,
    response: Vec<u8>,
) -> (Result<(), Error>, String) {
    let (l, url) = listener().await;
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let h = request(&mut s).await;
        s.write_all(&response).await.unwrap();
        assert!(timeout(Duration::from_millis(20), l.accept())
            .await
            .is_err());
        h
    });
    let f = fs(url);
    let r = f.chmod(path, options).await;
    (r, t.await.unwrap())
}
fn header<'a>(h: &'a str, key: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(key).then_some(v.trim()))
}
#[tokio::test]
async fn wire_exact_inputs_and_validation() {
    let special = "雪\0\r\n/+%?# &owner=evil";
    let encoded = "%E9%9B%AA%00%0D%0A%2F%2B%25%3F%23%20%26owner%3Devil";
    for mask in 0..8 {
        for empty in [false, true] {
            let v = if empty { "" } else { special };
            let opt = |bit| (mask & bit != 0).then(|| v.to_string());
            let options = FilesystemPermissionsOptions {
                mode: opt(1),
                owner: opt(2),
                group: opt(4),
            };
            let mut query = "path=%2F%2F.%2F..%2F%20a%2B%25%3F%23%E9%9B%AA%00%0D%0A".to_string();
            for (bit, name) in [(1, "mode"), (2, "owner"), (4, "group")] {
                if mask & bit != 0 {
                    query.push_str(&format!("&{name}={}", if empty { "" } else { encoded }));
                }
            }
            let (r, h) = exchange("//./../ a+%?#雪\0\r\n", options, reply(201, "", b"")).await;
            r.unwrap();
            assert_eq!(
                h.lines().next().unwrap(),
                format!("POST /prefix/files/permissions?{query} HTTP/1.1")
            );
            for (key, value) in [
                ("authorization", "Bearer fs-secret"),
                ("accept", "application/json"),
                ("accept-encoding", "identity"),
                ("x-daytona-source", "sdk-rust"),
                ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
                (
                    "user-agent",
                    concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
                ),
            ] {
                assert_eq!(header(&h, key), Some(value));
            }
            for key in ["content-type", "idempotency-key", "owner"] {
                assert_eq!(header(&h, key), None);
            }
            assert!(!h.contains("platform-secret"));
            assert!(!h.contains("exec-secret"));
        }
    }
    let (r, h) = exchange(
        "/",
        FilesystemPermissionsOptions::default(),
        reply(204, "", b""),
    )
    .await;
    r.unwrap();
    assert_eq!(
        h.lines().next().unwrap(),
        "POST /prefix/files/permissions?path=%2F HTTP/1.1"
    );
    let (l, url) = listener().await;
    let f = fs(url);
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    let mut context = Context::from_waker(Waker::noop());
    for path in ["", "relative"] {
        let options = FilesystemPermissionsOptions {
            mode: Some("x".into()),
            owner: Some("y".into()),
            group: Some("z".into()),
        };
        let mut call = Box::pin(f.chmod(path, options));
        assert!(matches!(
            call.as_mut().poll(&mut context),
            Poll::Ready(Err(Error::InvalidConfig))
        ));
    }
    assert!(timeout(Duration::from_millis(40), l.accept())
        .await
        .is_err());
    let blank = format!("{:?}", FilesystemPermissionsOptions::default());
    let filled = format!(
        "{:?}",
        FilesystemPermissionsOptions {
            mode: Some("mode-secret".into()),
            owner: Some("owner-secret".into()),
            group: Some("group-secret".into())
        }
    );
    assert_eq!(blank, filled);
    for secret in ["mode", "owner", "group", "secret"] {
        assert!(!filled.contains(secret));
    }
}
#[tokio::test]
async fn ack_strict_json_media_and_encodings() {
    let deep = format!("{}0{}", "[".repeat(140), "]".repeat(140));
    let cases: Vec<(&str, &[u8], bool)> = vec![
        ("Content-Type: application/json\r\n", b"", true),
        (
            "Content-Type: Application/JSON; charset=utf-8\r\n",
            b"null",
            true,
        ),
        ("Content-Type: application/x+json\r\n", b"[1,{},true]", true),
        ("Content-Type: application/json\r\n", b"17", true),
        ("Content-Type: application/json\r\n", b"{\"a\":1}", true),
        (
            "Content-Type: application/json\r\n",
            b"{\"a\":1,\"a\":2}",
            false,
        ),
        (
            "Content-Type: application/json\r\n",
            b"{\"ignored\":{\"x\":1,\"x\":2}}",
            false,
        ),
        ("Content-Type: application/json\r\n", b"\xff", false),
        (
            "Content-Type: application/json\r\n",
            b"null trailing",
            false,
        ),
        ("Content-Type: application/json\r\n", b"1e9999", false),
        (
            "Content-Type: application/json\r\n",
            b"{\"a\":[0,1e9999]}",
            false,
        ),
        ("Content-Type: application/json\r\n", b"-1e9999", false),
        ("Content-Type: application/json\r\n", b"NaN", false),
        ("Content-Type: application/json\r\n", b"Infinity", false),
        ("Content-Type: application/json\r\n", b"01", false),
        ("Content-Type: application/json\r\n", b"1.", false),
        ("Content-Type: application/json\r\n", b"-0", true),
        ("Content-Type: application/json\r\n", b"1e308", true),
        ("Content-Type: application/json\r\n", deep.as_bytes(), false),
        ("Content-Type: text/plain\r\n", b"\xff invalid", true),
        ("", b"", true),
        (
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"not json",
            true,
        ),
        (
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"not json",
            false,
        ),
        (
            "Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",
            b"",
            true,
        ),
        (
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            b"",
            false,
        ),
        ("Content-Encoding: identity, identity\r\n", b"", false),
        ("Content-Encoding: gzip\r\n", b"", false),
    ];
    for (headers, body, ok) in cases {
        let (r, _) = exchange(
            "/f",
            FilesystemPermissionsOptions::default(),
            reply(200, headers, body),
        )
        .await;
        if ok {
            assert!(r.is_ok(), "{headers} {body:?} {r:?}");
        } else {
            assert!(
                matches!(r, Err(Error::InvalidResponse)),
                "{headers} {body:?} {r:?}"
            );
        }
    }
    for status in [201, 202, 204, 299] {
        assert!(exchange(
            "/",
            FilesystemPermissionsOptions::default(),
            reply(status, "", b"")
        )
        .await
        .0
        .is_ok());
    }
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"null").unwrap();
    let compressed = encoder.finish().unwrap();
    assert!(matches!(
        exchange(
            "/",
            FilesystemPermissionsOptions::default(),
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &compressed
            )
        )
        .await
        .0,
        Err(Error::InvalidResponse)
    ));
}
async fn streamed(json: bool, size: usize, misleading: bool) -> Result<(), Error> {
    let (l, url) = listener().await;
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        let ty = if json {
            "application/json"
        } else {
            "application/octet-stream"
        };
        // Transfer-Encoding governs framing even with an inflated Content-Length.
        let length = if misleading {
            "Content-Length: 9999999\r\n"
        } else {
            ""
        };
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {ty}\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut body = vec![if json { b' ' } else { 0xff }; size];
        if json {
            body[0] = b'0';
        }
        for c in body.chunks(20000) {
            if s.write_all(format!("{:X}\r\n", c.len()).as_bytes())
                .await
                .is_err()
            {
                return;
            }
            if s.write_all(c).await.is_err() {
                return;
            }
            if s.write_all(b"\r\n").await.is_err() {
                return;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
    });
    let r = fs(url)
        .chmod("/f", FilesystemPermissionsOptions::default())
        .await;
    t.await.unwrap();
    r
}
#[tokio::test]
async fn aggregate_limit_and_framing() {
    for json in [false, true] {
        for misleading in [false, true] {
            assert!(streamed(json, 65536, misleading).await.is_ok());
            assert!(matches!(
                streamed(json, 65537, misleading).await,
                Err(Error::ResponseTooLarge)
            ));
        }
    }
    let (l, url) = listener().await;
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\nx")
            .await
            .unwrap();
    });
    assert!(matches!(
        fs(url)
            .chmod("/f", FilesystemPermissionsOptions::default())
            .await,
        Err(Error::Transport)
    ));
    t.await.unwrap();
}
#[tokio::test]
async fn status_only_redirect_redaction() {
    for status in [302, 400, 401, 403, 404, 409, 500, 503] {
        let (target, _) = listener().await;
        let (l, url) = listener().await;
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: http://{}/secret\r\nContent-Encoding: gzip\r\nContent-Length: 9999999\r\nX-Marker: header-secret\r\n\r\nbody-secret",target.local_addr().unwrap()).as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(150), target.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
        });
        let f = fs(url);
        let r = timeout(
            Duration::from_millis(100),
            f.chmod(
                "/path-secret",
                FilesystemPermissionsOptions {
                    mode: Some("mode-secret".into()),
                    owner: Some("owner-secret".into()),
                    group: Some("group-secret".into()),
                },
            ),
        )
        .await
        .unwrap();
        assert!(matches!(r,Err(Error::HttpStatus{status:s}) if s==status));
        let text = format!("{r:?} {} {f:?}", r.as_ref().unwrap_err());
        for marker in [
            "path-secret",
            "fs-secret",
            "platform-secret",
            "header-secret",
            "body-secret",
            "mode-secret",
            "owner-secret",
            "group-secret",
            "prefix",
        ] {
            assert!(!text.contains(marker));
        }
        t.await.unwrap();
    }
}
#[tokio::test]
async fn observed_post_timeouts_cancellation_and_disconnect() {
    for body in [false, true] {
        let (l, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if body {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nx")
                    .await
                    .unwrap();
            }
            tx.send(()).unwrap();
            assert!(timeout(Duration::from_millis(180), l.accept())
                .await
                .is_err());
        });
        let f = fs(url);
        let call = f.chmod_inner(
            "/f",
            FilesystemPermissionsOptions::default(),
            Duration::from_millis(60),
        );
        tokio::pin!(call);
        tokio::select! {_=rx=>{}, r=&mut call=>panic!("completed before POST observation: {r:?}")}
        assert!(matches!(call.await, Err(Error::Timeout)));
        t.await.unwrap();
    }
    let (l, url) = listener().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        tx.send(()).unwrap();
        assert!(timeout(Duration::from_millis(180), l.accept())
            .await
            .is_err());
    });
    let call = tokio::spawn(async move {
        fs(url)
            .chmod("/f", FilesystemPermissionsOptions::default())
            .await
    });
    rx.await.unwrap();
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    t.await.unwrap();
    let (l, url) = listener().await;
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        drop(s);
        assert!(timeout(Duration::from_millis(50), l.accept())
            .await
            .is_err());
    });
    assert!(matches!(
        fs(url)
            .chmod("/f", FilesystemPermissionsOptions::default())
            .await,
        Err(Error::Transport)
    ));
    t.await.unwrap();
}

#[tokio::test]
async fn independently_prepared_grants_are_isolated_no_remint() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let (tool_a, url_a) = listener().await;
    let (tool_b, url_b) = listener().await;
    let platform_task = tokio::spawn(async move {
        let detail = |id: &str, url: &str| serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url});
        let token = |secret: &str, operation: &str| serde_json::json!({"access_token":secret,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":[operation],"ports":[]});
        let replies = [
            detail("a", &url_a),
            token("exec-secret", "toolbox:exec"),
            detail("a", &url_a),
            token("fs-a-secret", "toolbox:fs"),
            detail("b", &url_b),
            token("fs-b-secret", "toolbox:fs"),
        ];
        for value in replies {
            let (mut s, _) = platform.accept().await.unwrap();
            // Platform mint POST has a body, unlike the toolbox mutation.
            let mut data = Vec::new();
            let mut buf = [0; 2048];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0);
                data.extend_from_slice(&buf[..n]);
                if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let h = std::str::from_utf8(&data[..end]).unwrap();
                    let len = header(h, "content-length")
                        .map(|s| s.parse::<usize>().unwrap())
                        .unwrap_or(0);
                    if data.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            assert!(String::from_utf8_lossy(&data).contains("Bearer platform-secret"));
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                value.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        assert!(timeout(Duration::from_millis(300), platform.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let exec = client.prepare_toolbox("a").await.unwrap();
    assert_eq!(exec.expose_access_token(), "exec-secret");
    let a = client.prepare_filesystem("a").await.unwrap();
    let b = client.prepare_filesystem("b").await.unwrap();
    async fn capture(l: TcpListener) -> String {
        let (mut s, _) = l.accept().await.unwrap();
        let h = request(&mut s).await;
        // Detect a delayed unexpected body before returning the acknowledgement.
        let mut extra = [0; 8];
        assert!(timeout(Duration::from_millis(30), s.read(&mut extra))
            .await
            .is_err());
        s.write_all(&reply(201, "", b"")).await.unwrap();
        assert!(timeout(Duration::from_millis(100), l.accept())
            .await
            .is_err());
        h
    }
    let ta = tokio::spawn(capture(tool_a));
    let tb = tokio::spawn(capture(tool_b));
    let (ra, rb) = tokio::join!(
        a.chmod("/one", FilesystemPermissionsOptions::default()),
        b.chmod(
            "/two",
            FilesystemPermissionsOptions {
                mode: Some("".into()),
                owner: None,
                group: Some("staff".into())
            }
        )
    );
    ra.unwrap();
    rb.unwrap();
    let ha = ta.await.unwrap();
    let hb = tb.await.unwrap();
    assert_eq!(
        ha.lines().next().unwrap(),
        "POST /prefix/a/files/permissions?path=%2Fone HTTP/1.1"
    );
    assert_eq!(
        hb.lines().next().unwrap(),
        "POST /prefix/b/files/permissions?path=%2Ftwo&mode=&group=staff HTTP/1.1"
    );
    assert_eq!(header(&ha, "authorization"), Some("Bearer fs-a-secret"));
    assert_eq!(header(&hb, "authorization"), Some("Bearer fs-b-secret"));
    for h in [&ha, &hb] {
        assert!(!h.contains("platform-secret"));
        assert!(!h.contains("exec-secret"));
    }
    assert!(!ha.contains("fs-b-secret"));
    assert!(!hb.contains("fs-a-secret"));
    platform_task.await.unwrap();
}
