#![cfg(unix)]

use super::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new(bytes: &[u8]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "daytona-upload-http-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("local-secret.txt"), bytes).unwrap();
        Self(dir)
    }
    fn path(&self) -> PathBuf {
        self.0.join("local-secret.txt")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/base", l.local_addr().unwrap());
    (l, url)
}
fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "fs-secret-marker".into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..p]).unwrap();
            let len: usize = h
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= p + 4 + len {
                return (h.to_owned(), data[p + 4..p + 4 + len].to_vec());
            }
        }
    }
}
fn header<'a>(h: &'a str, name: &str) -> &'a str {
    h.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
        .unwrap()
}
fn part<'a>(headers: &str, body: &'a [u8]) -> (String, String, &'a [u8]) {
    let boundary = header(headers, "content-type")
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    let data = body
        .strip_prefix(format!("--{boundary}\r\n").as_bytes())
        .unwrap();
    let p = data.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let h = std::str::from_utf8(&data[..p]).unwrap();
    assert_eq!(h.lines().count(), 2);
    let filename = header(h, "content-disposition")
        .strip_prefix("form-data; name=\"file\"; filename=\"")
        .unwrap()
        .strip_suffix('"')
        .unwrap();
    let payload = data[p + 4..]
        .strip_suffix(format!("\r\n--{boundary}--\r\n").as_bytes())
        .unwrap();
    (
        filename.to_owned(),
        header(h, "content-type").to_owned(),
        payload,
    )
}
fn response(status: u16, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
async fn capture(l: TcpListener, reply: Vec<u8>) -> (String, Vec<u8>) {
    let (mut s, _) = l.accept().await.unwrap();
    let req = request(&mut s).await;
    let _ = s.write_all(&reply).await;
    assert!(timeout(Duration::from_millis(80), l.accept())
        .await
        .is_err());
    req
}
fn safe_error(e: &Error, secrets: &[&str]) {
    let rendered = format!("{e} {e:?}");
    for secret in secrets {
        assert!(!rendered.contains(secret), "error disclosed secret");
    }
    use std::error::Error as _;
    let mut source = e.source();
    while let Some(s) = source {
        let rendered = format!("{s} {s:?}");
        for secret in secrets {
            assert!(!rendered.contains(secret), "error source disclosed secret");
        }
        source = s.source();
    }
}

#[tokio::test]
async fn public_upload_matches_byte_helper_and_independent_multipart_expectations() {
    for (payload, path, encoded, filename, mime) in [
        (
            vec![],
            "/remote/folder/",
            "%2Fremote%2Ffolder%2F",
            "file",
            "application/octet-stream",
        ),
        (
            b"\0\xffbinary\r\n--daytona-boundary-0\r\n".to_vec(),
            "/remote/space #雪.bin",
            "%2Fremote%2Fspace%20%23%E9%9B%AA.bin",
            "space #雪.bin",
            "application/octet-stream",
        ),
        (
            vec![0xa5; 1_048_576],
            "/remote/data.txt",
            "%2Fremote%2Fdata.txt",
            "data.txt",
            "text/plain",
        ),
    ] {
        let local = Fixture::new(&payload);
        for atomic in [false, true] {
            let (l, url) = listener().await;
            let f = fs(url);
            let server = tokio::spawn(async move {
                let mut result = Vec::new();
                for _ in 0..2 {
                    let (mut s, _) = l.accept().await.unwrap();
                    result.push(request(&mut s).await);
                    s.write_all(&response(204, "", b"")).await.unwrap();
                }
                assert!(timeout(Duration::from_millis(80), l.accept())
                    .await
                    .is_err());
                result
            });
            f.upload_file(&local.path(), path, atomic).await.unwrap();
            f.write_bytes_with_atomic(path, &payload, atomic)
                .await
                .unwrap();
            let requests = server.await.unwrap();
            assert_eq!(requests[0], requests[1]);
            let (h, b) = &requests[0];
            assert_eq!(
                h.lines().next().unwrap(),
                format!(
                    "POST /base/files/upload?path={encoded}{} HTTP/1.1",
                    if atomic { "&atomic=true" } else { "" }
                )
            );
            assert_eq!(header(h, "authorization"), "Bearer fs-secret-marker");
            assert_eq!(header(h, "accept"), "application/json");
            assert_eq!(header(h, "accept-encoding"), "identity");
            assert_eq!(header(h, "x-daytona-source"), "sdk-rust");
            assert_eq!(
                header(h, "x-daytona-sdk-version"),
                env!("CARGO_PKG_VERSION")
            );
            assert_eq!(
                header(h, "user-agent"),
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(
                part(h, b),
                (filename.to_owned(), mime.to_owned(), payload.as_slice())
            );
        }
    }
}

#[tokio::test]
async fn real_preparation_keeps_endpoint_and_grant_pairs_separate() {
    let (platform, url) = listener().await;
    let (one, one_url) = listener().await;
    let (two, two_url) = listener().await;
    let server = tokio::spawn(async move {
        let detail = |url: &str| serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url});
        let token = |secret: &str, op: &str| serde_json::json!({"access_token":secret,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":[op],"ports":[]});
        for value in [
            detail(&one_url),
            token("exec-secret", "toolbox:exec"),
            detail(&one_url),
            token("fs-one-secret", "toolbox:fs"),
            detail(&two_url),
            token("fs-two-secret", "toolbox:fs"),
        ] {
            let (mut s, _) = platform.accept().await.unwrap();
            let (h, _) = request(&mut s).await;
            assert_eq!(header(&h, "authorization"), "Bearer platform-secret");
            s.write_all(&response(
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
        api_url: Some(url),
    })
    .unwrap();
    let _exec = client.prepare_toolbox("id").await.unwrap();
    let a = client.prepare_filesystem("id").await.unwrap();
    let b = client.prepare_filesystem("id").await.unwrap();
    let serve = |l: TcpListener, token: &'static str, other: &'static str| {
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let (h, body) = request(&mut s).await;
            assert_eq!(
                h.lines().next().unwrap(),
                "POST /base/id/files/upload?path=%2Fx.bin&atomic=true HTTP/1.1"
            );
            assert_eq!(header(&h, "authorization"), format!("Bearer {token}"));
            for secret in [other, "platform-secret", "exec-secret"] {
                assert!(!h.contains(secret));
            }
            assert_eq!(
                part(&h, &body),
                (
                    "x.bin".into(),
                    "application/octet-stream".into(),
                    &b"fixture"[..]
                )
            );
            s.write_all(&response(204, "", b"")).await.unwrap();
            assert!(timeout(Duration::from_millis(100), l.accept())
                .await
                .is_err());
        })
    };
    let t1 = serve(one, "fs-one-secret", "fs-two-secret");
    let t2 = serve(two, "fs-two-secret", "fs-one-secret");
    let local = Fixture::new(b"fixture");
    for f in [&a, &b] {
        let debug = format!("{f:?}");
        for secret in [
            "fs-one-secret",
            "fs-two-secret",
            "platform-secret",
            "127.0.0.1",
        ] {
            assert!(!debug.contains(secret));
        }
        f.upload_file(&local.path(), "/x.bin", true).await.unwrap();
    }
    t1.await.unwrap();
    t2.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn acknowledgement_status_strict_json_redirect_and_redaction() {
    let local = Fixture::new(b"content-secret-marker");
    for (status, extra, body, kind) in [
        (200, "Content-Type: application/json\r\n", &b"{}"[..], 0),
        (
            200,
            "Content-Type: application/json\r\n",
            &b"{\"x\":1,\"x\":2}"[..],
            1,
        ),
        (
            200,
            "Content-Encoding: gzip\r\n",
            &b"response-secret-marker"[..],
            1,
        ),
        (401, "", &b"response-secret-marker"[..], 401),
        (409, "", &b"response-secret-marker"[..], 409),
        (302, "Location: http://127.0.0.1:1/\r\n", &b""[..], 302),
    ] {
        let (l, url) = listener().await;
        let f = fs(url);
        let task = tokio::spawn(capture(l, response(status, extra, body)));
        let r = f
            .upload_file(&local.path(), "/remote-secret-marker.bin", true)
            .await;
        match kind {
            0 => assert!(r.is_ok()),
            1 => assert!(matches!(r, Err(Error::InvalidResponse))),
            _ => assert!(matches!(r, Err(Error::HttpStatus { status }) if status == kind)),
        }
        if let Err(e) = r {
            safe_error(
                &e,
                &[
                    local.path().to_str().unwrap(),
                    "local-secret.txt",
                    "/remote-secret-marker.bin",
                    "content-secret-marker",
                    "response-secret-marker",
                    "fs-secret-marker",
                    &f.endpoint,
                ],
            );
        }
        let (h, b) = task.await.unwrap();
        assert_eq!(part(&h, &b).2, b"content-secret-marker");
    }
}

#[tokio::test]
async fn actual_streamed_ack_bounds_ignore_missing_and_misleading_length() {
    let local = Fixture::new(b"payload");
    for misleading in [false, true] {
        for size in [65_536, 65_537] {
            let (l, url) = listener().await;
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let (h, b) = request(&mut s).await;
                assert_eq!(part(&h, &b).2, b"payload");
                let length = if misleading {
                    "Content-Length: 1\r\n"
                } else {
                    ""
                };
                s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                let mut data = vec![b' '; size];
                data[0] = b'0';
                for chunk in data.chunks(4096) {
                    if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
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
                assert!(timeout(Duration::from_millis(80), l.accept())
                    .await
                    .is_err());
            });
            let result = fs(url).upload_file(&local.path(), "/x", false).await;
            if size == 65_536 {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::ResponseTooLarge)));
            }
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn stalled_http_timeout_and_cancellation_follow_observed_request() {
    let local = Fixture::new(b"timeout-content");
    for (cancel, stall_body) in [(false, false), (false, true), (true, false)] {
        let (l, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let (h, b) = request(&mut s).await;
            assert_eq!(
                h.lines().next().unwrap(),
                "POST /base/files/upload?path=%2Ftimeout-secret&atomic=true HTTP/1.1"
            );
            assert_eq!(part(&h, &b).2, b"timeout-content");
            if stall_body {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nx")
                    .await
                    .unwrap();
            }
            tx.send(()).unwrap();
            assert!(timeout(Duration::from_millis(250), l.accept())
                .await
                .is_err());
        });
        let path = local.path();
        let call = tokio::spawn(async move {
            let f = fs(url);
            if cancel {
                f.upload_file(&path, "/timeout-secret", true).await
            } else {
                f.upload_file_inner(
                    &path,
                    "/timeout-secret",
                    true,
                    Duration::from_millis(150),
                    |p| upload_file::read_local_with_hook(&p, |_, _| Ok(())),
                )
                .await
            }
        });
        rx.await.unwrap();
        if cancel {
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
        } else {
            let e = call.await.unwrap().unwrap_err();
            assert!(matches!(e, Error::Timeout));
            safe_error(
                &e,
                &[
                    "timeout-secret",
                    "timeout-content",
                    "fs-secret-marker",
                    local.path().to_str().unwrap(),
                ],
            );
        }
        server.await.unwrap();
    }
}
