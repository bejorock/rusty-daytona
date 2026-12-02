#![cfg(unix)]

use super::*;
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

struct Fixture(tempfile::TempDir);
impl Fixture {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn path(&self) -> PathBuf {
        self.0.path().join("local-secret-marker")
    }
    fn entries(&self) -> Vec<std::ffi::OsString> {
        let mut entries: Vec<_> = std::fs::read_dir(self.0.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "fs-secret-marker".into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8(bytes).unwrap();
        }
    }
}
fn header<'a>(h: &'a str, name: &str) -> &'a str {
    h.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
        .unwrap()
}
fn response(status: u16, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}
async fn serve(l: TcpListener, reply: Vec<u8>) -> String {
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
        assert!(!rendered.contains(secret), "error disclosed a secret");
    }
    use std::error::Error as _;
    assert!(e.source().is_none());
}
fn unchanged(f: &Fixture, old: &[u8]) {
    assert_eq!(std::fs::read(f.path()).unwrap(), old);
    assert_eq!(
        f.entries(),
        vec![std::ffi::OsString::from("local-secret-marker")]
    );
}

#[tokio::test]
async fn preflight_order_and_unsupported_have_no_network_or_worker() {
    let f = Fixture::new();
    let (l, url) = listener().await;
    let p = fs(url);
    for (remote, limit, supported, expected) in [
        ("not-absolute", 0, false, vec!["download path"]),
        ("/valid", 0, false, vec!["download path", "download limit"]),
        (
            "/valid",
            1_048_577,
            true,
            vec!["download path", "download limit"],
        ),
        ("/valid", 1, false, vec!["download path", "download limit"]),
    ] {
        VALIDATION_TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
        let result = p
            .download_file_inner(
                remote,
                &f.path(),
                limit,
                Duration::from_secs(1),
                supported,
                |_, _| panic!("worker called"),
            )
            .await;
        let trace = VALIDATION_TRACE.with(|t| t.borrow_mut().take().unwrap());
        assert_eq!(trace, expected);
        assert!(matches!(result, Err(Error::InvalidConfig)));
        assert!(f.entries().is_empty());
    }
    assert!(timeout(Duration::from_millis(80), l.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn public_download_commits_empty_binary_cap_and_replaces_old_file() {
    use std::os::unix::fs::PermissionsExt;
    for payload in [
        vec![],
        b"\0\xffbinary\r\n".to_vec(),
        vec![0xa5; 17],
        vec![0x81; 1_048_576],
    ] {
        for existing in [false, true] {
            let f = Fixture::new();
            if existing {
                std::fs::write(f.path(), b"old").unwrap();
                std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o640)).unwrap();
            }
            let (l, url) = listener().await;
            let server = tokio::spawn(serve(
                l,
                response(200, "Content-Type: application/octet-stream\r\n", &payload),
            ));
            let p = fs(url);
            p.download_file("//./../ a+%?#雪\0\r\n", &f.path(), payload.len().max(1))
                .await
                .unwrap();
            assert_eq!(std::fs::read(f.path()).unwrap(), payload);
            let mode = std::fs::metadata(f.path()).unwrap().permissions().mode() & 0o777;
            if existing {
                assert_eq!(mode, 0o640);
            } else {
                assert_eq!(mode & !0o600, 0);
            }
            assert_eq!(
                f.entries(),
                vec![std::ffi::OsString::from("local-secret-marker")]
            );
            let req = server.await.unwrap();
            assert!(req.starts_with("GET /prefix/files/download?path=%2F%2F.%2F..%2F%20a%2B%25%3F%23%E9%9B%AA%00%0D%0A HTTP/1.1\r\n"));
            assert_eq!(header(&req, "authorization"), "Bearer fs-secret-marker");
            assert_eq!(header(&req, "accept"), "application/octet-stream");
            assert_eq!(header(&req, "accept-encoding"), "identity");
            assert_eq!(header(&req, "x-daytona-source"), "sdk-rust");
            assert_eq!(
                header(&req, "x-daytona-sdk-version"),
                env!("CARGO_PKG_VERSION")
            );
            assert_eq!(
                header(&req, "user-agent"),
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION"))
            );
            assert!(req.ends_with("\r\n\r\n"));
            assert!(!req.to_ascii_lowercase().contains("content-length:"));
        }
    }
}

#[tokio::test]
async fn network_errors_are_sanitized_and_never_modify_destination() {
    let cases: Vec<(Vec<u8>, u16)> = vec![
        (response(401, "", b"body-secret-marker"), 401),
        (response(302, "Location: http://127.0.0.1:1/\r\n", b"body-secret-marker"), 302),
        (response(200, "Content-Type: text/plain\r\n", b"body-secret-marker"), 1),
        (response(200, "Content-Type: application/octet-stream\r\nContent-Encoding: gzip\r\n", b"body-secret-marker"), 1),
        (response(200, "Content-Type: application/octet-stream\r\nContent-Type: application/octet-stream\r\n", b"body-secret-marker"), 1),
        (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 8\r\nConnection: close\r\n\r\nabc".to_vec(), 2),
    ];
    for (reply, kind) in cases {
        let f = Fixture::new();
        std::fs::write(f.path(), b"old-secret-marker").unwrap();
        let (l, url) = listener().await;
        let p = fs(url);
        let server = tokio::spawn(serve(l, reply));
        let e = p
            .download_file("/remote-secret-marker", &f.path(), 1024)
            .await
            .unwrap_err();
        match kind {
            1 => assert!(matches!(e, Error::InvalidResponse)),
            2 => assert!(matches!(e, Error::Transport)),
            _ => assert!(matches!(e, Error::HttpStatus { status } if status == kind)),
        }
        safe_error(
            &e,
            &[
                "remote-secret-marker",
                "local-secret-marker",
                "body-secret-marker",
                "fs-secret-marker",
                &p.endpoint,
            ],
        );
        unchanged(&f, b"old-secret-marker");
        server.await.unwrap();
    }
}

#[tokio::test]
async fn actual_chunked_stream_counts_inclusive_cap_without_trusting_length() {
    for misleading in [false, true] {
        for size in [4096, 4097] {
            let f = Fixture::new();
            std::fs::write(f.path(), b"old").unwrap();
            let (l, url) = listener().await;
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                request(&mut s).await;
                let length = if misleading {
                    "Content-Length: 1\r\n"
                } else {
                    ""
                };
                s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                let data = vec![0xc3; size];
                for chunk in data.chunks(1024) {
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
            let result = fs(url).download_file("/x", &f.path(), 4096).await;
            if size == 4096 {
                result.unwrap();
                assert_eq!(std::fs::read(f.path()).unwrap(), vec![0xc3; size]);
            } else {
                assert!(matches!(result, Err(Error::ResponseTooLarge)));
                unchanged(&f, b"old");
            }
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn held_response_and_pre_worker_cancellation_do_no_destination_work() {
    for (body_held, cancel) in [(false, false), (true, false), (false, true), (true, true)] {
        let f = Fixture::new();
        std::fs::write(f.path(), b"old").unwrap();
        let (l, url) = listener().await;
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if body_held {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4\r\nConnection: close\r\n\r\nab").await.unwrap();
            }
            ready_tx.send(()).unwrap();
            release_rx.await.unwrap();
            if body_held {
                let _ = s.write_all(b"cd").await;
            } else {
                let _ = s
                    .write_all(&response(
                        200,
                        "Content-Type: application/octet-stream\r\n",
                        b"abcd",
                    ))
                    .await;
            }
            assert!(timeout(Duration::from_millis(100), l.accept())
                .await
                .is_err());
        });
        let called = Arc::new(AtomicBool::new(false));
        let observed = called.clone();
        let path = f.path();
        let task = tokio::spawn(async move {
            fs(url)
                .download_file_inner(
                    "/x",
                    &path,
                    4,
                    Duration::from_secs(3),
                    true,
                    move |path, bytes| {
                        observed.store(true, Ordering::SeqCst);
                        assert_eq!(bytes, b"abcd");
                        std::fs::write(path, bytes).map_err(|_| Error::InvalidConfig)
                    },
                )
                .await
        });
        ready_rx.await.unwrap();
        assert!(!called.load(Ordering::SeqCst));
        unchanged(&f, b"old");
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            release_tx.send(()).unwrap();
            server.await.unwrap();
            assert!(!called.load(Ordering::SeqCst));
            unchanged(&f, b"old");
        } else {
            release_tx.send(()).unwrap();
            task.await.unwrap().unwrap();
            assert!(called.load(Ordering::SeqCst));
            assert_eq!(std::fs::read(f.path()).unwrap(), b"abcd");
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn header_and_body_deadlines_are_sanitized_and_never_spawn_worker() {
    for body_held in [false, true] {
        let f = Fixture::new();
        std::fs::write(f.path(), b"old").unwrap();
        let (l, url) = listener().await;
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if body_held {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 10\r\nConnection: close\r\n\r\nx").await.unwrap();
            }
            ready_tx.send(()).unwrap();
            release_rx.await.unwrap();
            assert!(timeout(Duration::from_millis(80), l.accept())
                .await
                .is_err());
        });
        let p = fs(url);
        let endpoint = p.endpoint.clone();
        let path = f.path();
        let task = tokio::spawn(async move {
            p.download_file_inner(
                "/remote-secret-marker",
                &path,
                16,
                Duration::from_millis(250),
                true,
                |_, _| panic!("worker called"),
            )
            .await
        });
        ready_rx.await.unwrap();
        unchanged(&f, b"old");
        let e = task.await.unwrap().unwrap_err();
        assert!(matches!(e, Error::Timeout));
        safe_error(
            &e,
            &[
                "remote-secret-marker",
                "local-secret-marker",
                "fs-secret-marker",
                &endpoint,
            ],
        );
        unchanged(&f, b"old");
        release_tx.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn independent_real_preparations_use_only_their_own_fs_bearer() {
    let (platform, url) = listener().await;
    let (one, one_url) = listener().await;
    let (two, two_url) = listener().await;
    let preparation = tokio::spawn(async move {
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
            let req = request(&mut s).await;
            assert_eq!(header(&req, "authorization"), "Bearer platform-secret");
            s.write_all(&response(
                200,
                "Content-Type: application/json\r\n",
                value.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        assert!(timeout(Duration::from_millis(250), platform.accept())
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
    let make_server = |l: TcpListener, token: &'static str, other: &'static str| {
        tokio::spawn(async move {
            let req = serve(
                l,
                response(
                    200,
                    "Content-Type: application/octet-stream\r\n",
                    b"fixture",
                ),
            )
            .await;
            assert!(req.starts_with("GET /prefix/id/files/download?path=%2Fx HTTP/1.1\r\n"));
            assert_eq!(header(&req, "authorization"), format!("Bearer {token}"));
            for secret in [other, "platform-secret", "exec-secret"] {
                assert!(!req.contains(secret));
            }
        })
    };
    let s1 = make_server(one, "fs-one-secret", "fs-two-secret");
    let s2 = make_server(two, "fs-two-secret", "fs-one-secret");
    let f = Fixture::new();
    for p in [&a, &b] {
        let debug = format!("{p:?}");
        for secret in [
            "fs-one-secret",
            "fs-two-secret",
            "platform-secret",
            "127.0.0.1",
        ] {
            assert!(!debug.contains(secret));
        }
        p.download_file("/x", &f.path(), 7).await.unwrap();
        assert_eq!(std::fs::read(f.path()).unwrap(), b"fixture");
    }
    s1.await.unwrap();
    s2.await.unwrap();
    preparation.await.unwrap();
}

#[tokio::test]
async fn local_path_errors_follow_successful_response_and_are_redacted() {
    let f = Fixture::new();
    for path in [
        f.0.path().join("missing-parent/local-secret-marker"),
        Path::new("/").to_path_buf(),
    ] {
        let (l, url) = listener().await;
        let p = fs(url);
        let task = tokio::spawn(serve(
            l,
            response(
                200,
                "Content-Type: application/octet-stream\r\n",
                b"body-secret-marker",
            ),
        ));
        let e = p
            .download_file("/remote-secret-marker", &path, 64)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::InvalidConfig));
        safe_error(
            &e,
            &[
                "remote-secret-marker",
                "local-secret-marker",
                "body-secret-marker",
                "fs-secret-marker",
                &p.endpoint,
            ],
        );
        assert!(f.entries().is_empty());
        task.await.unwrap();
    }
}
