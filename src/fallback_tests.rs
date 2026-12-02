use super::*;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};

fn reply(status: u16, typ: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 {status} X\r\nContent-Type: {typ}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}
fn ok() -> Vec<u8> {
    reply(200, "application/json", br#"{"sandboxes":[]}"#)
}
fn code(status: u16, body: &str) -> Vec<u8> {
    reply(status, "application/json", body.as_bytes())
}
struct Server {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Server {
    async fn new(replies: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/secret-url", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let out = requests.clone();
        let task = tokio::spawn(async move {
            for r in replies {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut b = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    b.extend_from_slice(&buf[..n]);
                    if b.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                out.lock().unwrap().push(String::from_utf8(b).unwrap());
                let _ = s.write_all(&r).await;
            }
        });
        Self {
            url,
            requests,
            task,
        }
    }
    fn client(&self) -> DaytonaClient {
        DaytonaClient::new(DaytonaConfig {
            api_key: Some("secret-key".into()),
            api_url: Some(self.url.clone()),
        })
        .unwrap()
    }
    fn targets(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.lines().next().unwrap().to_owned())
            .collect()
    }
}
fn opts() -> ListSandboxesOptions {
    ListSandboxesOptions {
        cursor: Some("secret cursor/+".into()),
        limit: Some(5),
    }
}
fn targets(routes: &[&str]) -> Vec<String> {
    routes
        .iter()
        .map(|r| {
            format!("GET /secret-url/sandboxes{r}?cursor=secret+cursor%2F%2B&limit=5 HTTP/1.1")
        })
        .collect()
}

#[tokio::test]
async fn fallback_cached_recovery_and_headers() {
    for first in [
        reply(404, "text/plain", b"secret-body"),
        reply(
            501,
            "Application/JSON; charset=utf-8",
            br#"{"code":"SEARCH_NOT_\u0043ONFIGURED"}"#,
        ),
    ] {
        let s = Server::new(vec![
            ok(),
            first,
            ok(),
            ok(),
            code(410, r#"{"code":"GONE"}"#),
            ok(),
            ok(),
        ])
        .await;
        let c = s.client();
        for _ in 0..5 {
            c.list_sandboxes(opts()).await.unwrap();
        }
        assert_eq!(
            s.targets(),
            targets(&["/search", "/search", "", "", "", "/search", "/search"])
        );
        for req in s.requests.lock().unwrap().iter() {
            let lower = req.to_ascii_lowercase();
            for h in [
                "authorization: bearer secret-key",
                "accept: application/json",
                "accept-encoding: identity",
                "x-daytona-source: sdk-rust",
            ] {
                assert!(lower.contains(h));
            }
            assert!(req.ends_with("\r\n\r\n"));
        }
    }
}
#[tokio::test]
async fn transitions_survive_failures_and_only_one_fallback() {
    let s = Server::new(vec![
        reply(404, "x", b""),
        code(410, r#"{"code":"GONE"}"#),
        code(410, r#"{"code":"GONE"}"#),
        reply(404, "x", b""),
        reply(404, "x", b""),
        reply(200, "application/json", b"{}"),
        code(410, r#"{"code":"GONE"}"#),
        reply(200, "application/json", b"{}"),
        ok(),
    ])
    .await;
    let c = s.client();
    assert_eq!(
        c.list_sandboxes(opts()).await.unwrap_err(),
        Error::HttpStatus { status: 410 }
    );
    assert_eq!(
        c.list_sandboxes(opts()).await.unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    assert_eq!(
        c.list_sandboxes(opts()).await.unwrap_err(),
        Error::InvalidResponse
    );
    assert_eq!(
        c.list_sandboxes(opts()).await.unwrap_err(),
        Error::InvalidResponse
    );
    c.list_sandboxes(opts()).await.unwrap();
    assert_eq!(
        s.targets(),
        targets(&["/search", "", "", "/search", "/search", "", "", "/search", "/search"])
    );
}
#[tokio::test]
async fn candidates_fail_closed_and_redacted() {
    let deep = format!(
        "{{\"code\":\"SEARCH_NOT_CONFIGURED\",\"x\":{}0{}}}",
        "[".repeat(128),
        "]".repeat(128)
    );
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "text/plain",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#.to_vec(),
        ),
        (
            "application/problem+json",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#.to_vec(),
        ),
        (
            "application/json",
            br#"{"error":"SEARCH_NOT_CONFIGURED"}"#.to_vec(),
        ),
        (
            "application/json",
            br#"{"x":{"code":"SEARCH_NOT_CONFIGURED"}}"#.to_vec(),
        ),
        ("application/json", br#"{"code":1}"#.to_vec()),
        (
            "application/json",
            br#"{"code":"search_not_configured"}"#.to_vec(),
        ),
        (
            "application/json",
            br#"{"code":"SEARCH_UNAVAILABLE"}"#.to_vec(),
        ),
        (
            "application/json",
            br#"{"code":"SEARCH_NOT_CONFIGURED","x":{"a":1,"a":2}}"#.to_vec(),
        ),
        (
            "application/json",
            br#"{"code":"SEARCH_NOT_CONFIGURED","x":1e9999}"#.to_vec(),
        ),
        ("application/json", deep.into_bytes()),
        ("application/json", b"{".to_vec()),
        ("application/json", vec![255]),
        ("application/json", vec![]),
        ("application/json", b"[]".to_vec()),
    ];
    for (typ, body) in cases {
        let s = Server::new(vec![reply(501, typ, &body), ok()]).await;
        let c = s.client();
        let e = c.list_sandboxes(opts()).await.unwrap_err();
        assert_eq!(e, Error::HttpStatus { status: 501 });
        let text = format!("{e} {e:?} {c:?}");
        for secret in ["secret", &s.url] {
            assert!(!text.contains(secret));
        }
        assert!(std::error::Error::source(&e).is_none());
        c.list_sandboxes(opts()).await.unwrap();
        assert_eq!(s.targets(), targets(&["/search", "/search"]));
    }
}
#[tokio::test]
async fn exact_limit_and_independent_clients() {
    for (len, recognized) in [(65_536, true), (65_537, false)] {
        let prefix = br#"{"code":"SEARCH_NOT_CONFIGURED","x":""#;
        let suffix = br#""}"#;
        let mut b = prefix.to_vec();
        b.extend(vec![b'a'; len - prefix.len() - suffix.len()]);
        b.extend(suffix);
        let s = Server::new(vec![reply(501, "application/json", &b), ok(), ok()]).await;
        let c = s.client();
        let separate = s.client();
        if recognized {
            c.list_sandboxes(opts()).await.unwrap();
        } else {
            assert_eq!(
                c.list_sandboxes(opts()).await.unwrap_err(),
                Error::HttpStatus { status: 501 }
            );
        }
        separate.list_sandboxes(opts()).await.unwrap();
        assert_eq!(
            s.targets(),
            if recognized {
                targets(&["/search", "", "/search"])
            } else {
                targets(&["/search", "/search"])
            }
        );
    }
}

#[tokio::test]
async fn iterator_shares_state_and_recovers() {
    let item = |id: &str, next: &str| {
        format!(
            r#"{{"sandboxes":[{{"id":"{id}","name":"n","status":"running","class":"c","region_id":"","cpu":1,"cores_max":1,"memory_mib":1,"disk_mib":1,"port_map":[]}}],"next_cursor":"{next}"}}"#
        )
    };
    let s = Server::new(vec![
        reply(404, "text/plain", b""),
        reply(200, "application/json", item("a", "next").as_bytes()),
        code(410, r#"{"code":"GONE"}"#),
        reply(200, "application/json", item("b", "").as_bytes()),
        ok(),
    ])
    .await;
    let c = s.client();
    let mut it = c.iter_sandboxes(opts());
    assert_eq!(it.next().await.unwrap().unwrap().id, "a");
    assert_eq!(it.next().await.unwrap().unwrap().id, "b");
    assert!(it.next().await.unwrap().is_none());
    c.clone().list_sandboxes(opts()).await.unwrap();
    assert_eq!(
        s.targets(),
        vec![
            "GET /secret-url/sandboxes/search?cursor=secret+cursor%2F%2B&limit=5 HTTP/1.1",
            "GET /secret-url/sandboxes?cursor=secret+cursor%2F%2B&limit=5 HTTP/1.1",
            "GET /secret-url/sandboxes?cursor=next&limit=5 HTTP/1.1",
            "GET /secret-url/sandboxes/search?cursor=next&limit=5 HTTP/1.1",
            "GET /secret-url/sandboxes/search?cursor=secret+cursor%2F%2B&limit=5 HTTP/1.1"
        ]
    );
}

#[tokio::test]
async fn cancelled_iterator_after_transition_retries_in_list_mode() {
    use tokio::sync::mpsc;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        for i in 0..3 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            tx.send(
                String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap()
                    .to_string(),
            )
            .unwrap();
            match i {
                0 => socket.write_all(&reply(404, "x", b"")).await.unwrap(),
                1 => {
                    tokio::spawn(async move {
                        let mut b = [0; 1];
                        let _ = socket.read(&mut b).await;
                    });
                }
                _ => socket.write_all(&ok()).await.unwrap(),
            }
        }
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("key".into()),
        api_url: Some(url),
    })
    .unwrap();
    let mut it = c.iter_sandboxes(ListSandboxesOptions {
        cursor: Some("retry".into()),
        limit: None,
    });
    {
        let fut = it.next();
        tokio::pin!(fut);
        tokio::select! {x=&mut fut=>panic!("unexpected {x:?}"), _=async {rx.recv().await.unwrap();rx.recv().await.unwrap();}=>{}}
    }
    assert!(it.next().await.unwrap().is_none());
    assert!(rx
        .recv()
        .await
        .unwrap()
        .starts_with("GET /sandboxes?cursor=retry "));
    task.await.unwrap();
}

#[tokio::test]
async fn candidate_timeout_broken_body_encoding_and_small_cap() {
    let mut encoded = reply(
        501,
        "application/json",
        br#"{"code":"SEARCH_NOT_CONFIGURED"}"#,
    );
    let marker = b"Content-Length:";
    let p = encoded
        .windows(marker.len())
        .position(|v| v == marker)
        .unwrap();
    encoded.splice(p..p, b"Content-Encoding: gzip\r\n".iter().copied());
    let broken=b"HTTP/1.1 501 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{".to_vec();
    for r in [
        encoded,
        broken,
        code(501, r#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
    ] {
        let s = Server::new(vec![r, ok()]).await;
        let c = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some("key".into()),
                api_url: Some(s.url.clone()),
            },
            TIMEOUT,
            16,
        )
        .unwrap();
        assert_eq!(
            c.list_sandboxes(opts()).await.unwrap_err(),
            Error::HttpStatus { status: 501 }
        );
        c.list_sandboxes(opts()).await.unwrap();
        assert_eq!(s.targets(), targets(&["/search", "/search"]));
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut b = [0; 4096];
        assert!(socket.read(&mut b).await.unwrap() > 0);
        socket
            .write_all(
                b"HTTP/1.1 501 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    });
    let c = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("key".into()),
            api_url: Some(url),
        },
        Duration::from_millis(30),
        MAX_BODY,
    )
    .unwrap();
    assert_eq!(
        c.list_sandboxes(Default::default()).await.unwrap_err(),
        Error::HttpStatus { status: 501 }
    );
    task.await.unwrap();
}

#[tokio::test]
async fn concurrent_snapshot_and_fallback_does_not_transition() {
    use tokio::sync::{mpsc, oneshot};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        for i in 0..6 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            tx.send(
                String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned(),
            )
            .unwrap();
            if i == 0 {
                socket.write_all(&reply(404, "x", b"")).await.unwrap();
            } else if i == 1 {
                tokio::spawn(async move {
                    let _ = release_rx.await;
                    let _ = socket.write_all(&code(410, r#"{"code":"GONE"}"#)).await;
                });
                break;
            }
        }
        for i in 0..4 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            tx.send(
                String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned(),
            )
            .unwrap();
            let r = if i == 0 {
                code(410, r#"{"code":"GONE"}"#)
            } else if i == 1 {
                reply(404, "x", b"")
            } else {
                ok()
            };
            socket.write_all(&r).await.unwrap();
        }
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("key".into()),
        api_url: Some(url),
    })
    .unwrap();
    // First search transitions to list and its fallback remains pending.
    let ca = c.clone();
    let a = tokio::spawn(async move { ca.list_sandboxes(Default::default()).await });
    assert!(rx.recv().await.unwrap().contains("/sandboxes/search "));
    assert!(rx.recv().await.unwrap().contains("/sandboxes "));
    // A second call can snapshot list while the first is held; it clears list.
    let cb = c.clone();
    let b = tokio::spawn(async move { cb.list_sandboxes(Default::default()).await });
    assert!(rx.recv().await.unwrap().contains("/sandboxes "));
    assert!(rx.recv().await.unwrap().contains("/sandboxes/search "));
    assert_eq!(
        b.await.unwrap().unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    // Held first request is itself a fallback, so its GONE cannot trigger another transition.
    release_tx.send(()).unwrap();
    assert_eq!(
        a.await.unwrap().unwrap_err(),
        Error::HttpStatus { status: 410 }
    );
    // The held fallback did not undo the other call’s transition to search.
    c.list_sandboxes(Default::default()).await.unwrap();
    assert!(rx.recv().await.unwrap().contains("/sandboxes/search "));
    c.list_sandboxes(Default::default()).await.unwrap();
    assert!(rx.recv().await.unwrap().contains("/sandboxes/search "));
    server.await.unwrap();
}

#[tokio::test]
async fn concurrent_transitions_last_store_wins() {
    use tokio::sync::{mpsc, oneshot};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        for i in 0..5 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            tx.send(
                String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned(),
            )
            .unwrap();
            if i == 0 {
                tokio::spawn(async move {
                    let _ = release_rx.await;
                    let _ = socket.write_all(&reply(404, "x", b"")).await;
                });
                break;
            }
        }
        for i in 0..5 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            tx.send(
                String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned(),
            )
            .unwrap();
            let r = match i {
                0 => reply(404, "x", b""),
                1 => ok(),
                2 => code(410, r#"{"code":"GONE"}"#),
                _ => ok(),
            };
            socket.write_all(&r).await.unwrap();
        }
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("key".into()),
        api_url: Some(url),
    })
    .unwrap();
    let ca = c.clone();
    let a = tokio::spawn(async move { ca.list_sandboxes(Default::default()).await });
    assert!(rx.recv().await.unwrap().contains("/search "));
    c.list_sandboxes(Default::default()).await.unwrap();
    assert!(rx.recv().await.unwrap().contains("/search "));
    assert!(rx.recv().await.unwrap().contains("/sandboxes "));
    c.list_sandboxes(Default::default()).await.unwrap();
    assert!(rx.recv().await.unwrap().contains("/sandboxes "));
    assert!(rx.recv().await.unwrap().contains("/search "));
    release_tx.send(()).unwrap();
    a.await.unwrap().unwrap();
    assert!(rx.recv().await.unwrap().contains("/sandboxes "));
    assert!(c.list_mode.load(Ordering::SeqCst));
    server.await.unwrap();
}

#[tokio::test]
async fn search_404_does_not_wait_for_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let mut b = [0; 4096];
        assert!(first.read(&mut b).await.unwrap() > 0);
        first
            .write_all(b"HTTP/1.1 404 X\r\nContent-Length: 99999\r\nContent-Encoding: gzip\r\n\r\n")
            .await
            .unwrap();
        let (mut second, _) = listener.accept().await.unwrap();
        assert!(second.read(&mut b).await.unwrap() > 0);
        second.write_all(&ok()).await.unwrap();
        drop(first);
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("key".into()),
        api_url: Some(url),
    })
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), c.list_sandboxes(Default::default()))
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn unrelated_statuses_and_recovery_search_501() {
    for status in [410, 500, 503] {
        let s = Server::new(vec![code(status, r#"{"code":"GONE"}"#), ok()]).await;
        let c = s.client();
        assert_eq!(
            c.list_sandboxes(opts()).await.unwrap_err(),
            Error::HttpStatus { status }
        );
        c.list_sandboxes(opts()).await.unwrap();
        assert_eq!(s.targets(), targets(&["/search", "/search"]));
    }
    let s = Server::new(vec![
        reply(404, "x", b""),
        ok(),
        reply(404, "x", b""),
        code(410, r#"{"code":"GONE"}"#),
        code(501, r#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
        ok(),
    ])
    .await;
    let c = s.client();
    c.list_sandboxes(opts()).await.unwrap();
    assert_eq!(
        c.list_sandboxes(opts()).await.unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    assert_eq!(
        c.list_sandboxes(opts()).await.unwrap_err(),
        Error::HttpStatus { status: 501 }
    );
    c.list_sandboxes(opts()).await.unwrap();
    assert_eq!(
        s.targets(),
        targets(&["/search", "", "", "", "/search", "/search"])
    );
}

#[tokio::test]
async fn cancellation_before_recognition_preserves_search() {
    use tokio::sync::mpsc;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let mut b = [0; 4096];
        assert!(first.read(&mut b).await.unwrap() > 0);
        first
            .write_all(
                b"HTTP/1.1 501 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
            )
            .await
            .unwrap();
        tx.send(()).unwrap();
        let (mut second, _) = listener.accept().await.unwrap();
        let n = second.read(&mut b).await.unwrap();
        let request = String::from_utf8_lossy(&b[..n]).into_owned();
        second.write_all(&ok()).await.unwrap();
        request
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("key".into()),
        api_url: Some(url),
    })
    .unwrap();
    {
        let f = c.list_sandboxes(Default::default());
        tokio::pin!(f);
        tokio::select! {v=&mut f=>panic!("unexpected {v:?}"),_=rx.recv()=>{}}
    }
    c.list_sandboxes(Default::default()).await.unwrap();
    assert!(task.await.unwrap().starts_with("GET /sandboxes/search "));
}

#[tokio::test]
async fn chunked_candidate_limit_without_reliable_length() {
    for len in [65536, 65537] {
        for length in ["", "Content-Length: 1\r\n"] {
            let p = br#"{"code":"SEARCH_NOT_CONFIGURED","x":""#;
            let end = br#""}"#;
            let mut body = p.to_vec();
            body.extend(vec![b'x'; len - p.len() - end.len()]);
            body.extend_from_slice(end);
            let mut r=format!("HTTP/1.1 501 X\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{length}Connection: close\r\n\r\n{:x}\r\n",body.len()).into_bytes();
            r.extend(body);
            r.extend(b"\r\n0\r\n\r\n");
            let s = Server::new(vec![r, ok()]).await;
            let c = s.client();
            let result = c.list_sandboxes(opts()).await;
            if len == 65536 {
                result.unwrap();
                assert_eq!(s.targets(), targets(&["/search", ""]));
            } else {
                assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 501 });
                c.list_sandboxes(opts()).await.unwrap();
                assert_eq!(s.targets(), targets(&["/search", "/search"]));
            }
        }
    }
}

#[tokio::test]
async fn nonidentity_encoding_rejects_otherwise_recognized_under_cap_body() {
    let body = br#"{"code":"SEARCH_NOT_CONFIGURED"}"#;
    let mut encoded = reply(501, "application/json", body);
    let marker = b"Content-Length:";
    let p = encoded
        .windows(marker.len())
        .position(|v| v == marker)
        .unwrap();
    encoded.splice(p..p, b"Content-Encoding: gzip\r\n".iter().copied());
    let s = Server::new(vec![encoded, ok()]).await;
    let c = s.client();
    assert_eq!(
        c.list_sandboxes(opts()).await.unwrap_err(),
        Error::HttpStatus { status: 501 }
    );
    c.list_sandboxes(opts()).await.unwrap();
    assert_eq!(s.targets(), targets(&["/search", "/search"]));
}

#[tokio::test]
async fn cached_list_unrecognized_410_never_recovers() {
    let cases = [
        reply(410, "application/json", br#"{}"#),
        reply(410, "application/json", br#"{"code":"NOT_GONE"}"#),
        reply(410, "application/json", br#"{"inner":{"code":"GONE"}}"#),
        reply(410, "application/json", br#"{"code":"GONE""#),
        reply(410, "application/problem+json", br#"{"code":"GONE"}"#),
        reply(410, "text/plain", br#"{"code":"GONE"}"#),
    ];
    for candidate in cases {
        let s = Server::new(vec![reply(404, "x", b""), ok(), candidate, ok()]).await;
        let c = s.client();
        c.list_sandboxes(opts()).await.unwrap();
        assert_eq!(
            c.list_sandboxes(opts()).await.unwrap_err(),
            Error::HttpStatus { status: 410 }
        );
        c.list_sandboxes(opts()).await.unwrap();
        assert_eq!(s.targets(), targets(&["/search", "", "", ""]));
    }
}

#[tokio::test]
async fn cancellation_after_recovery_transition_preserves_search() {
    use tokio::sync::mpsc;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        for i in 0..5 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut b = [0; 4096];
            loop {
                let n = socket.read(&mut b).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&b[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            tx.send(
                String::from_utf8(request)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned(),
            )
            .unwrap();
            match i {
                0 => socket.write_all(&reply(404, "x", b"")).await.unwrap(),
                1 | 4 => socket.write_all(&ok()).await.unwrap(),
                2 => socket
                    .write_all(&code(410, r#"{"code":"GONE"}"#))
                    .await
                    .unwrap(),
                3 => {
                    tokio::spawn(async move {
                        let mut b = [0; 1];
                        let _ = socket.read(&mut b).await;
                    });
                }
                _ => unreachable!(),
            }
        }
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("key".into()),
        api_url: Some(url),
    })
    .unwrap();
    let options = ListSandboxesOptions {
        cursor: Some("retry".into()),
        limit: Some(5),
    };
    c.list_sandboxes(options.clone()).await.unwrap();
    assert_eq!(
        rx.recv().await.unwrap(),
        "GET /sandboxes/search?cursor=retry&limit=5 HTTP/1.1"
    );
    assert_eq!(
        rx.recv().await.unwrap(),
        "GET /sandboxes?cursor=retry&limit=5 HTTP/1.1"
    );
    {
        let f = c.list_sandboxes(options.clone());
        tokio::pin!(f);
        tokio::select! {
            result = &mut f => panic!("unexpected completion: {result:?}"),
            _ = async {
                assert_eq!(rx.recv().await.unwrap(), "GET /sandboxes?cursor=retry&limit=5 HTTP/1.1");
                assert_eq!(rx.recv().await.unwrap(), "GET /sandboxes/search?cursor=retry&limit=5 HTTP/1.1");
            } => {}
        }
    }
    c.list_sandboxes(options).await.unwrap();
    assert_eq!(
        rx.recv().await.unwrap(),
        "GET /sandboxes/search?cursor=retry&limit=5 HTTP/1.1"
    );
    server.await.unwrap();
}
