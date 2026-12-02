use super::*;
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
async fn prepared(target: &TcpListener, token: &'static str) -> PreparedToolbox {
    let platform = listener().await;
    let api_url = format!("http://{}", platform.local_addr().unwrap());
    let target_url = format!("http://{}/url-secret/prefix", target.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let detail = json!({"id":"box/one", "name":"name", "status":"running", "class":"class", "region_id":"", "cpu":1, "cores_max":2, "memory_mib":3, "disk_mib":4, "port_map":[], "toolbox_proxy_url":target_url});
        let grant = json!({"access_token":token, "token_type":"Bearer", "expires_at":"2030-02-28T12:34:56+01:00", "operations":["toolbox:exec"], "ports":[]});
        for body in [detail, grant] {
            let (mut stream, _) = platform.accept().await.unwrap();
            let mut data = Vec::new();
            let mut buf = [0; 4096];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                data.extend_from_slice(&buf[..n]);
                if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let h = std::str::from_utf8(&data[..end]).unwrap();
                    let len: usize = header(h, "content-length").unwrap_or("0").parse().unwrap();
                    if data.len() >= end + 4 + len {
                        assert_eq!(header(h, "authorization"), Some("Bearer platform-secret"));
                        break;
                    }
                }
            }
            stream
                .write_all(&response(
                    200,
                    "Content-Type: application/json\r\n",
                    body.to_string().as_bytes(),
                ))
                .await
                .unwrap();
        }
        no_more(&platform).await;
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(api_url),
    })
    .unwrap();
    let p = client.prepare_toolbox("box/one").await.unwrap();
    server.await.unwrap();
    p
}
async fn request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = String::from_utf8(data).unwrap();
            assert_eq!(h.len(), end + 4);
            assert_eq!(header(&h, "content-length").unwrap_or("0"), "0");
            assert!(header(&h, "transfer-encoding").is_none());
            return h;
        }
    }
}
fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
async fn no_more(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}
fn assert_safe(error: &Error) {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = current {
        for text in [format!("{e:?}"), e.to_string()] {
            for secret in [
                "id-secret",
                "url-secret",
                "token-secret",
                "platform-secret",
                "body-secret",
                "127.0.0.1",
            ] {
                assert!(!text.contains(secret), "error leaked {secret}");
            }
        }
        current = e.source();
    }
}

#[tokio::test]
async fn exact_delete_and_prepared_credentials_are_isolated() {
    let a = listener().await;
    let b = listener().await;
    let pa = prepared(&a, "token-secret-a").await;
    let pb = prepared(&b, "token-secret-b").await;
    {
        let id = " 雪😀/%2F% ?# ";
        let first = pa.connect_shell_session(id).unwrap();
        let second = pb.connect_shell_session("other-id").unwrap();
        assert_eq!(first.expose_id(), id);
        let debug = format!("{first:?}");
        for secret in [id, "url-secret", "token-secret", "127.0.0.1"] {
            assert!(!debug.contains(secret));
        }
        let serve_a = async {
            let (mut stream, _) = a.accept().await.unwrap();
            let req = request(&mut stream).await;
            stream.write_all(&response(204, "", b"")).await.unwrap();
            req
        };
        let serve_b = async {
            let (mut stream, _) = b.accept().await.unwrap();
            let req = request(&mut stream).await;
            stream.write_all(&response(204, "", b"")).await.unwrap();
            req
        };
        let (ra, rb, req_a, req_b) = tokio::join!(
            first.request_delete(),
            second.request_delete(),
            serve_a,
            serve_b
        );
        assert_eq!(ra, Ok(()));
        assert_eq!(rb, Ok(()));
        assert_eq!(req_a.lines().next(), Some("DELETE /url-secret/prefix/box%2Fone/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20 HTTP/1.1"));
        assert_eq!(
            req_b.lines().next(),
            Some("DELETE /url-secret/prefix/box%2Fone/processes/other-id HTTP/1.1")
        );
        for (req, token) in [
            (&req_a, "Bearer token-secret-a"),
            (&req_b, "Bearer token-secret-b"),
        ] {
            for (key, value) in [
                ("authorization", token),
                ("accept", "application/json"),
                ("accept-encoding", "identity"),
                ("x-daytona-source", "sdk-rust"),
                ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
                (
                    "user-agent",
                    concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
                ),
            ] {
                assert_eq!(header(req, key), Some(value));
            }
            assert!(header(req, "content-type").is_none());
            assert_eq!(req.split_once("\r\n\r\n").unwrap().1, "");
            assert!(!req.contains("platform-secret"));
        }
        assert!(!req_a.contains("token-secret-b"));
        assert!(!req_b.contains("token-secret-a"));
    }
    tokio::join!(no_more(&a), no_more(&b));
}

#[tokio::test]
async fn connect_validation_and_unpolled_drop_do_not_send() {
    let server = listener().await;
    let p = prepared(&server, "token-secret").await;
    for id in ["", " ", "\u{1c}\u{85}\u{a0}", ".", ".."] {
        let error = p.connect_shell_session(id).unwrap_err();
        assert_eq!(error, Error::InvalidProcessId);
        assert_safe(&error);
    }
    {
        let session = p.connect_shell_session(" id-secret ").unwrap();
        assert_eq!(session.expose_id(), " id-secret ");
        drop(session.request_delete());
    }
    no_more(&server).await;
}

#[tokio::test]
async fn errors_and_result_drop_are_sanitized_without_followups() {
    for (status, headers, body, expected) in [
        (
            404,
            "Content-Encoding: gzip\r\n",
            &b"body-secret"[..],
            Error::HttpStatus { status: 404 },
        ),
        (
            403,
            "",
            &b"body-secret"[..],
            Error::HttpStatus { status: 403 },
        ),
        (
            302,
            "Location: /body-secret\r\n",
            &b"body-secret"[..],
            Error::HttpStatus { status: 302 },
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            &b"body-secret"[..],
            Error::InvalidResponse,
        ),
        (
            200,
            "Content-Encoding: gzip\r\n",
            &b"body-secret"[..],
            Error::InvalidResponse,
        ),
    ] {
        let server = listener().await;
        let p = prepared(&server, "token-secret").await;
        {
            let session = p.connect_shell_session("id-secret").unwrap();
            let serve = async {
                let (mut stream, _) = server.accept().await.unwrap();
                let req = request(&mut stream).await;
                assert_eq!(
                    req.lines().next(),
                    Some("DELETE /url-secret/prefix/box%2Fone/processes/id-secret HTTP/1.1")
                );
                stream
                    .write_all(&response(status, headers, body))
                    .await
                    .unwrap();
            };
            let (result, ()) = tokio::join!(session.request_delete(), serve);
            let error = result.unwrap_err();
            assert_eq!(error, expected);
            assert_safe(&error);
        }
        no_more(&server).await;
    }
}

#[tokio::test]
async fn cancel_only_after_observed_request_has_no_cleanup() {
    let server = listener().await;
    let p = prepared(&server, "token-secret").await;
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel();
    let observer = tokio::spawn(async move {
        let (mut stream, _) = server.accept().await.unwrap();
        let req = request(&mut stream).await;
        seen_tx.send(req).unwrap();
        cancelled_rx.await.unwrap();
        no_more(&server).await;
        drop(stream);
    });
    let call = tokio::spawn(async move {
        let session = p.connect_shell_session("id-secret").unwrap();
        session.request_delete().await
    });
    let req = seen_rx.await.unwrap();
    assert_eq!(
        req.lines().next(),
        Some("DELETE /url-secret/prefix/box%2Fone/processes/id-secret HTTP/1.1")
    );
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    cancelled_tx.send(()).unwrap();
    observer.await.unwrap();
}
