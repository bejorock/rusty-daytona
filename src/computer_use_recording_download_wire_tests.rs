use super::*;
use crate::{DaytonaClient, DaytonaConfig, PreparedToolbox};
use std::{future::Future, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(75);
const KEY1: &str = "synthetic-platform-key-one";
const KEY2: &str = "synthetic-platform-key-two";
const TOKEN1: &str = "synthetic-desktop-token-one";
const TOKEN2: &str = "synthetic-desktop-token-two";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&chunk[..n]);
        assert!(data.len() < 65_536);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            let len = header(headers, "content-length").map_or(0, |s| s.parse::<usize>().unwrap());
            if data.len() >= end + 4 + len {
                assert_eq!(data.len(), end + 4 + len);
                return data;
            }
        }
    }
}

fn response(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    result.extend_from_slice(body);
    result
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected followup connection"
    );
}

fn assert_download_request(data: &[u8], path: &str, token: &str, forbidden: &[&str]) {
    let text = std::str::from_utf8(data).unwrap();
    assert_eq!(
        text.lines().next(),
        Some(format!("GET {path} HTTP/1.1").as_str())
    );
    assert!(text.ends_with("\r\n\r\n"));
    assert_eq!(
        header(text, "authorization"),
        Some(format!("Bearer {token}").as_str())
    );
    assert_eq!(header(text, "accept"), Some("video/mp4"));
    assert_eq!(header(text, "accept-encoding"), Some("identity"));
    assert_eq!(header(text, "x-daytona-source"), Some("sdk-rust"));
    assert_eq!(
        header(text, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header(text, "user-agent"),
        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(header(text, "range"), None);
    assert_eq!(header(text, "content-type"), None);
    assert_eq!(header(text, "transfer-encoding"), None);
    assert!(matches!(header(text, "content-length"), None | Some("0")));
    for secret in forbidden {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn two_real_preparations_route_only_to_their_own_endpoint_and_token() {
    let (platform, platform_url) = listener().await;
    let (one, url1) = listener().await;
    let (two, url2) = listener().await;
    let urls = [format!("{url1}/prefix-one"), format!("{url2}/prefix-two")];
    let (release, released) = tokio::sync::oneshot::channel();
    let platform_task = tokio::spawn(async move {
        for (index, url) in urls.iter().enumerate() {
            let (id, key, token) = if index == 0 {
                ("id-one", KEY1, TOKEN1)
            } else {
                ("id-two", KEY2, TOKEN2)
            };
            for step in 0..2 {
                let (mut stream, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                let data = request(&mut stream).await;
                let text = std::str::from_utf8(&data).unwrap();
                assert_eq!(
                    header(text, "authorization"),
                    Some(format!("Bearer {key}").as_str())
                );
                let value = if step == 0 {
                    assert!(text.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                    serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                } else {
                    assert!(text
                        .starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n")));
                    let start = data.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    assert_eq!(&data[start..], br#"{"operations":["desktop"],"ports":[]}"#);
                    serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                };
                stream
                    .write_all(&response("application/json", value.to_string().as_bytes()))
                    .await
                    .unwrap();
            }
        }
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&platform).await;
    });
    let client = |key: &str| {
        DaytonaClient::new(DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(platform_url.clone()),
        })
        .unwrap()
    };
    let a = timeout(WATCH, client(KEY1).prepare_computer_use("id-one"))
        .await
        .unwrap()
        .unwrap();
    let b = timeout(WATCH, client(KEY2).prepare_computer_use("id-two"))
        .await
        .unwrap()
        .unwrap();
    let (release_toolboxes, released_toolboxes) = tokio::sync::watch::channel(false);
    let serve = |listener: TcpListener,
                 path: &'static str,
                 token: &'static str,
                 other: &'static str,
                 mut release: tokio::sync::watch::Receiver<bool>| {
        tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = request(&mut stream).await;
            assert_download_request(&data, path, token, &[KEY1, KEY2, other]);
            // Wait for a response before completing the exchange, so delayed request bodies cannot hide.
            let mut extra = [0; 1];
            assert!(timeout(QUIET, stream.read(&mut extra)).await.is_err());
            stream
                .write_all(&response("video/mp4", b"synthetic bytes"))
                .await
                .unwrap();
            if !*release.borrow() {
                timeout(WATCH, release.changed()).await.unwrap().unwrap();
            }
            quiet(&listener).await;
        })
    };
    let ta = serve(
        one,
        "/prefix-one/id-one/computeruse/recordings/%20%E9%9B%AA%2Fa%25%3F%23%2B%26%3D~%20/download",
        TOKEN1,
        TOKEN2,
        released_toolboxes.clone(),
    );
    let tb = serve(
        two,
        "/prefix-two/id-two/computeruse/recordings/%20..%20/download",
        TOKEN2,
        TOKEN1,
        released_toolboxes,
    );
    assert_eq!(
        timeout(WATCH, a.download_recording(" 雪/a%?#+&=~ ", 64))
            .await
            .unwrap()
            .unwrap()
            .expose_bytes(),
        b"synthetic bytes"
    );
    assert_eq!(
        timeout(WATCH, b.download_recording(" .. ", 64))
            .await
            .unwrap()
            .unwrap()
            .expose_bytes(),
        b"synthetic bytes"
    );
    release_toolboxes.send(true).unwrap();
    release.send(()).unwrap();
    timeout(WATCH, ta).await.unwrap().unwrap();
    timeout(WATCH, tb).await.unwrap().unwrap();
    timeout(WATCH, platform_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn invalid_limits_and_ids_fail_on_first_poll_without_io() {
    let (listener, endpoint) = listener().await;
    let client = PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN1.into(),
            expires_at: "synthetic-expiry".into(),
        },
    };
    for (id, cap) in [
        ("", 0),
        (".", 0),
        ("..", 16_777_217),
        ("valid", 0),
        ("valid", 16_777_217),
        ("", 1),
        (" ", 1),
        ("\t\n\r", 1),
        ("\u{a0}\u{2003}\u{3000}", 1),
        ("\u{1c}\u{1d}\u{1e}\u{1f}", 1),
        (".", 1),
        ("..", 1),
    ] {
        let future = client.download_recording(id, cap);
        tokio::pin!(future);
        let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        assert!(
            matches!(first, Poll::Ready(Err(Error::InvalidConfig))),
            "id and limit must fail preflight"
        );
    }
    quiet(&listener).await;
}
