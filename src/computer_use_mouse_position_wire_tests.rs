use crate::{DaytonaClient, DaytonaConfig};
use std::time::Duration;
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

fn response(body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected followup connection"
    );
}

fn assert_position_request(data: &[u8], path: &str, token: &str, forbidden: &[&str]) {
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
    assert_eq!(header(text, "accept"), Some("application/json"));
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
    assert_eq!(header(text, "content-type"), None);
    assert_eq!(header(text, "transfer-encoding"), None);
    assert!(matches!(header(text, "content-length"), None | Some("0")));
    for secret in forbidden {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn real_preparations_isolate_endpoints_and_bearers_for_public_position_get() {
    let (platform, platform_url) = listener().await;
    let (one, url1) = listener().await;
    let (two, url2) = listener().await;
    let urls = [format!("{url1}/prefix-one"), format!("{url2}/prefix-two")];
    let (release, mut released) = tokio::sync::watch::channel(false);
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
                    .write_all(&response(value.to_string().as_bytes()))
                    .await
                    .unwrap();
            }
        }
        if !*released.borrow() {
            timeout(WATCH, released.changed()).await.unwrap().unwrap();
        }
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
            assert_position_request(&data, path, token, &[KEY1, KEY2, other]);
            // Verify no delayed request body before the response is sent.
            let mut extra = [0; 1];
            assert!(timeout(QUIET, stream.read(&mut extra)).await.is_err());
            stream
                .write_all(&response(br#"{"x":-12,"y":34}"#))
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
        "/prefix-one/id-one/computeruse/mouse/position",
        TOKEN1,
        TOKEN2,
        released_toolboxes.clone(),
    );
    let tb = serve(
        two,
        "/prefix-two/id-two/computeruse/mouse/position",
        TOKEN2,
        TOKEN1,
        released_toolboxes,
    );
    let first = timeout(WATCH, a.get_mouse_position())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((first.x(), first.y()), (-12, 34));
    let second = timeout(WATCH, b.get_mouse_position())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((second.x(), second.y()), (-12, 34));
    release_toolboxes.send(true).unwrap();
    release.send(true).unwrap();
    timeout(WATCH, ta).await.unwrap().unwrap();
    timeout(WATCH, tb).await.unwrap().unwrap();
    timeout(WATCH, platform_task).await.unwrap().unwrap();
}
