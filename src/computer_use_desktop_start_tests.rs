use super::*;
use crate::{DaytonaClient, DaytonaConfig, PreparedToolbox};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);
const KEY1: &str = "start-platform-key-one";
const KEY2: &str = "start-platform-key-two";
const TOKEN1: &str = "start-desktop-token-one";
const TOKEN2: &str = "start-desktop-token-two";
const ACK: &[u8] = br#"{"message":"sensitive-message","status":{"zeta":{"Running":true,"Priority":-7,"AutoRestart":false,"Pid":42,"Failed":false,"RestartAttempts":2,"RestartBackoffMs":1234,"Status":"future-state","extra":"nested-secret"},"alpha":{"Running":false,"Priority":0,"AutoRestart":true,"Pid":null,"Failed":true,"RestartAttempts":0,"RestartBackoffMs":0,"Status":"unknown"}},"extra":"root-secret"}"#;

async fn listen() -> (TcpListener, String) {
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

fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}

fn assert_start(data: &[u8], path: &str, token: &str, forbidden: &[&str], body: &str) {
    let text = std::str::from_utf8(data).unwrap();
    assert_eq!(
        text.lines().next(),
        Some(format!("POST {path} HTTP/1.1").as_str())
    );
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
    assert_eq!(
        header(text, "content-type"),
        if body.is_empty() {
            None
        } else {
            Some("application/json")
        }
    );
    assert_eq!(header(text, "transfer-encoding"), None);
    assert_eq!(text.split_once("\r\n\r\n").unwrap().1, body);
    for secret in forbidden {
        assert!(!text.contains(secret));
    }
}

fn assert_projection(result: &DesktopLifecycleResult) {
    assert_eq!(result.expose_message(), "sensitive-message");
    let items = result.status().expose_items();
    assert_eq!(
        items.keys().map(String::as_str).collect::<Vec<_>>(),
        ["alpha", "zeta"]
    );
    let status = &items["zeta"];
    assert!(status.running());
    assert_eq!(status.priority(), -7);
    assert!(!status.auto_restart());
    assert_eq!(status.pid(), Some(42));
    assert!(!status.failed());
    assert_eq!(status.restart_attempts(), 2);
    assert_eq!(status.restart_backoff_ms(), 1234);
    assert_eq!(status.expose_status(), "future-state");
    let debug = format!("{result:?}");
    for secret in [
        "sensitive-message",
        "zeta",
        "future-state",
        "root-secret",
        "nested-secret",
    ] {
        assert!(!debug.contains(secret));
    }
}

#[tokio::test]
async fn real_preparations_isolate_two_bearers_and_all_resolution_bodies() {
    let (platform, platform_url) = listen().await;
    let (one, url1) = listen().await;
    let (two, url2) = listen().await;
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
                    assert_eq!(
                        text.split_once("\r\n\r\n").unwrap().1,
                        r#"{"operations":["desktop"],"ports":[]}"#
                    );
                    serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                };
                stream
                    .write_all(&response(
                        200,
                        "Content-Type: application/json\r\n",
                        value.to_string().as_bytes(),
                    ))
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
    let (done, done_rx) = tokio::sync::watch::channel(false);
    let serve = |listener: TcpListener,
                 path: &'static str,
                 token: &'static str,
                 other: &'static str,
                 bodies: [&'static str; 2],
                 mut done_rx: tokio::sync::watch::Receiver<bool>| {
        tokio::spawn(async move {
            for body in bodies {
                let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
                let data = request(&mut stream).await;
                assert_start(&data, path, token, &[KEY1, KEY2, other], body);
                stream
                    .write_all(&response(200, "Content-Type: application/json\r\n", ACK))
                    .await
                    .unwrap();
            }
            if !*done_rx.borrow() {
                timeout(WATCH, done_rx.changed()).await.unwrap().unwrap();
            }
            quiet(&listener).await;
        })
    };
    let ta = serve(
        one,
        "/prefix-one/id-one/computeruse/start",
        TOKEN1,
        TOKEN2,
        ["", r#"{"resolution":{"width":1024,"height":768}}"#],
        done_rx.clone(),
    );
    let tb = serve(
        two,
        "/prefix-two/id-two/computeruse/start",
        TOKEN2,
        TOKEN1,
        [
            r#"{"resolution":{"width":1280,"height":720}}"#,
            r#"{"resolution":{"width":1920,"height":1080}}"#,
        ],
        done_rx,
    );
    for (desktop, resolution) in [
        (&a, None),
        (&a, Some(DesktopResolution::R1024x768)),
        (&b, Some(DesktopResolution::R1280x720)),
        (&b, Some(DesktopResolution::R1920x1080)),
    ] {
        let result = timeout(WATCH, desktop.start_desktop(resolution))
            .await
            .unwrap()
            .unwrap();
        assert_projection(&result);
    }
    done.send(true).unwrap();
    release.send(true).unwrap();
    timeout(WATCH, ta).await.unwrap().unwrap();
    timeout(WATCH, tb).await.unwrap().unwrap();
    timeout(WATCH, platform_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn status_first_and_rejected_acknowledgement_are_safe_and_never_replayed() {
    for (status, headers, body, expected) in [
        (
            409,
            "Content-Type: text/plain\r\n",
            b"body-secret".as_slice(),
            Error::HttpStatus { status: 409 },
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            br#"{"message":"body-secret","status":{"sensitive-name":{}}}"#.as_slice(),
            Error::InvalidResponse,
        ),
    ] {
        let (listener, url) = listen().await;
        let endpoint = format!("{url}/endpoint-secret");
        let desktop = PreparedComputerUse {
            toolbox: PreparedToolbox {
                endpoint: endpoint.clone(),
                token: TOKEN1.into(),
                expires_at: "expiry-secret".into(),
            },
        };
        let reply = response(status, headers, body);
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = request(&mut stream).await;
            assert_start(
                &data,
                "/endpoint-secret/computeruse/start",
                TOKEN1,
                &[KEY1, KEY2, TOKEN2],
                "",
            );
            stream.write_all(&reply).await.unwrap();
            quiet(&listener).await;
        });
        let error = timeout(WATCH, desktop.start_desktop(None))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, expected);
        for output in [error.to_string(), format!("{error:?}")] {
            for secret in [
                TOKEN1,
                endpoint.as_str(),
                "body-secret",
                "sensitive-name",
                "expiry-secret",
            ] {
                assert!(!output.contains(secret));
            }
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
