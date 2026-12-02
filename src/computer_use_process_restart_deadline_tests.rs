use super::*;
use crate::{DaytonaClient, DaytonaConfig, PreparedToolbox};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(15);
const QUIET: Duration = Duration::from_millis(100);
const SHORT: Duration = Duration::from_secs(2);
const KEY1: &str = "restart-platform-key-one";
const KEY2: &str = "restart-platform-key-two";
const TOKEN1: &str = "restart-desktop-token-one";
const TOKEN2: &str = "restart-desktop-token-two";
const NAME: &str = "restart-name-secret";
const PART: &str = "restart-body-secret";

async fn bind_listener() -> (TcpListener, String) {
    let listener = timeout(WATCH, TcpListener::bind("127.0.0.1:0"))
        .await
        .unwrap()
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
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

fn json_response(body: &[u8]) -> Vec<u8> {
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    response.extend_from_slice(body);
    response
}

async fn write_all(stream: &mut TcpStream, bytes: &[u8]) {
    timeout(WATCH, stream.write_all(bytes))
        .await
        .unwrap()
        .unwrap();
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up connection"
    );
}

fn assert_restart_request(data: &[u8], path: &str, token: &str, forbidden: &[&str]) {
    let text = std::str::from_utf8(data).unwrap();
    assert_eq!(
        text.lines().next(),
        Some(format!("POST {path} HTTP/1.1").as_str())
    );
    assert!(text.ends_with("\r\n\r\n"));
    assert_eq!(
        header(text, "authorization"),
        Some(format!("Bearer {token}").as_str())
    );
    assert_eq!(header(text, "accept"), Some("application/json"));
    assert_eq!(header(text, "accept-encoding"), Some("identity"));
    assert_eq!(header(text, "content-type"), None);
    assert_eq!(header(text, "transfer-encoding"), None);
    assert!(matches!(header(text, "content-length"), None | Some("0")));
    for secret in forbidden {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn independent_real_preparations_remain_isolated_on_public_restart() {
    let (platform_listener, platform_url) = bind_listener().await;
    let (first_listener, first_url) = bind_listener().await;
    let (second_listener, second_url) = bind_listener().await;
    let urls = [
        format!("{first_url}/prefix-one"),
        format!("{second_url}/prefix-two"),
    ];
    let (release_platform, mut platform_release) = watch::channel(false);
    let platform_task = tokio::spawn(async move {
        for (index, url) in urls.iter().enumerate() {
            let (id, key, token) = if index == 0 {
                ("id-one", KEY1, TOKEN1)
            } else {
                ("id-two", KEY2, TOKEN2)
            };
            for step in 0..2 {
                let (mut stream, _) = timeout(WATCH, platform_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let data = read_request(&mut stream).await;
                let text = std::str::from_utf8(&data).unwrap();
                assert_eq!(
                    header(text, "authorization"),
                    Some(format!("Bearer {key}").as_str())
                );
                let body = if step == 0 {
                    assert!(text.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                    serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                } else {
                    assert!(text
                        .starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n")));
                    let start = data.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    assert_eq!(&data[start..], br#"{"operations":["desktop"],"ports":[]}"#);
                    serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                };
                write_all(&mut stream, &json_response(body.to_string().as_bytes())).await;
            }
        }
        if !*platform_release.borrow() {
            timeout(WATCH, platform_release.changed())
                .await
                .unwrap()
                .unwrap();
        }
        quiet(&platform_listener).await;
    });
    let make_client = |key: &str| {
        DaytonaClient::new(DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(platform_url.clone()),
        })
        .unwrap()
    };
    let first = timeout(WATCH, make_client(KEY1).prepare_computer_use("id-one"))
        .await
        .unwrap()
        .unwrap();
    let second = timeout(WATCH, make_client(KEY2).prepare_computer_use("id-two"))
        .await
        .unwrap()
        .unwrap();
    let (release_toolboxes, toolbox_release) = watch::channel(false);
    let serve = |listener: TcpListener,
                 path: &'static str,
                 token: &'static str,
                 other: &'static str,
                 mut release: watch::Receiver<bool>| {
        tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = read_request(&mut stream).await;
            assert_restart_request(&data, path, token, &[KEY1, KEY2, other]);
            let mut extra = [0; 1];
            assert!(timeout(QUIET, stream.read(&mut extra)).await.is_err());
            write_all(
                &mut stream,
                &json_response(br#"{"message":"ok","processName":"server-name"}"#),
            )
            .await;
            if !*release.borrow() {
                timeout(WATCH, release.changed()).await.unwrap().unwrap();
            }
            quiet(&listener).await;
        })
    };
    let first_task = serve(
        first_listener,
        "/prefix-one/id-one/computeruse/process/first/restart",
        TOKEN1,
        TOKEN2,
        toolbox_release.clone(),
    );
    let second_task = serve(
        second_listener,
        "/prefix-two/id-two/computeruse/process/second/restart",
        TOKEN2,
        TOKEN1,
        toolbox_release,
    );
    let first_result = timeout(WATCH, first.restart_addon_process("first"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_result.expose_message(), "ok");
    assert_eq!(first_result.expose_process_name(), "server-name");
    let second_result = timeout(WATCH, second.restart_addon_process("second"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second_result.expose_message(), "ok");
    assert_eq!(second_result.expose_process_name(), "server-name");
    release_toolboxes.send(true).unwrap();
    release_platform.send(true).unwrap();
    timeout(WATCH, first_task).await.unwrap().unwrap();
    timeout(WATCH, second_task).await.unwrap().unwrap();
    timeout(WATCH, platform_task).await.unwrap().unwrap();
}

// Observe an actual HTTP response chunk on the client, not just a server write.
// Closure is local evidence only: neither cancellation nor timeout proves rollback.
#[tokio::test(flavor = "current_thread")]
async fn observed_body_then_public_cancellation_or_short_timeout_closes_without_replay() {
    for cancel in [true, false] {
        let (listener, url) = bind_listener().await;
        let endpoint = format!("{url}/prefix");
        let (observed_tx, observed_rx) = oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(observed_tx).is_none()));
        let (release, released) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = read_request(&mut stream).await;
            assert_restart_request(
                &data,
                "/prefix/computeruse/process/restart-name-secret/restart",
                TOKEN1,
                &[KEY1, KEY2, TOKEN2],
            );
            write_all(&mut stream, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\nrestart-body-secret").await;
            let mut byte = [0; 1];
            tokio::select! {
                biased;
                accepted = listener.accept() => panic!("unexpected replay: {:?}", accepted.map(|(_, addr)| addr)),
                read = timeout(WATCH, stream.read(&mut byte)) => match read.unwrap() {
                    Ok(0) => (),
                    Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe) => (),
                    other => panic!("expected peer closure, got {other:?}"),
                },
            }
            tokio::select! {
                biased;
                accepted = listener.accept() => panic!("unexpected replay: {:?}", accepted.map(|(_, addr)| addr)),
                done = timeout(WATCH, released) => { done.unwrap().unwrap(); },
            }
            quiet(&listener).await;
        });
        let prepared = PreparedComputerUse {
            toolbox: PreparedToolbox {
                endpoint: endpoint.clone(),
                token: TOKEN1.into(),
                expires_at: "expiry".into(),
            },
        };
        let mut call = Box::pin(async {
            if cancel {
                prepared.restart_addon_process(NAME).await
            } else {
                prepared
                    .restart_addon_process_with_timeout(NAME, SHORT)
                    .await
            }
        });
        tokio::select! {
            result = &mut call => panic!("completed before client body observation: {result:?}"),
            observed = timeout(WATCH, observed_rx) => { observed.unwrap().unwrap(); },
        }
        if cancel {
            drop(call);
        } else {
            let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
            assert_eq!(error, Error::Timeout);
            for diagnostic in [format!("{error:?}"), error.to_string()] {
                for secret in [endpoint.as_str(), TOKEN1, KEY1, NAME, PART] {
                    assert!(!diagnostic.contains(secret));
                }
            }
            drop(call);
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
