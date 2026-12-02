use super::*;
use crate::{
    process_input_transport::{submit_process_input, ProcessInputAction},
    DaytonaClient, DaytonaConfig, ProcessStdin, PtyTerminalSize,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
const TOKEN: &str = "bearer-secret";
const PLATFORM: &str = "platform-secret";

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
fn prepared(url: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!("{url}/origin-secret/prefix%2Fpart"),
        token: TOKEN.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn request(s: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..i]).unwrap();
            let len = header(h, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
            if data.len() >= i + 4 + len {
                assert_eq!(data.len(), i + 4 + len);
                return data;
            }
        }
    }
}
fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|s| s.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn parts(req: &[u8]) -> (&str, &[u8]) {
    let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (std::str::from_utf8(&req[..i]).unwrap(), &req[i + 4..])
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
async fn quiet(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
fn private(e: &Error, url: &str) {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        for text in [format!("{err:?}"), err.to_string()] {
            for secret in [
                TOKEN,
                PLATFORM,
                "input-secret",
                "id-secret",
                "origin-secret",
                "response-secret",
                url,
            ] {
                assert!(!text.contains(secret), "error contained sensitive marker");
            }
        }
        source = err.source();
    }
}
async fn exchange(action: ProcessInputAction, wire: Vec<u8>) -> Result<(), Error> {
    let (l, url) = listener().await;
    let p = prepared(&url);
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        let _ = s.write_all(&wire).await;
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
    });
    let result = match action {
        ProcessInputAction::Stdin => {
            p.request_process_stdin_write("id-secret", ProcessStdin::Text("input-secret"))
                .await
        }
        ProcessInputAction::Resize => {
            p.request_pty_resize(
                "id-secret",
                PtyTerminalSize {
                    cols: 1,
                    rows: 65535,
                },
            )
            .await
        }
    };
    if let Err(e) = &result {
        private(e, &url);
    }
    release.send(()).unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn genuinely_prepared_pairs_keep_endpoint_and_bearer_isolated() {
    let (platform, platform_url) = listener().await;
    let (one, u1) = listener().await;
    let (two, u2) = listener().await;
    let urls = [format!("{u1}/prefix-one"), format!("{u2}/prefix-two")];
    let (release, released) = tokio::sync::oneshot::channel();
    let platform_task = tokio::spawn(async move {
        for (index, url) in urls.iter().enumerate() {
            let id = if index == 0 { "id-one" } else { "id-two" };
            for step in 0..2 {
                let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                let (h, body) = parts(&req);
                assert_eq!(header(h, "authorization"), Some("Bearer platform-secret"));
                let value = if step == 0 {
                    assert!(h.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1")));
                    serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                } else {
                    assert!(h.starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1")));
                    assert_eq!(body, br#"{"operations":["toolbox:exec"],"ports":[]}"#);
                    serde_json::json!({"access_token":if index == 0 {"token-one"} else {"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
                };
                s.write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    value.to_string().as_bytes(),
                ))
                .await
                .unwrap();
            }
        }
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&platform).await;
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(PLATFORM.into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let a = client.prepare_toolbox("id-one").await.unwrap();
    let b = client.prepare_toolbox("id-two").await.unwrap();
    let serve = |l: TcpListener,
                 path: &'static str,
                 bearer: &'static str,
                 other: &'static str,
                 body: &'static [u8]| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            let (h, actual) = parts(&req);
            assert_eq!(h.lines().next(), Some(path));
            for (key, expected) in [
                ("authorization", bearer),
                ("accept", "application/json"),
                ("accept-encoding", "identity"),
                ("content-type", "application/json"),
                ("x-daytona-source", "sdk-rust"),
                ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
                (
                    "user-agent",
                    concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
                ),
            ] {
                assert_eq!(header(h, key), Some(expected));
            }
            assert!(!h.contains(PLATFORM));
            assert!(!h.contains(other));
            let actual_value: serde_json::Value = serde_json::from_slice(actual).unwrap();
            let expected_value: serde_json::Value = serde_json::from_slice(body).unwrap();
            assert_eq!(actual_value, expected_value);
            assert!(!actual.iter().any(|b| *b == b'\n' || *b == b'\r'));
            s.write_all(&reply(204, "", b"")).await.unwrap();
            quiet(&l).await;
        })
    };
    let ta = serve(one, "POST /prefix-one/id-one/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20/stdin HTTP/1.1", "Bearer token-one", "token-two", br#"{"eof":false,"data":"hello"}"#);
    let tb = serve(
        two,
        "POST /prefix-two/id-two/processes/id-two/resize HTTP/1.1",
        "Bearer token-two",
        "token-one",
        br#"{"cols":65535,"rows":1}"#,
    );
    a.request_process_stdin_write(" 雪😀/%2F% ?# ", ProcessStdin::Text("hello"))
        .await
        .unwrap();
    b.request_pty_resize(
        "id-two",
        PtyTerminalSize {
            cols: 65535,
            rows: 1,
        },
    )
    .await
    .unwrap();
    timeout(WATCH, ta).await.unwrap().unwrap();
    timeout(WATCH, tb).await.unwrap().unwrap();
    release.send(()).unwrap();
    timeout(WATCH, platform_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn helper_validates_before_io_and_unpolled_does_nothing() {
    let (l, url) = listener().await;
    let p = prepared(&url);
    drop(submit_process_input(
        &p,
        "id",
        ProcessInputAction::Stdin,
        vec![],
        Duration::from_secs(1),
    ));
    drop(p.request_process_stdin_write("id", ProcessStdin::Text("input-secret")));
    drop(p.request_process_stdin_close("id"));
    drop(p.request_pty_resize("id", PtyTerminalSize { cols: 1, rows: 1 }));
    for action in [ProcessInputAction::Stdin, ProcessInputAction::Resize] {
        let e = submit_process_input(&p, " ", action, vec![0; 65_537], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidProcessId);
        private(&e, &url);
    }
    for action in [ProcessInputAction::Stdin, ProcessInputAction::Resize] {
        let e = submit_process_input(
            &p,
            "id-secret",
            action,
            vec![0; 65_537],
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(e, Error::InvalidConfig);
        private(&e, &url);
    }
    quiet(&l).await;
}

#[tokio::test]
async fn response_media_encoding_and_strict_json_for_both_routes() {
    let deep = format!("{}0{}", "[".repeat(140), "]".repeat(140));
    type AckCase<'a> = (u16, &'a str, &'a [u8], Result<(), Error>);
    let cases: Vec<AckCase<'_>> = vec![
        (204, "", b"", Ok(())),
        (201, "Content-Type: application/json\r\n", b"", Ok(())),
        (200, "Content-Type: application/json\r\n", b"null", Ok(())),
        (
            200,
            "Content-Type: Application/JSON; charset=utf-8\r\n",
            b"[1,{},true]",
            Ok(()),
        ),
        (
            200,
            "Content-Type: application/example+json\r\n",
            b"\"x\"",
            Ok(()),
        ),
        (
            200,
            "Content-Type: application/example+json\r\n",
            b"response-secret",
            Err(Error::InvalidResponse),
        ),
        (
            200,
            "Content-Type: application/+json\r\n",
            b"\xffresponse-secret",
            Ok(()),
        ),
        (
            200,
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"bad",
            Ok(()),
        ),
        (
            200,
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"bad",
            Err(Error::InvalidResponse),
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            b"\xff",
            Err(Error::InvalidResponse),
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            b"{\"nested\":{\"x\":1,\"x\":2}}",
            Err(Error::InvalidResponse),
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            b"NaN",
            Err(Error::InvalidResponse),
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            b"1e999999",
            Err(Error::InvalidResponse),
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            deep.as_bytes(),
            Err(Error::InvalidResponse),
        ),
        (
            200,
            "Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",
            b"opaque",
            Ok(()),
        ),
        (
            200,
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            b"opaque",
            Err(Error::InvalidResponse),
        ),
    ];
    for (status, headers, body, expected) in cases {
        for action in [ProcessInputAction::Stdin, ProcessInputAction::Resize] {
            assert_eq!(
                exchange(action, reply(status, headers, body)).await,
                expected,
                "{headers}"
            );
        }
    }
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"valid compressed body").unwrap();
    let compressed = encoder.finish().unwrap();
    for action in [ProcessInputAction::Stdin, ProcessInputAction::Resize] {
        assert_eq!(
            exchange(
                action,
                reply(200, "Content-Encoding: gzip\r\n", &compressed)
            )
            .await,
            Err(Error::InvalidResponse)
        );
    }
}

async fn streamed(
    action: ProcessInputAction,
    write: bool,
    size: usize,
    json: bool,
) -> Result<(), Error> {
    let (l, url) = listener().await;
    let p = prepared(&url);
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        let media = if json {
            "application/json"
        } else {
            "application/octet-stream"
        };
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut data = vec![if json { b' ' } else { b'x' }; size];
        if json {
            data[0] = b'0';
        }
        for chunk in data.chunks(4096) {
            if s.write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                .await
                .is_err()
                || s.write_all(chunk).await.is_err()
                || s.write_all(b"\r\n").await.is_err()
            {
                break;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
    });
    let result = match action {
        ProcessInputAction::Stdin if write => {
            p.request_process_stdin_write("id-secret", ProcessStdin::Text("input-secret"))
                .await
        }
        ProcessInputAction::Stdin => p.request_process_stdin_close("id-secret").await,
        ProcessInputAction::Resize => {
            p.request_pty_resize("id-secret", PtyTerminalSize { cols: 1, rows: 1 })
                .await
        }
    };
    if let Err(e) = &result {
        private(e, &url);
    }
    release.send(()).unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn actual_chunked_aggregate_limit_is_inclusive() {
    for json in [false, true] {
        for (action, write) in [
            (ProcessInputAction::Stdin, false),
            (ProcessInputAction::Stdin, true),
            (ProcessInputAction::Resize, false),
        ] {
            assert_eq!(streamed(action, write, 65_536, json).await, Ok(()));
        }
        for (action, write) in [
            (ProcessInputAction::Stdin, false),
            (ProcessInputAction::Stdin, true),
            (ProcessInputAction::Resize, false),
        ] {
            assert_eq!(
                streamed(action, write, 65_537, json).await,
                Err(Error::ResponseTooLarge)
            );
        }
    }
}

#[tokio::test]
async fn statuses_precede_stalled_body_and_redirects_are_never_followed() {
    let (target, target_url) = listener().await;
    for status in [302, 307, 400, 404, 409, 500] {
        for action in [ProcessInputAction::Stdin, ProcessInputAction::Resize] {
            let (l, url) = listener().await;
            let p = prepared(&url);
            let location = target_url.clone();
            let (release, released) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {location}/redirect-secret\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\nContent-Length: 99999\r\n\r\n").as_bytes()).await.unwrap();
                timeout(WATCH, released).await.unwrap().unwrap();
                quiet(&l).await;
            });
            let call = async {
                match action {
                    ProcessInputAction::Stdin => p.request_process_stdin_close("id-secret").await,
                    ProcessInputAction::Resize => {
                        p.request_pty_resize("id-secret", PtyTerminalSize { cols: 1, rows: 1 })
                            .await
                    }
                }
            };
            let e = timeout(Duration::from_secs(2), call)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(e, Error::HttpStatus { status });
            private(&e, &url);
            release.send(()).unwrap();
            timeout(WATCH, task).await.unwrap().unwrap();
        }
    }
    quiet(&target).await;
}

#[tokio::test]
async fn mid_body_timeout_disconnect_and_observed_cancellation_do_not_retry() {
    for mode in 0..3 {
        let (l, url) = listener().await;
        let p = prepared(&url);
        let (seen, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n\"response-secret").await.unwrap();
            seen.send(()).unwrap();
            if mode == 1 {
                drop(s);
            } else {
                timeout(WATCH, released).await.unwrap().unwrap();
                drop(s);
            }
            quiet(&l).await;
        });
        if mode == 2 {
            let call =
                tokio::spawn(async move { p.request_process_stdin_close("id-secret").await });
            timeout(WATCH, observed).await.unwrap().unwrap();
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
            release.send(()).unwrap();
        } else {
            let call = tokio::spawn(async move {
                submit_process_input(
                    &p,
                    "id-secret",
                    ProcessInputAction::Stdin,
                    br#"{"eof":true,"data":""}"#.to_vec(),
                    Duration::from_millis(300),
                )
                .await
            });
            timeout(WATCH, observed).await.unwrap().unwrap();
            let e = timeout(WATCH, call).await.unwrap().unwrap().unwrap_err();
            assert_eq!(
                e,
                if mode == 0 {
                    Error::Timeout
                } else {
                    Error::Transport
                }
            );
            private(&e, &url);
            if mode == 0 {
                release.send(()).unwrap();
            }
        }
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn stalled_headers_and_body_time_out_for_each_input_action_without_replay() {
    for stall_body in [false, true] {
        for action in [ProcessInputAction::Stdin, ProcessInputAction::Resize] {
            let (l, url) = listener().await;
            let p = prepared(&url);
            let expected_suffix = match action {
                ProcessInputAction::Stdin => "stdin",
                ProcessInputAction::Resize => "resize",
            };
            let (seen, observed) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                let (headers, body) = parts(&req);
                assert_eq!(
                    headers.lines().next(),
                    Some(format!("POST /origin-secret/prefix%2Fpart/processes/id-secret/{expected_suffix} HTTP/1.1").as_str())
                );
                assert_eq!(body, b"{\"input-secret\":true}");
                if stall_body {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n\"response-secret")
                        .await.unwrap();
                }
                seen.send(()).unwrap();
                let mut byte = [0; 1];
                assert_eq!(timeout(WATCH, s.read(&mut byte)).await.unwrap().unwrap(), 0);
                quiet(&l).await;
            });
            let call = tokio::spawn(async move {
                submit_process_input(
                    &p,
                    "id-secret",
                    action,
                    br#"{"input-secret":true}"#.to_vec(),
                    Duration::from_millis(500),
                )
                .await
            });
            timeout(WATCH, observed).await.unwrap().unwrap();
            let e = timeout(WATCH, call).await.unwrap().unwrap().unwrap_err();
            assert_eq!(e, Error::Timeout);
            private(&e, &url);
            timeout(WATCH, task).await.unwrap().unwrap();
        }
    }
}
