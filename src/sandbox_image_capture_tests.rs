use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-key-marker";
const WATCH: Duration = Duration::from_secs(10);

fn client(base: &str, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base.into()),
        },
        Duration::from_secs(60),
        cap,
    )
    .unwrap()
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, base)
}

async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0; 8192];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
        if let Some(i) = all.windows(4).position(|b| b == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8(all[..split].to_vec()).unwrap();
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    while all.len() - split < len {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(all.len() - split, len);
    (head, all[split..].to_vec())
}

fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

async fn exchange(
    id: &str,
    options: SandboxImageCaptureOptions<'_>,
    wire: Vec<u8>,
    cap: usize,
) -> (Result<SandboxImageCaptureAccepted, Error>, String, Vec<u8>) {
    let (listener, base) = listener().await;
    let c = client(&base, cap);
    let (sent, recv) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let req = request(&mut stream).await;
        stream.write_all(&wire).await.unwrap();
        sent.send(req).unwrap();
        listener
    });
    let result = c.request_sandbox_image_capture(id, options).await;
    let (head, body) = recv.await.unwrap();
    let listener = task.await.unwrap();
    tokio::time::pause();
    let pending = tokio::spawn(async move {
        timeout(Duration::from_secs(1), listener.accept())
            .await
            .is_err()
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(pending.await.unwrap(), "unexpected follow-up connection");
    tokio::time::resume();
    (result, head, body)
}

fn json(body: &[u8]) -> Vec<u8> {
    reply(202, "Content-Type: application/json\r\n", body)
}

#[tokio::test]
async fn wire_options_and_redaction() {
    let names = [None, Some("  name\n雪  "), None, Some("  name\n雪  ")];
    let expiries = [None, None, Some(-1), Some(9_007_199_254_740_991)];
    for (name, expiry) in names.into_iter().zip(expiries) {
        let opts = SandboxImageCaptureOptions {
            name,
            idle_expiry_seconds: expiry,
        };
        assert_eq!(
            format!("{opts:?}"),
            "SandboxImageCaptureOptions([REDACTED])"
        );
        let (result, head, body) = exchange(
            "a/ %?#雪",
            opts,
            json(r#"{"id":" id/雪 ","status":false,"extra":"secret"}"#.as_bytes()),
            65_536,
        )
        .await;
        let accepted = result.unwrap();
        assert_eq!(accepted.expose_image_id(), " id/雪 ");
        assert_eq!(
            format!("{accepted:?}"),
            "SandboxImageCaptureAccepted([REDACTED])"
        );
        assert!(head
            .starts_with("POST /prefix/sandboxes/a%2F%20%25%3F%23%E9%9B%AA/images HTTP/1.1\r\n"));
        let lower = head.to_ascii_lowercase();
        for required in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&required));
        }
        for absent in ["idempotency", "x-daytona-region", "toolbox"] {
            assert!(!lower.contains(absent));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let mut expected = serde_json::Map::new();
        if let Some(n) = name {
            expected.insert("name".into(), n.into());
        }
        if let Some(v) = expiry {
            expected.insert("idle_expiry_seconds".into(), v.into());
        }
        assert_eq!(parsed, serde_json::Value::Object(expected));
        if name.is_none() && expiry.is_none() {
            assert_eq!(body, b"{}");
        }
    }
    let (result, _, _) = exchange(
        "id",
        SandboxImageCaptureOptions {
            name: None,
            idle_expiry_seconds: Some(1),
        },
        json(br#"{"id":"search"}"#),
        65_536,
    )
    .await;
    assert_eq!(result.unwrap().expose_image_id(), "search");
}

#[tokio::test]
async fn validation_order_and_request_cap() {
    let (listener, base) = listener().await;
    let c = client(&base, 65_536);
    drop(c.request_sandbox_image_capture("valid", SandboxImageCaptureOptions::default()));
    for id in ["", " ", "\u{1c}\u{1d}\u{1e}\u{1f}", ".", ".."] {
        let result = c
            .request_sandbox_image_capture(
                id,
                SandboxImageCaptureOptions {
                    name: Some(" "),
                    idle_expiry_seconds: Some(0),
                },
            )
            .await;
        assert!(matches!(result, Err(Error::InvalidSandboxId)));
    }
    for name in ["", " \n", "\u{2003}\u{1c}"] {
        let result = c
            .request_sandbox_image_capture(
                "id",
                SandboxImageCaptureOptions {
                    name: Some(name),
                    idle_expiry_seconds: Some(0),
                },
            )
            .await;
        assert!(matches!(result, Err(Error::InvalidConfig)));
    }
    let huge = "x".repeat(1_000_000);
    for expiry in [0, -2, 9_007_199_254_740_992, i64::MAX] {
        let result = c
            .request_sandbox_image_capture(
                "id",
                SandboxImageCaptureOptions {
                    name: Some(&huge),
                    idle_expiry_seconds: Some(expiry),
                },
            )
            .await;
        assert!(matches!(result, Err(Error::InvalidConfig)));
    }
    let result = c
        .request_sandbox_image_capture(
            "id",
            SandboxImageCaptureOptions {
                name: Some(&huge),
                idle_expiry_seconds: None,
            },
        )
        .await;
    assert!(matches!(result, Err(Error::ResponseTooLarge)));
    // Encoded JSON overhead for a single name is 11 bytes.
    let exact = format!("{}雪", "x".repeat(65_522));
    let (result, _, body) = exchange(
        "id",
        SandboxImageCaptureOptions {
            name: Some(&exact),
            idle_expiry_seconds: None,
        },
        json(br#"{"id":"ok"}"#),
        65_536,
    )
    .await;
    assert!(result.is_ok());
    assert_eq!(body.len(), 65_536);
    let overflow = format!("{}\n", "x".repeat(65_524));
    let result = c
        .request_sandbox_image_capture(
            "id",
            SandboxImageCaptureOptions {
                name: Some(&overflow),
                idle_expiry_seconds: None,
            },
        )
        .await;
    assert!(matches!(result, Err(Error::ResponseTooLarge)));
    tokio::time::pause();
    let extra = tokio::spawn(async move {
        timeout(Duration::from_secs(1), listener.accept())
            .await
            .is_err()
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(extra.await.unwrap());
    tokio::time::resume();
}

#[tokio::test]
async fn acknowledgement_whole_json_and_status() {
    for (body, expected) in [
        (r#"{"id":" a/%雪 ","status":null}"#.as_bytes(), " a/%雪 "),
        (br#"{"id":"search","status":{}}"#.as_slice(), "search"),
        (br#"{"id":"%20","status":true}"#.as_slice(), "%20"),
        (
            br#"{"id":"opaque/string","status":"future"}"#.as_slice(),
            "opaque/string",
        ),
    ] {
        let accepted = exchange(
            "id",
            SandboxImageCaptureOptions::default(),
            json(body),
            65_536,
        )
        .await
        .0
        .unwrap();
        assert_eq!(accepted.expose_image_id(), expected);
    }
    let mut bad: Vec<Vec<u8>> = [
        "[]",
        "{}",
        "{\"id\":null}",
        "{\"id\":1}",
        "{\"id\":\"\"}",
        "{\"id\":\".\"}",
        "{\"id\":\"..\"}",
        "{\"id\":\"  \"}",
        "{\"id\":\"\\ud800\"}",
        "{\"id\":\"x\",\"id\":\"y\"}",
        "{\"id\":\"x\"} trailing",
    ]
    .into_iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    bad.push(b"{\"id\":\"\xff\"}".to_vec());
    for field in ["status", "extra"] {
        bad.push(format!("{{\"id\":\"ok\",\"{field}\":{}}}", "9".repeat(310)).into_bytes());
    }
    bad.push(
        format!(
            "{{\"id\":\"ok\",\"extra\":{}0{}}}",
            "[".repeat(150),
            "]".repeat(150)
        )
        .into_bytes(),
    );
    for body in bad {
        assert!(matches!(
            exchange(
                "id",
                SandboxImageCaptureOptions::default(),
                json(&body),
                65_536
            )
            .await
            .0,
            Err(Error::InvalidResponse)
        ));
    }
    for status in [302, 400, 401, 403, 404, 409, 429, 500] {
        let response = reply(status, "Content-Type: invalid\r\n", b"server-secret");
        let result = exchange(
            "sensitive-id",
            SandboxImageCaptureOptions {
                name: Some("sensitive-name"),
                idle_expiry_seconds: None,
            },
            response,
            65_536,
        )
        .await
        .0;
        let err = result.unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: s } if s == status));
        for rendered in [format!("{err:?}"), format!("{err}")] {
            for secret in [
                KEY,
                "sensitive-id",
                "sensitive-name",
                "server-secret",
                "127.0.0.1",
            ] {
                assert!(!rendered.contains(secret));
            }
        }
    }
    assert!(exchange(
        "id",
        SandboxImageCaptureOptions::default(),
        reply(200, "Content-Type: application/json\r\n", br#"{"id":"ok"}"#),
        65_536
    )
    .await
    .0
    .is_ok());
}

#[tokio::test]
async fn response_headers_and_actual_limits() {
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json; broken\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert!(matches!(exchange("id", SandboxImageCaptureOptions::default(), reply(202, headers, br#"{"id":"ok"}"#), 65_536).await.0, Err(Error::InvalidResponse)));
    }
    for (size, cap, success) in [
        (65_536, 65_536, true),
        (65_537, 65_536, false),
        (512, 511, false),
    ] {
        let mut body = br#"{"id":"ok"}"#.to_vec();
        body.resize(size, b' ');
        let result = exchange(
            "id",
            SandboxImageCaptureOptions::default(),
            json(&body),
            cap,
        )
        .await
        .0;
        if success {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
}

#[tokio::test]
async fn cancellation_and_total_deadline_at_observed_phases() {
    for body_phase in [false, true] {
        // The third body case is a deliberately wrong client: its body gets a
        // fresh 60-second timeout after headers. It must remain pending at +61s.
        for (cancel, reset_body_deadline) in [(false, false), (true, false), (false, true)] {
            if reset_body_deadline && !body_phase {
                continue;
            }
            let (listener, base) = listener().await;
            let (ready, observed) = tokio::sync::oneshot::channel();
            let (send_headers, receive_headers) = tokio::sync::oneshot::channel();
            let (release, released) = tokio::sync::oneshot::channel();
            let mut server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                request(&mut stream).await;
                ready.send(()).unwrap();
                receive_headers.await.unwrap();
                if body_phase {
                    stream.write_all(b"HTTP/1.1 202 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                }
                released.await.unwrap();
                let mut b = [0];
                match timeout(WATCH, stream.read(&mut b)).await.unwrap() {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) => {}
                    other => panic!("expected closed peer: {other:?}"),
                }
                listener
            });
            let mut c = if reset_body_deadline {
                DaytonaClient::build(
                    DaytonaConfig {
                        api_key: Some(KEY.into()),
                        api_url: Some(base),
                    },
                    Duration::from_secs(120),
                    65_536,
                )
                .unwrap()
            } else {
                client(&base, 65_536)
            };
            let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunk_tx);
            let task = tokio::spawn(async move {
                if reset_body_deadline {
                    // Negative control: real HTTP and the real body decoder, but
                    // intentionally restart the local deadline after the headers.
                    let response = c
                        .platform_json_request(
                            reqwest::Method::POST,
                            format!("{}/sandboxes/id/images", c.base),
                        )
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .body("{}")
                        .send()
                        .await
                        .map_err(network_error)?;
                    let id = timeout(Duration::from_secs(60), c.decode_capture_id(response))
                        .await
                        .map_err(|_| Error::Timeout)??;
                    Ok(SandboxImageCaptureAccepted { id })
                } else {
                    c.request_sandbox_image_capture("id", SandboxImageCaptureOptions::default())
                        .await
                }
            });
            timeout(WATCH, observed).await.unwrap().unwrap();
            if !cancel {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(40)).await;
                tokio::time::resume();
            }
            send_headers.send(()).unwrap();
            if body_phase {
                assert_eq!(timeout(WATCH, chunks.recv()).await.unwrap(), Some(1));
            }
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                // A wall-clock watchdog still fires if Tokio's paused deadline breaks.
                // Abort both tasks on expiry so the held response cannot hang the test.
                let (finished, wait_finished) = std::sync::mpsc::channel::<()>();
                let client_abort = task.abort_handle();
                let server_abort = server.abort_handle();
                let watchdog = std::thread::spawn(move || {
                    if wait_finished.recv_timeout(WATCH).is_err() {
                        client_abort.abort();
                        server_abort.abort();
                        true
                    } else {
                        false
                    }
                });
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(21)).await;
                let boundary = tokio::time::Instant::now();
                // Keep this task runnable: awaiting the client here would let
                // paused Tokio auto-advance to a mistakenly reset body timer.
                for _ in 0..1024 {
                    if task.is_finished() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                assert_eq!(tokio::time::Instant::now(), boundary);
                let completed_at_boundary = task.is_finished();
                if reset_body_deadline {
                    // Prove the negative control really does time out later,
                    // rather than merely being stuck for an unrelated reason.
                    tokio::time::advance(Duration::from_secs(40)).await;
                    for _ in 0..1024 {
                        if task.is_finished() {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                }
                let result = if task.is_finished() {
                    Some(task.await)
                } else {
                    task.abort();
                    let _ = task.await;
                    None
                };
                let _ = finished.send(());
                let expired = watchdog.join().unwrap();
                tokio::time::resume();
                if expired {
                    assert!((&mut server).await.unwrap_err().is_cancelled());
                    panic!("HTTP deadline watchdog expired (body phase: {body_phase})");
                }
                assert_eq!(
                    completed_at_boundary, !reset_body_deadline,
                    "wrong completion at original deadline (body phase: {body_phase})"
                );
                assert!(matches!(result, Some(Ok(Err(Error::Timeout)))));
            }
            release.send(()).unwrap();
            let listener = server.await.unwrap();
            tokio::time::pause();
            let extra = tokio::spawn(async move {
                timeout(Duration::from_secs(1), listener.accept())
                    .await
                    .is_err()
            });
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(extra.await.unwrap());
            tokio::time::resume();
        }
    }
}

#[tokio::test]
async fn statuses_do_not_read_held_error_body() {
    for status in [302, 400, 401, 403, 404, 409, 429, 500] {
        let (listener, base) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Error\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 9999999\r\n\r\n").as_bytes()).await.unwrap();
            released.await.unwrap();
            listener
        });
        let result = timeout(
            WATCH,
            client(&base, 65_536)
                .request_sandbox_image_capture("id", SandboxImageCaptureOptions::default()),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(Error::HttpStatus { status: s }) if s == status));
        release.send(()).unwrap();
        let listener = server.await.unwrap();
        tokio::time::pause();
        let extra = tokio::spawn(async move {
            timeout(Duration::from_secs(1), listener.accept())
                .await
                .is_err()
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(extra.await.unwrap());
        tokio::time::resume();
    }
}

#[test]
fn bounded_serializer_distinguishes_failure_from_overflow() {
    struct Fails;
    impl serde::Serialize for Fails {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("sensitive serializer error"))
        }
    }
    assert!(matches!(
        crate::sandbox_capture_support::encode_capture_json(&Fails),
        Err(Error::InvalidConfig)
    ));
    let huge = "x".repeat(1_000_000);
    assert!(matches!(
        crate::sandbox_capture_support::encode_capture_json(&huge),
        Err(Error::ResponseTooLarge)
    ));
}

#[tokio::test]
async fn chunked_limits_count_actual_bytes() {
    for (size, misleading_length) in [
        (65_536, false),
        (65_537, false),
        (65_536, true),
        (65_537, true),
    ] {
        let (listener, base) = listener().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            request(&mut stream).await;
            let mut body = br#"{"id":"ok"}"#.to_vec();
            body.resize(size, b' ');
            let length = if misleading_length {
                "Content-Length: 9999999\r\n"
            } else {
                ""
            };
            stream.write_all(format!("HTTP/1.1 202 OK\r\nContent-Type: application/json\r\n{length}Transfer-Encoding: chunked\r\n\r\n").as_bytes()).await.unwrap();
            for chunk in body.chunks(4096) {
                stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                stream.write_all(chunk).await.unwrap();
                stream.write_all(b"\r\n").await.unwrap();
            }
            stream.write_all(b"0\r\n\r\n").await.unwrap();
            listener
        });
        let result = client(&base, 65_536)
            .request_sandbox_image_capture("id", SandboxImageCaptureOptions::default())
            .await;
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        let listener = server.await.unwrap();
        tokio::time::pause();
        let extra = tokio::spawn(async move {
            timeout(Duration::from_secs(1), listener.accept())
                .await
                .is_err()
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(extra.await.unwrap());
        tokio::time::resume();
    }
}

#[tokio::test]
async fn independent_clients_and_clones_keep_bearers_separate() {
    let (a, base_a) = listener().await;
    let (b, base_b) = listener().await;
    async fn serve(listener: TcpListener, expected: &'static str) -> TcpListener {
        for _ in 0..2 {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let (head, _) = request(&mut stream).await;
            let head = head.to_ascii_lowercase();
            assert!(head.contains(&format!("authorization: bearer {expected}")));
            assert!(!head.contains(if expected == "key-a" {
                "key-b"
            } else {
                "key-a"
            }));
            stream.write_all(&json(br#"{"id":"ok"}"#)).await.unwrap();
        }
        listener
    }
    let sa = tokio::spawn(serve(a, "key-a"));
    let sb = tokio::spawn(serve(b, "key-b"));
    let make = |base: String, key: &str| {
        DaytonaClient::build(
            DaytonaConfig {
                api_url: Some(base),
                api_key: Some(key.into()),
            },
            Duration::from_secs(60),
            65_536,
        )
        .unwrap()
    };
    let ca = make(base_a, "key-a");
    let cb = make(base_b, "key-b");
    assert!(!format!("{ca:?}").contains("key-a"));
    for c in [ca.clone(), cb.clone(), ca, cb] {
        assert!(c
            .request_sandbox_image_capture("id", SandboxImageCaptureOptions::default())
            .await
            .is_ok());
    }
    let (a, b) = (sa.await.unwrap(), sb.await.unwrap());
    tokio::time::pause();
    let no_more = tokio::spawn(async move {
        tokio::join!(
            timeout(Duration::from_secs(1), a.accept()),
            timeout(Duration::from_secs(1), b.accept())
        )
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let (a, b) = no_more.await.unwrap();
    assert!(a.is_err() && b.is_err());
    tokio::time::resume();
}

#[tokio::test]
async fn transport_failure_is_sanitized() {
    let (listener, base) = listener().await;
    let c = client(&base, 65_536);
    drop(listener);
    let err = c
        .request_sandbox_image_capture(
            "id-secret",
            SandboxImageCaptureOptions {
                name: Some("name-secret"),
                idle_expiry_seconds: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Transport));
    for text in [format!("{err:?}"), format!("{err}")] {
        for secret in ["id-secret", "name-secret", KEY, "127.0.0.1"] {
            assert!(!text.contains(secret));
        }
    }
}

#[tokio::test]
async fn compressed_bytes_and_misleading_content_length() {
    use std::io::Write;
    let mut compressor = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    compressor.write_all(br#"{"id":"ok"}"#).unwrap();
    let compressed = compressor.finish().unwrap();
    let result = exchange(
        "id",
        SandboxImageCaptureOptions::default(),
        reply(
            202,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed,
        ),
        65_536,
    )
    .await
    .0;
    assert!(matches!(result, Err(Error::InvalidResponse)));
    // A prematurely closed fixed-length body is a separate framing error:
    // verify actual bytes are consumed before reporting it.
    let (listener, base) = listener().await;
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 202 OK\r\nContent-Type: application/json\r\nContent-Length: 65537\r\n\r\n{\"id\":\"ok\"}").await.unwrap();
        released.await.unwrap();
        drop(stream);
        listener
    });
    let mut c = client(&base, 65_536);
    let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
    c.test_body_chunk_observer = Some(chunk_tx);
    let task = tokio::spawn(async move {
        c.request_sandbox_image_capture("id", SandboxImageCaptureOptions::default())
            .await
    });
    let mut received = 0;
    while received < 11 {
        received += timeout(WATCH, chunks.recv()).await.unwrap().unwrap();
    }
    assert_eq!(received, 11);
    release.send(()).unwrap();
    assert!(matches!(
        timeout(WATCH, task).await.unwrap().unwrap(),
        Err(Error::Transport)
    ));
    let listener = server.await.unwrap();
    tokio::time::pause();
    let extra = tokio::spawn(async move {
        timeout(Duration::from_secs(1), listener.accept())
            .await
            .is_err()
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(extra.await.unwrap());
    tokio::time::resume();
}

#[test]
fn controlled_ambient_configuration_does_not_override_explicit() {
    const MARK: &str = "DAYTONA_IMAGE_CAPTURE_PRECEDENCE_CHILD_108";
    if std::env::var_os(MARK).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("sandbox_image_capture::tests::controlled_ambient_configuration_does_not_override_explicit")
            .env_clear()
            .env(MARK, "1")
            .env("DAYTONA_API_KEY", "ambient-key-marker")
            .env("DAYTONA_V2_API_URL", "http://127.0.0.1:1/ambient")
            .status()
            .unwrap();
        assert!(status.success(), "configuration precedence child failed");
        return;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let ambient = DaytonaClient::new(DaytonaConfig::default()).unwrap();
        assert_eq!(ambient.key, "ambient-key-marker");
        assert_eq!(ambient.base, "http://127.0.0.1:1/ambient");
        let (listener, base) = listener().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let (head, _) = request(&mut stream).await;
            assert!(head.starts_with("POST /prefix/sandboxes/id/images HTTP/1.1\r\n"));
            let lower = head.to_ascii_lowercase();
            assert!(lower.contains(&format!("authorization: bearer {KEY}")));
            assert!(!lower.contains("ambient-key-marker"));
            stream.write_all(&json(br#"{"id":"ok"}"#)).await.unwrap();
            listener
        });
        let c = client(&base, 65_536);
        assert!(c
            .request_sandbox_image_capture("id", SandboxImageCaptureOptions::default())
            .await
            .is_ok());
        assert!(matches!(
            DaytonaClient::new(DaytonaConfig {
                api_key: Some(String::new()),
                api_url: Some(base.clone())
            }),
            Err(Error::InvalidConfig)
        ));
        assert!(matches!(
            DaytonaClient::new(DaytonaConfig {
                api_key: Some(KEY.into()),
                api_url: Some("invalid".into())
            }),
            Err(Error::InvalidConfig)
        ));
        let listener = server.await.unwrap();
        tokio::time::pause();
        let extra = tokio::spawn(async move {
            timeout(Duration::from_secs(1), listener.accept())
                .await
                .is_err()
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(extra.await.unwrap());
        tokio::time::resume();
    });
}
