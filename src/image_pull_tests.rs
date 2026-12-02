use super::*;
use crate::DaytonaConfig;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "secret-platform-key";
const WATCH: Duration = Duration::from_secs(5);

fn client(base: &str, key: &str, deadline: Duration, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(base.into()),
        },
        deadline,
        cap,
    )
    .unwrap()
}
async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, base)
}
async fn no_more(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}
async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() <= 70_000);
        if let Some(i) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8(bytes[..split].to_vec()).unwrap();
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    while bytes.len() - split < len {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    assert_eq!(bytes.len() - split, len);
    (head, bytes[split..].to_vec())
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
async fn exchange(wire: Vec<u8>, cap: usize) -> Result<ImagePullAccepted, Error> {
    let (listener, base) = listener().await;
    let c = client(&base, KEY, WATCH, cap);
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        read_request(&mut s).await;
        s.write_all(&wire).await.unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        no_more(&listener).await;
    });
    let result = c
        .request_image_pull("alpine", ImagePullOptions::default())
        .await;
    release.send(()).unwrap();
    task.await.unwrap();
    result
}
async fn json_response(body: &[u8]) -> Result<ImagePullAccepted, Error> {
    exchange(
        reply(200, "Content-Type: application/json\r\n", body),
        65_536,
    )
    .await
}
fn assert_safe(error: &Error, needles: &[&str]) {
    for text in [format!("{error:?}"), format!("{error}")] {
        for needle in needles {
            assert!(!text.contains(needle));
        }
    }
}

#[tokio::test]
async fn wire_options_and_no_followup() {
    for (arch, arch_text, idle) in [
        (ImagePullArchitecture::Amd64, "amd64", -1),
        (ImagePullArchitecture::Arm64, "arm64", 1),
        (ImagePullArchitecture::Amd64, "amd64", 9_007_199_254_740_992),
        (ImagePullArchitecture::Arm64, "arm64", i64::MAX),
    ] {
        let (listener, base) = listener().await;
        let c = client(&base, KEY, WATCH, 65_536);
        let (release, released) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let (head, body) = read_request(&mut s).await;
            let h = head.to_ascii_lowercase();
            assert!(head.starts_with("POST /prefix/images HTTP/1.1\r\n"));
            for line in [
                "authorization: bearer secret-platform-key",
                "accept: application/json",
                "accept-encoding: identity",
                "content-type: application/json",
                "x-daytona-source: sdk-rust",
                "x-daytona-sdk-version: 0.1.0",
                "user-agent: sdk-rust/0.1.0",
            ] {
                assert!(h.contains(line));
            }
            assert!(!h.contains("idempotency"));
            assert!(!h.contains("x-daytona-region"));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"source":{"type":"registry","ref":"∑ image : odd"},"name":"  name\u{1} ","region_id":"us west","idle_expiry_seconds":idle,"cpu_arch":arch_text})
            );
            s.write_all(&reply(
                202,
                "Content-Type: application/json\r\n",
                br#"{"id":" opaque/id "}"#,
            ))
            .await
            .unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            no_more(&listener).await;
        });
        let options = ImagePullOptions {
            name: Some("  name\u{1} "),
            idle_expiry_seconds: Some(idle),
            region: Some("us west"),
            cpu_arch: Some(arch),
        };
        assert_eq!(
            c.request_image_pull("\u{1c}∑ image : odd\u{85}", options)
                .await
                .unwrap()
                .expose_image_id(),
            " opaque/id "
        );
        release.send(()).unwrap();
        task.await.unwrap();
    }
    let (listener, base) = listener().await;
    let c = client(&base, KEY, WATCH, 65_536);
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let (_, body) = read_request(&mut s).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"source":{"type":"registry","ref":"alpine"}})
        );
        s.write_all(&reply(
            200,
            "Content-Type: application/json\r\n",
            br#"{"id":"search"}"#,
        ))
        .await
        .unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        no_more(&listener).await;
    });
    assert_eq!(
        c.request_image_pull("alpine", ImagePullOptions::default())
            .await
            .unwrap()
            .expose_image_id(),
        "search"
    );
    release.send(()).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn preflight_and_region_selection() {
    let (l, base) = listener().await;
    let c = client(&base, KEY, WATCH, 65_536);
    for image in ["", " \u{85}", "x\0y", "x\u{7f}y", "x\\"] {
        assert!(matches!(
            c.request_image_pull(
                image,
                ImagePullOptions {
                    name: Some(" "),
                    region: Some(" bad "),
                    idle_expiry_seconds: Some(0),
                    cpu_arch: None
                }
            )
            .await,
            Err(Error::InvalidConfig)
        ));
    }
    assert!(matches!(
        c.request_image_pull(
            "ok",
            ImagePullOptions {
                name: Some("\u{85}"),
                region: Some(" bad "),
                idle_expiry_seconds: Some(0),
                cpu_arch: None
            }
        )
        .await,
        Err(Error::InvalidConfig)
    ));
    for region in [" bad ", "é", "a\tb", &"a".repeat(257)] {
        assert!(matches!(
            c.request_image_pull(
                "ok",
                ImagePullOptions {
                    name: None,
                    region: Some(region),
                    idle_expiry_seconds: Some(0),
                    cpu_arch: None
                }
            )
            .await,
            Err(Error::InvalidRegion)
        ));
    }
    for idle in [0, -2] {
        assert!(matches!(
            c.request_image_pull(
                "ok",
                ImagePullOptions {
                    idle_expiry_seconds: Some(idle),
                    ..Default::default()
                }
            )
            .await,
            Err(Error::InvalidConfig)
        ));
    }
    for region in [None, Some("\u{85} "), Some(" LoCaL ")] {
        let v: Value = serde_json::from_slice(
            &encode_body(
                "\u{1c} odd ! ☃ \u{85}",
                ImagePullOptions {
                    region,
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(v, json!({"source":{"type":"registry","ref":"odd ! ☃"}}));
    }
    let selected = "a".repeat(256);
    assert_eq!(
        serde_json::from_slice::<Value>(
            &encode_body(
                "ok",
                ImagePullOptions {
                    region: Some(&selected),
                    ..Default::default()
                }
            )
            .unwrap()
        )
        .unwrap()["region_id"],
        selected
    );
    assert!(matches!(
        c.request_image_pull(
            &"x".repeat(70_000),
            ImagePullOptions {
                region: Some(" bad "),
                ..Default::default()
            }
        )
        .await,
        Err(Error::InvalidRegion)
    ));
    assert!(matches!(
        c.request_image_pull(
            &"x".repeat(70_000),
            ImagePullOptions {
                idle_expiry_seconds: Some(0),
                ..Default::default()
            }
        )
        .await,
        Err(Error::InvalidConfig)
    ));
    no_more(&l).await;
}

#[tokio::test]
async fn input_size_and_bounded_writer() {
    let prefix = "é\"\\z";
    let initial = encode_body(prefix, ImagePullOptions::default())
        .unwrap()
        .len();
    let exact = format!("{prefix}{}", "x".repeat(BODY_LIMIT - initial));
    let bytes = encode_body(&exact, ImagePullOptions::default()).unwrap();
    assert_eq!(bytes.len(), BODY_LIMIT);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["source"]["ref"],
        exact
    );
    let (l, base) = listener().await;
    let c = client(&base, KEY, WATCH, BODY_LIMIT);
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (_, body) = read_request(&mut s).await;
        assert_eq!(body.len(), BODY_LIMIT);
        assert_eq!(body, bytes);
        s.write_all(&reply(
            200,
            "Content-Type: application/json\r\n",
            br#"{"id":"ok"}"#,
        ))
        .await
        .unwrap();
        tokio::time::timeout(WATCH, released)
            .await
            .unwrap()
            .unwrap();
        no_more(&l).await;
    });
    assert!(c
        .request_image_pull(&exact, ImagePullOptions::default())
        .await
        .is_ok());
    assert!(matches!(
        c.request_image_pull(&(exact.clone() + "x"), ImagePullOptions::default())
            .await,
        Err(Error::InvalidConfig)
    ));
    let huge = "x".repeat(2_000_000);
    assert!(matches!(
        c.request_image_pull(&huge, ImagePullOptions::default())
            .await,
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        c.request_image_pull(
            "x",
            ImagePullOptions {
                name: Some(&huge),
                ..Default::default()
            }
        )
        .await,
        Err(Error::InvalidConfig)
    ));
    let mut writer = BoundedBody(Vec::new());
    assert!(serde_json::to_writer(&mut writer, &huge).is_err());
    assert!(writer.0.len() <= BODY_LIMIT && writer.0.capacity() <= BODY_LIMIT * 2);
    release.send(()).unwrap();
    tokio::time::timeout(WATCH, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn response_projection_and_strict_json() {
    for id in ["search", "a/b", "雪", " id ", "%2e"] {
        for status in [
            Value::Null,
            json!("future"),
            json!({"x":true}),
            json!(1),
            json!(true),
        ] {
            let body = serde_json::to_vec(&json!({"id":id,"status":status,"extra":"secret-body"}))
                .unwrap();
            let accepted = json_response(&body).await.unwrap();
            assert_eq!(accepted.expose_image_id(), id);
            assert!(!format!("{accepted:?}").contains(id));
        }
    }
    assert_eq!(
        json_response(br#"{"id":"value"}"#)
            .await
            .unwrap()
            .expose_image_id(),
        "value"
    );
    for body in [
        &b"[]"[..],
        br#"{}"#,
        br#"{"id":null}"#,
        br#"{"id":3}"#,
        br#"{"id":""}"#,
        "{\"id\":\"\u{85}\"}".as_bytes(),
        br#"{"id":"."}"#,
        br#"{"id":".."}"#,
        br#"{"id":"\ud800"}"#,
        b"{\"id\":\"\xff\"}",
        br#"{"id":"x","id":"y"}"#,
        br#"{"id":"x"} garbage"#,
        br#"{"id":"x""#,
    ] {
        assert!(matches!(
            json_response(body).await,
            Err(Error::InvalidResponse)
        ));
    }
    let deep = format!(
        "{{\"id\":\"x\",\"extra\":{}{}}}",
        "[".repeat(200),
        "]".repeat(200)
    );
    assert!(matches!(
        json_response(deep.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    let opts = ImagePullOptions {
        name: Some("secret-name"),
        region: Some("secret-region"),
        ..Default::default()
    };
    assert!(!format!("{opts:?}").contains("secret"));
    let c = client("http://127.0.0.1:1/secret-base", KEY, WATCH, BODY_LIMIT);
    assert!(!format!("{c:?}").contains("secret"));
}

#[tokio::test]
async fn oversized_json_in_ignored_fields_is_rejected_without_followup() {
    let integer = "9".repeat(310);
    for field in ["status", "extra"] {
        let (listener, base) = listener().await;
        let c = client(&base, KEY, WATCH, BODY_LIMIT);
        let body =
            format!("{{\"id\":\"secret-id\",\"{field}\":{integer},\"marker\":\"secret-body\"}}");
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let (head, _) = read_request(&mut stream).await;
            assert!(head.starts_with("POST /prefix/images HTTP/1.1\r\n"));
            stream
                .write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    body.as_bytes(),
                ))
                .await
                .unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            no_more(&listener).await;
        });
        let error = timeout(
            WATCH,
            c.request_image_pull("secret-input", ImagePullOptions::default()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        assert_safe(
            &error,
            &[
                KEY,
                &base,
                "secret-input",
                "secret-id",
                "secret-body",
                &integer,
            ],
        );
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn media_encoding_and_response_caps() {
    for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: text/plain\r\n", "Content-Type: application/json; bad\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert!(matches!(exchange(reply(200, headers, br#"{"id":"ok"}"#), BODY_LIMIT).await, Err(Error::InvalidResponse)));
    }
    assert!(exchange(
        reply(
            200,
            "Content-Type: application/json; charset=\"utf-8\"\r\nContent-Encoding: Identity\r\n",
            br#"{"id":"ok"}"#
        ),
        BODY_LIMIT
    )
    .await
    .is_ok());
    for size in [65_536, 65_537] {
        let body = format!("{{\"id\":\"ok\",\"pad\":\"{}\"}}", "x".repeat(size - 20));
        assert_eq!(body.len(), size);
        let result = exchange(
            reply(200, "Content-Type: application/json\r\n", body.as_bytes()),
            BODY_LIMIT,
        )
        .await;
        if size == BODY_LIMIT {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    assert!(matches!(
        exchange(
            reply(200, "Content-Type: application/json\r\n", br#"{"id":"ok"}"#),
            5
        )
        .await,
        Err(Error::ResponseTooLarge)
    ));
}

#[tokio::test]
async fn status_first_and_transport_errors_are_redacted() {
    for status in [302, 401, 403, 404, 409, 500] {
        let (l, base) = listener().await;
        let (target, target_base) = listener().await;
        let c = client(&base, KEY, WATCH, BODY_LIMIT);
        let (release, released) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: 100\r\nLocation: {target_base}/secret\r\n\r\n").as_bytes()).await.unwrap();
            let mut byte = [0];
            match timeout(WATCH, s.read(&mut byte)).await.unwrap() {
                Ok(0) => (),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
                other => panic!("unexpected {other:?}"),
            }
            timeout(WATCH, released).await.unwrap().unwrap();
            no_more(&l).await;
        });
        let error = timeout(
            WATCH,
            c.request_image_pull("secret-input", ImagePullOptions::default()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_safe(&error, &[KEY, &base, "secret-input", "secret"]);
        release.send(()).unwrap();
        no_more(&target).await;
        task.await.unwrap();
    }
    let (l, base) = listener().await;
    let c = client(&base, KEY, WATCH, BODY_LIMIT);
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        drop(s);
        timeout(WATCH, released).await.unwrap().unwrap();
        no_more(&l).await;
    });
    let error = c
        .request_image_pull("secret-input", ImagePullOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    assert_safe(&error, &[KEY, &base, "secret-input"]);
    release.send(()).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn cancelled_and_timed_out_at_headers_and_body() {
    for body_stage in [false, true] {
        for cancel in [false, true] {
            let (l, base) = listener().await;
            let mut c = client(
                &base,
                KEY,
                if cancel {
                    WATCH
                } else {
                    Duration::from_millis(1000)
                },
                BODY_LIMIT,
            );
            let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunk_tx);
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                read_request(&mut s).await;
                if body_stage {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\":").await.unwrap();
                }
                ready_tx.send(()).unwrap();
                let mut b = [0];
                match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) => {}
                    other => panic!("unexpected {other:?}"),
                }
                timeout(WATCH, released).await.unwrap().unwrap();
                no_more(&l).await;
            });
            let call = tokio::spawn(async move {
                c.request_image_pull("secret-input", ImagePullOptions::default())
                    .await
            });
            timeout(WATCH, ready_rx).await.unwrap().unwrap();
            if body_stage {
                assert!(timeout(WATCH, chunk_rx.recv()).await.unwrap().is_some());
            }
            if cancel {
                call.abort();
                assert!(call.await.unwrap_err().is_cancelled());
            } else {
                let err = timeout(WATCH, call).await.unwrap().unwrap().unwrap_err();
                assert_eq!(err, Error::Timeout);
                assert_safe(&err, &[KEY, &base, "secret-input"]);
            }
            release.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn independent_clients_and_clones_are_isolated() {
    let (a, base_a) = listener().await;
    let (b, base_b) = listener().await;
    let ca = client(&base_a, "secret-key-a", WATCH, BODY_LIMIT);
    let cb = client(&base_b, "secret-key-b", WATCH, BODY_LIMIT);
    let serve =
        |l: TcpListener, expected: &'static str, released: tokio::sync::oneshot::Receiver<()>| {
            tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                    let (head, _) = read_request(&mut s).await;
                    assert!(head.to_ascii_lowercase().contains(expected));
                    s.write_all(&reply(
                        200,
                        "Content-Type: application/json\r\n",
                        br#"{"id":"ok"}"#,
                    ))
                    .await
                    .unwrap();
                }
                timeout(WATCH, released).await.unwrap().unwrap();
                no_more(&l).await;
            })
        };
    let (release_a, released_a) = tokio::sync::oneshot::channel();
    let (release_b, released_b) = tokio::sync::oneshot::channel();
    let sa = serve(a, "authorization: bearer secret-key-a", released_a);
    let sb = serve(b, "authorization: bearer secret-key-b", released_b);
    for c in [ca.clone(), cb.clone(), ca, cb] {
        assert!(c
            .request_image_pull("ok", ImagePullOptions::default())
            .await
            .is_ok());
    }
    release_a.send(()).unwrap();
    release_b.send(()).unwrap();
    sa.await.unwrap();
    sb.await.unwrap();
}

#[tokio::test]
async fn streamed_chunked_boundaries_and_actual_compression() {
    use std::io::Write as _;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(br#"{"id":"secret-body"}"#).unwrap();
    let compressed = gzip.finish().unwrap();
    assert!(matches!(
        exchange(
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &compressed
            ),
            BODY_LIMIT
        )
        .await,
        Err(Error::InvalidResponse)
    ));
    for size in [65_536, 65_537] {
        for misleading in [false, true] {
            let (l, base) = listener().await;
            let c = client(&base, KEY, WATCH, BODY_LIMIT);
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                read_request(&mut s).await;
                let body = format!("{{\"id\":\"ok\",\"pad\":\"{}\"}}", "x".repeat(size - 20));
                assert_eq!(body.len(), size);
                let length = if misleading {
                    "Content-Length: 1\r\n"
                } else {
                    ""
                };
                s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{length}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
                for chunk in body.as_bytes().chunks(4096) {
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
                timeout(WATCH, released).await.unwrap().unwrap();
                no_more(&l).await;
            });
            let result = c
                .request_image_pull("ok", ImagePullOptions::default())
                .await;
            if size == BODY_LIMIT {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::ResponseTooLarge)));
            }
            release.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn public_region_omission_selection_and_input_redaction() {
    let large_region = "r".repeat(256);
    for region in [
        None,
        Some("\u{85}  "),
        Some(" LoCaL "),
        Some("west zone"),
        Some(large_region.as_str()),
    ] {
        let expected = region.and_then(|r| {
            if python_strip(r).is_empty() || python_strip(r).eq_ignore_ascii_case("local") {
                None
            } else {
                Some(r.to_owned())
            }
        });
        let (l, base) = listener().await;
        let c = client(&base, KEY, WATCH, BODY_LIMIT);
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let (_, bytes) = read_request(&mut s).await;
            let object: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                object.get("region_id").and_then(Value::as_str),
                expected.as_deref()
            );
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"id":"ok"}"#,
            ))
            .await
            .unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            no_more(&l).await;
        });
        assert!(c
            .request_image_pull(
                "\u{1c} weird ! ☃ \u{85}",
                ImagePullOptions {
                    region,
                    ..Default::default()
                }
            )
            .await
            .is_ok());
        release.send(()).unwrap();
        server.await.unwrap();
    }
    let (l, base) = listener().await;
    let c = client(&base, KEY, WATCH, BODY_LIMIT);
    let error = c
        .request_image_pull(
            "secret-input\\",
            ImagePullOptions {
                name: Some("secret-name"),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_safe(&error, &[KEY, &base, "secret-input", "secret-name"]);
    no_more(&l).await;
    let (l, base) = listener().await;
    let c = client(&base, KEY, WATCH, BODY_LIMIT);
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        s.write_all(&reply(
            200,
            "Content-Type: application/json\r\n",
            br#"{"id":".","secret-body":"secret-value"}"#,
        ))
        .await
        .unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        no_more(&l).await;
    });
    let error = c
        .request_image_pull("secret-input", ImagePullOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidResponse);
    assert_safe(
        &error,
        &[KEY, &base, "secret-input", "secret-body", "secret-value"],
    );
    release.send(()).unwrap();
    server.await.unwrap();
}
