use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-secret-key";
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
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, base)
}
async fn no_more(l: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(60), l.accept())
            .await
            .is_err(),
        "unexpected extra connection"
    );
}
async fn read_request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
        assert!(all.len() <= 70_000);
        if let Some(i) = all.windows(4).position(|b| b == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8(all[..split].to_vec()).unwrap();
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().unwrap())
        })
        .unwrap();
    assert!(len <= 65_536);
    while all.len() - split < len {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(all.len() - split, len);
    (head, all[split..].to_vec())
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}
fn json(body: &[u8]) -> Vec<u8> {
    reply(202, "Content-Type: application/json\r\n", body)
}
async fn exchange(
    builder: &ImageBuilder,
    options: ImageBuildOptions<'_>,
    wire: Vec<u8>,
    cap: usize,
) -> (Result<ImageBuildAccepted, Error>, String, Vec<u8>) {
    let (l, base) = listener().await;
    let c = client(&base, KEY, WATCH, cap);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (done, wait) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let req = read_request(&mut s).await;
        timeout(WATCH, s.write_all(&wire)).await.unwrap().unwrap();
        timeout(WATCH, s.shutdown()).await.unwrap().unwrap();
        tx.send(req).unwrap();
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_more(&l).await;
    });
    let result = timeout(WATCH, c.request_image_build(builder, options))
        .await
        .unwrap();
    let (head, body) = timeout(WATCH, rx).await.unwrap().unwrap();
    done.send(()).unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    (result, head, body)
}
fn registry() -> ImageBuilder {
    ImageBuilder::from_registry("alpine").unwrap()
}
fn check_headers(head: &str) {
    assert!(head.starts_with("POST /prefix/images HTTP/1.1\r\n"));
    let h = head.to_ascii_lowercase();
    for required in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(h.contains(&required), "missing header {required}");
    }
    assert!(!h.contains("idempotency"));
}

#[tokio::test]
async fn wire_branches_and_options() {
    let raw = ImageBuilder::from_dockerfile("FROM x\nRUN echo \"雪\\x\"").unwrap();
    let stepped = registry().run_commands(&["echo hi"]).unwrap();
    let cases = [
        (registry(), ImageBuildOptions::default(), r#"{"source":{"type":"registry","ref":"alpine"}}"#),
        (raw, ImageBuildOptions::default(), "{\"dockerfile\":\"FROM x\\nRUN echo \\\"雪\\\\x\\\"\\n\"}"),
        (stepped, ImageBuildOptions::default(), r#"{"dockerfile":"FROM alpine\nRUN echo hi\n"}"#),
        (registry(), ImageBuildOptions { name: Some("  name\n雪  "), idle_expiry_seconds: Some(-1), region: Some("us west"), cpu_arch: Some(ImagePullArchitecture::Amd64) }, "{\"source\":{\"type\":\"registry\",\"ref\":\"alpine\"},\"name\":\"  name\\n雪  \",\"idle_expiry_seconds\":-1,\"region_id\":\"us west\",\"cpu_arch\":\"amd64\"}"),
        (registry(), ImageBuildOptions { name: Some("img_example"), idle_expiry_seconds: Some(1), region: Some("  LoCaL  "), cpu_arch: Some(ImagePullArchitecture::Arm64) }, r#"{"source":{"type":"registry","ref":"alpine"},"name":"img_example","idle_expiry_seconds":1,"cpu_arch":"arm64"}"#),
        (registry(), ImageBuildOptions { idle_expiry_seconds: Some(9_007_199_254_740_991), region: Some(" \u{2003}"), ..Default::default() }, r#"{"source":{"type":"registry","ref":"alpine"},"idle_expiry_seconds":9007199254740991}"#),
    ];
    for (builder, options, expected) in cases {
        let (result, head, body) =
            exchange(&builder, options, json(br#"{"id":"ok"}"#), 65_536).await;
        assert_eq!(result.unwrap().expose_image_id(), "ok");
        check_headers(&head);
        assert_eq!(body, expected.as_bytes());
        assert!(!String::from_utf8(body)
            .unwrap()
            .contains("context_upload_id"));
    }
}

#[tokio::test]
async fn preflight_order_region_and_redaction() {
    let (l, base) = listener().await;
    let c = client(&base, KEY, WATCH, 65_536);
    let b = registry();
    let long = "x".repeat(257);
    let spaces = " ".repeat(300);
    let local = format!("{}lOcAl{}", spaces, spaces);
    let valid = "x".repeat(256);
    for region in [Some(""), Some(spaces.as_str()), Some(local.as_str())] {
        assert_eq!(select_region(region).unwrap(), None);
    }
    assert_eq!(select_region(Some(&valid)).unwrap(), Some(valid.as_str()));
    for region in [long.as_str(), " west", "west ", "a\nb", "é"] {
        assert!(matches!(
            select_region(Some(region)),
            Err(Error::InvalidRegion)
        ));
    }
    let cases = [
        (
            ImageBuildOptions {
                name: Some(" \u{1c}"),
                region: Some(" bad"),
                idle_expiry_seconds: Some(0),
                ..Default::default()
            },
            Error::InvalidConfig,
        ),
        (
            ImageBuildOptions {
                region: Some(" bad"),
                idle_expiry_seconds: Some(0),
                ..Default::default()
            },
            Error::InvalidRegion,
        ),
        (
            ImageBuildOptions {
                name: Some(&long),
                idle_expiry_seconds: Some(0),
                ..Default::default()
            },
            Error::InvalidConfig,
        ),
    ];
    for (options, expected) in cases {
        assert_eq!(
            c.request_image_build(&b, options).await.unwrap_err(),
            expected
        );
    }
    for expiry in [0, -2, 9_007_199_254_740_992, i64::MAX] {
        assert_eq!(
            c.request_image_build(
                &b,
                ImageBuildOptions {
                    idle_expiry_seconds: Some(expiry),
                    ..Default::default()
                }
            )
            .await
            .unwrap_err(),
            Error::InvalidConfig
        );
    }
    let huge = "x".repeat(65_536);
    assert_eq!(
        c.request_image_build(
            &b,
            ImageBuildOptions {
                name: Some(&huge),
                idle_expiry_seconds: Some(0),
                ..Default::default()
            }
        )
        .await
        .unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        c.request_image_build(
            &b,
            ImageBuildOptions {
                name: Some(&huge),
                ..Default::default()
            }
        )
        .await
        .unwrap_err(),
        Error::ResponseTooLarge
    );
    let options = ImageBuildOptions {
        name: Some("name-secret"),
        region: Some("region-secret"),
        ..Default::default()
    };
    assert_eq!(format!("{options:?}"), "ImageBuildOptions([REDACTED])");
    let error = c
        .request_image_build(
            &b,
            ImageBuildOptions {
                name: Some(" \n"),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    for text in [format!("{error:?}"), format!("{error}")] {
        for secret in [KEY, &base, "name-secret", "region-secret", "alpine"] {
            assert!(!text.contains(secret));
        }
    }
    no_more(&l).await;
}

#[tokio::test]
async fn exact_request_cap_both_branches() {
    let builders = [
        registry(),
        ImageBuilder::from_dockerfile("FROM 雪\nRUN echo \"x\\y\"").unwrap(),
    ];
    for (index, builder) in builders.into_iter().enumerate() {
        let baseline = encode_body(
            &builder,
            ImageBuildOptions {
                name: Some("é\""),
                ..Default::default()
            },
        )
        .unwrap();
        let name = format!("é\"{}", "x".repeat(65_536 - baseline.len()));
        let head = if index == 0 {
            r#"{"source":{"type":"registry","ref":"alpine"},"name":"é\""#
        } else {
            r#"{"dockerfile":"FROM 雪\nRUN echo \"x\\y\"\n","name":"é\""#
        };
        let mut expected = head.as_bytes().to_vec();
        expected.extend(std::iter::repeat_n(b'x', 65_536 - baseline.len()));
        expected.extend_from_slice(b"\"}");
        assert_eq!(expected.len(), 65_536);
        let (result, _, actual) = exchange(
            &builder,
            ImageBuildOptions {
                name: Some(&name),
                ..Default::default()
            },
            json(br#"{"id":"ok"}"#),
            65_536,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(actual, expected);
        let (l, base) = listener().await;
        let c = client(&base, KEY, WATCH, 65_536);
        let over = format!("{name}x");
        assert_eq!(
            c.request_image_build(
                &builder,
                ImageBuildOptions {
                    name: Some(&over),
                    ..Default::default()
                }
            )
            .await
            .unwrap_err(),
            Error::ResponseTooLarge
        );
        no_more(&l).await;
    }
    let raw = format!("FROM {}", "x".repeat(65_530));
    let builder = ImageBuilder::from_dockerfile(&raw).unwrap();
    assert_eq!(builder.to_dockerfile().len(), 65_536);
    assert_eq!(
        encode_body(&builder, ImageBuildOptions::default()),
        Err(Error::ResponseTooLarge)
    );
    // The shared writer's own failure/overflow tests are in sandbox_capture_support::tests.
}

#[tokio::test]
async fn acknowledgements_and_status_first() {
    let b = registry();
    for (body, expected) in [
        (r#"{"id":"雪/a","status":null}"#, "雪/a"),
        (r#"{"id":" . ","status":42,"extra":{"a":1}}"#, " . "),
        (r#"{"id":"search","status":"ready"}"#, "search"),
        (r#"{"id":"x"}"#, "x"),
    ] {
        let (result, _, _) = exchange(
            &b,
            ImageBuildOptions::default(),
            json(body.as_bytes()),
            65_536,
        )
        .await;
        let accepted = result.unwrap();
        assert_eq!(accepted.expose_image_id(), expected);
        assert_eq!(format!("{accepted:?}"), "ImageBuildAccepted([REDACTED])");
    }
    for body in [
        r#"[]"#,
        r#"{}"#,
        r#"{"id":null}"#,
        r#"{"id":3}"#,
        r#"{"id":"\u001c "}"#,
        r#"{"id":"."}"#,
        r#"{"id":".."}"#,
        r#"{"id":"x"}x"#,
        r#"{"id":"\ud800"}"#,
        r#"{"id":"x","ignored":{"a":1,"a":2}}"#,
    ] {
        let (result, _, _) = exchange(
            &b,
            ImageBuildOptions::default(),
            json(body.as_bytes()),
            65_536,
        )
        .await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse, "{body}");
    }
    let (result, _, _) = exchange(
        &b,
        ImageBuildOptions::default(),
        json(b"{\"id\":\"\xff\"}"),
        65_536,
    )
    .await;
    assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    // Duplicate, depth and UTF-8 grammar are also tested in resource_json's strict parser fixtures.
    for status in [301, 400, 401, 409, 429] {
        let (result, _, _) = exchange(
            &b,
            ImageBuildOptions::default(),
            reply(status, "Location: http://127.0.0.1:1/\r\n", b"bad secret"),
            65_536,
        )
        .await;
        let e = result.unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        assert!(!format!("{e:?} {e}").contains("secret"));
    }
}

#[tokio::test]
async fn response_media_encoding_and_bounds() {
    let b = registry();
    let good = br#"{"id":"x"}"#;
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json;\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n"] {
        let (result, _, _) = exchange(&b, ImageBuildOptions::default(), reply(200, headers, good), 65_536).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse, "{headers}");
    }
    for headers in [
        "Content-Type: application/json\r\n",
        "Content-Type: application/problem+json\r\nContent-Encoding: identity\r\n",
    ] {
        let (result, _, _) = exchange(
            &b,
            ImageBuildOptions::default(),
            reply(200, headers, good),
            65_536,
        )
        .await;
        assert_eq!(result.unwrap().expose_image_id(), "x");
    }
    for (n, cap, ok) in [
        (65_536, 65_536, true),
        (65_537, 65_536, false),
        (101, 100, false),
    ] {
        let prefix = b"{\"id\":\"x\",\"pad\":\"";
        let mut body = prefix.to_vec();
        body.extend(std::iter::repeat_n(b'x', n - prefix.len() - 2));
        body.extend_from_slice(b"\"}");
        assert_eq!(body.len(), n);
        // Close-delimited response exercises actual streamed bytes with no Content-Length.
        let mut wire =
            b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
                .to_vec();
        wire.extend_from_slice(&body);
        let (result, _, _) = exchange(&b, ImageBuildOptions::default(), wire, cap).await;
        if ok {
            assert_eq!(result.unwrap().expose_image_id(), "x");
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
}

#[tokio::test]
async fn body_timeout_and_cancellation_close_connection() {
    for cancel in [false, true] {
        let (l, base) = listener().await;
        let mut c = client(
            &base,
            KEY,
            if cancel {
                WATCH
            } else {
                Duration::from_millis(500)
            },
            65_536,
        );
        let (observed, mut chunks) = tokio::sync::mpsc::unbounded_channel();
        c.test_body_chunk_observer = Some(observed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let (head, body) = read_request(&mut s).await;
            check_headers(&head);
            assert_eq!(body, br#"{"source":{"type":"registry","ref":"alpine"}}"#);
            s.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\":").await.unwrap();
            tx.send(()).unwrap();
            let mut buf = [0; 1];
            let result = timeout(WATCH, s.read(&mut buf)).await.unwrap();
            assert!(matches!(result, Ok(0) | Err(_)), "connection stayed open");
            no_more(&l).await;
        });
        let b = registry();
        let mut call = Box::pin(c.request_image_build(&b, ImageBuildOptions::default()));
        tokio::select! { result = &mut call => panic!("completed before request observation: {result:?}"), result = rx => result.unwrap() }
        tokio::select! { result = &mut call => panic!("completed before body observation: {result:?}"), result = timeout(WATCH, chunks.recv()) => assert!(result.unwrap().is_some_and(|n| n > 0)) }
        if cancel {
            drop(call);
        } else {
            assert_eq!(
                timeout(WATCH, &mut call).await.unwrap().unwrap_err(),
                Error::Timeout
            );
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn configured_clients_do_not_forward_credentials_on_redirect() {
    let (first, base1) = listener().await;
    let (second, base2) = listener().await;
    let redirect = format!("{base2}/stolen");
    let first_task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, first.accept()).await.unwrap().unwrap();
        let (head, body) = read_request(&mut s).await;
        assert!(head
            .to_ascii_lowercase()
            .contains("authorization: bearer first-key"));
        assert!(!head.contains("second-key"));
        assert_eq!(body, br#"{"source":{"type":"registry","ref":"alpine"}}"#);
        let wire = reply(302, &format!("Location: {redirect}\r\n"), b"");
        timeout(WATCH, s.write_all(&wire)).await.unwrap().unwrap();
        no_more(&first).await;
    });
    let c1 = client(&base1, "first-key", WATCH, 65_536);
    assert_eq!(
        c1.request_image_build(&registry(), ImageBuildOptions::default())
            .await
            .unwrap_err(),
        Error::HttpStatus { status: 302 }
    );
    timeout(WATCH, first_task).await.unwrap().unwrap();
    no_more(&second).await;
    let second_task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, second.accept()).await.unwrap().unwrap();
        let (head, body) = read_request(&mut s).await;
        assert!(head
            .to_ascii_lowercase()
            .contains("authorization: bearer second-key"));
        assert!(!head.contains("first-key"));
        assert_eq!(body, br#"{"source":{"type":"registry","ref":"alpine"}}"#);
        timeout(WATCH, s.write_all(&json(br#"{"id":"ok"}"#)))
            .await
            .unwrap()
            .unwrap();
        no_more(&second).await;
    });
    let c2 = client(&base2, "second-key", WATCH, 65_536);
    assert_eq!(
        c2.request_image_build(&registry(), ImageBuildOptions::default())
            .await
            .unwrap()
            .expose_image_id(),
        "ok"
    );
    timeout(WATCH, second_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn chunked_response_enforces_aggregate_limit() {
    for (size, success) in [(65_536, true), (65_537, false)] {
        let prefix = b"{\"id\":\"x\",\"pad\":\"";
        let mut body = prefix.to_vec();
        body.extend(std::iter::repeat_n(b'x', size - prefix.len() - 2));
        body.extend_from_slice(b"\"}");
        let mut wire = b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in body.chunks(8192) {
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let (result, _, _) =
            exchange(&registry(), ImageBuildOptions::default(), wire, 65_536).await;
        if success {
            assert_eq!(result.unwrap().expose_image_id(), "x");
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
}
