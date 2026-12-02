//! Loopback-only verification of the completion gate and image submission.
use super::*;
use bytes::Bytes;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};

const KEY: &str = "synthetic-platform-key";
const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(80);

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    (listener, origin)
}
fn client(origin: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(format!("{origin}/prefix")),
        },
        Duration::from_secs(60),
        65_536,
    )
    .unwrap()
}
async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCH, listener.accept()).await.unwrap().unwrap().0
}
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
        assert!(all.len() <= 70_000);
        if let Some(pos) = all.windows(4).position(|v| v == b"\r\n\r\n") {
            break pos + 4;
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
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
fn json(body: &str) -> Vec<u8> {
    response(200, "Content-Type: application/json\r\n", body.as_bytes())
}
async fn send(stream: &mut TcpStream, wire: &[u8]) {
    timeout(WATCH, stream.write_all(wire))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, stream.shutdown()).await.unwrap().unwrap();
}
async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected later request"
    );
}
fn value(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap()
}
fn platform_headers(head: &str, route: &str) {
    assert!(
        head.starts_with(&format!("POST {route} HTTP/1.1\r\n")),
        "{head}"
    );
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
        assert!(h.contains(&required), "missing {required}");
    }
    assert!(!h.contains("x-daytona-region"));
}
fn safe_error(error: &Error) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [
            KEY,
            "credential-sentinel",
            "body-sentinel",
            "upload/雪",
            "server-region",
        ] {
            assert!(!text.contains(secret), "error leaked a sentinel");
        }
    }
}

#[tokio::test]
async fn ready_reuse_uses_returned_region_and_never_completes_or_gets() {
    let (platform, base) = listener().await;
    let (storage, origin) = listener().await;
    let c = client(&base);
    let (release, held) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut declaration = accept(&platform).await;
        let (head, body) = request(&mut declaration).await;
        platform_headers(&head, "/prefix/build-contexts");
        assert_eq!(
            value(&body),
            serde_json::json!({"dockerfile":"  Customfile  ","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"})
        );
        send(&mut declaration, &json(r#"{"id":"upload/雪","region_id":"server-region","state":"ready","parts":[],"ignored":{"nested":true}}"#)).await;
        let mut image = accept(&platform).await;
        let (head, body) = request(&mut image).await;
        platform_headers(&head, "/prefix/images");
        assert_eq!(
            value(&body),
            serde_json::json!({"context_upload_id":"upload/雪","region_id":"server-region","name":"  named image  "})
        );
        send(&mut image, &json(r#"{"id":"image-ack","ignored":{"x":1}}"#)).await;
        timeout(WATCH, held).await.unwrap().unwrap();
        no_more(&platform).await;
        no_more(&storage).await;
    });
    let options = ImageContextBuildOptions {
        dockerfile: "  Customfile  ",
        image: ImageBuildOptions {
            name: Some("  named image  "),
            region: Some(" local "),
            ..Default::default()
        },
    };
    let debug = format!("{options:?}");
    assert!(!debug.contains("Customfile") && !debug.contains("named image"));
    let result = timeout(
        WATCH,
        c.request_image_build_from_archive(Bytes::from_static(b"abc"), &origin, options),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.expose_image_id(), "image-ack");
    assert!(!format!("{result:?}").contains("image-ack"));
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

fn upload_declaration(origin: &str) -> String {
    serde_json::json!({"id":"upload/雪","region_id":"server-region","state":"uploading","parts":[{"part_number":1,"bytes":1,"url":format!("{origin}/one?sig=credential-sentinel")},{"part_number":2,"bytes":2,"url":format!("{origin}/two?sig=credential-sentinel") }]}).to_string()
}
async fn uploads(
    platform: &TcpListener,
    storage: &TcpListener,
    origin: &str,
    delay: Duration,
) -> TcpStream {
    let mut declaration = accept(platform).await;
    let (head, body) = request(&mut declaration).await;
    platform_headers(&head, "/prefix/build-contexts");
    assert_eq!(
        value(&body),
        serde_json::json!({"dockerfile":"Dockerfile","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","region_id":"caller-region"})
    );
    sleep(delay).await;
    send(&mut declaration, &json(&upload_declaration(origin))).await;
    for (path, expected) in [("one", &b"a"[..]), ("two", &b"bc"[..])] {
        let mut put = accept(storage).await;
        let (head, body) = request(&mut put).await;
        assert!(head.starts_with(&format!("PUT /{path}?sig=credential-sentinel HTTP/1.1\r\n")));
        assert_eq!(body, expected);
        let h = head.to_ascii_lowercase();
        for absent in [
            "authorization:",
            "cookie:",
            "x-daytona-",
            "user-agent: sdk-rust",
            KEY,
        ] {
            assert!(!h.contains(absent));
        }
        assert!(h.contains(&format!("content-length: {}", expected.len())));
        send(
            &mut put,
            &response(200, "Content-Type: text/plain\r\n", b"ignored storage body"),
        )
        .await;
    }
    let mut completion = accept(platform).await;
    let (head, body) = request(&mut completion).await;
    platform_headers(&head, "/prefix/build-contexts/upload%2F%E9%9B%AA/complete");
    assert_eq!(
        value(&body),
        serde_json::json!({"region_id":"server-region"})
    );
    completion
}
fn upload_options() -> ImageContextBuildOptions<'static> {
    ImageContextBuildOptions {
        dockerfile: "Dockerfile",
        image: ImageBuildOptions {
            region: Some("caller-region"),
            idle_expiry_seconds: Some(9_007_199_254_740_991),
            cpu_arch: Some(ImagePullArchitecture::Arm64),
            ..Default::default()
        },
    }
}

#[tokio::test]
async fn exact_completion_unlocks_one_build_with_declared_identity() {
    let (platform, base) = listener().await;
    let (storage, origin) = listener().await;
    let c = client(&base);
    let server_origin = origin.clone();
    let (release, held) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut completion = uploads(&platform, &storage, &server_origin, Duration::ZERO).await;
        send(&mut completion, &json(r#"{"id":"upload/雪","region_id":"server-region","state":"ready","parts":[],"extra":{"nested":[true,2]}}"#)).await;
        let mut image = accept(&platform).await;
        let (head, body) = request(&mut image).await;
        platform_headers(&head, "/prefix/images");
        assert_eq!(
            value(&body),
            serde_json::json!({"context_upload_id":"upload/雪","region_id":"server-region","idle_expiry_seconds":9007199254740991_i64,"cpu_arch":"arm64"})
        );
        send(&mut image, &json(r#"{"id":"accepted"}"#)).await;
        timeout(WATCH, held).await.unwrap().unwrap();
        no_more(&platform).await;
        no_more(&storage).await;
    });
    let result = timeout(
        WATCH,
        c.request_image_build_from_archive(Bytes::from_static(b"abc"), &origin, upload_options()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.expose_image_id(), "accepted");
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn oversized_final_image_body_stops_before_storage_and_completion() {
    let (platform, base) = listener().await;
    let (storage, origin) = listener().await;
    let c = client(&base);
    let server_origin = origin.clone();
    let id = "u".repeat(2_048);
    let server_id = id.clone();
    let name = "n".repeat(64_000);
    let (release, held) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut declaration = accept(&platform).await;
        let (head, body) = request(&mut declaration).await;
        platform_headers(&head, "/prefix/build-contexts");
        assert_eq!(
            value(&body),
            serde_json::json!({"dockerfile":"Dockerfile","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"})
        );
        let plan = serde_json::json!({"id":server_id,"region_id":"r","state":"uploading","parts":[
            {"part_number":1,"bytes":3,"url":format!("{server_origin}/part?sig=credential-sentinel")}
        ]});
        send(&mut declaration, &json(&plan.to_string())).await;
        timeout(WATCH, held).await.unwrap().unwrap();
        no_more(&platform).await;
        no_more(&storage).await;
    });
    let options = ImageContextBuildOptions {
        image: ImageBuildOptions {
            name: Some(&name),
            ..Default::default()
        },
        ..Default::default()
    };
    let error = timeout(
        WATCH,
        c.request_image_build_from_archive(Bytes::from_static(b"abc"), &origin, options),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::ResponseTooLarge);
    safe_error(&error);
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn completion_must_be_strict_valid_matching_ready_document() {
    let good = r#"{"id":"upload/雪","region_id":"server-region","state":"ready","parts":[]}"#;
    let cases: Vec<(Vec<u8>, Error)> = vec![
        (
            response(
                503,
                "Content-Type: application/json\r\n",
                b"body-sentinel {",
            ),
            Error::HttpStatus { status: 503 },
        ),
        (json("body-sentinel {"), Error::InvalidResponse),
        (json(&format!("{good} trailing")), Error::InvalidResponse),
        (
            json(
                r#"{"id":"upload/雪","id":"upload/雪","region_id":"server-region","state":"ready","parts":[]}"#,
            ),
            Error::InvalidResponse,
        ),
        (
            json(
                r#"{"id":"upload/雪","region_id":"server-region","state":"ready","parts":[],"ignored":{"x":1,"x":2}}"#,
            ),
            Error::InvalidResponse,
        ),
        (
            response(200, "Content-Type: text/plain\r\n", good.as_bytes()),
            Error::InvalidResponse,
        ),
        (
            response(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                good.as_bytes(),
            ),
            Error::InvalidResponse,
        ),
        (
            response(
                200,
                "Content-Type: application/json\r\n",
                &vec![b' '; 65_537],
            ),
            Error::ResponseTooLarge,
        ),
        (
            json(r#"{"region_id":"server-region","state":"ready","parts":[]}"#),
            Error::InvalidResponse,
        ),
        (
            json(r#"{"id":"different","region_id":"server-region","state":"ready","parts":[]}"#),
            Error::InvalidResponse,
        ),
        (
            json(r#"{"id":"upload/雪","region_id":"different","state":"ready","parts":[]}"#),
            Error::InvalidResponse,
        ),
        (
            json(
                r#"{"id":"upload/雪","region_id":"server-region","state":"uploading","parts":[]}"#,
            ),
            Error::InvalidResponse,
        ),
        (
            json(r#"{"id":"upload/雪","region_id":"server-region","parts":[]}"#),
            Error::InvalidResponse,
        ),
        (
            json(r#"{"id":"upload/雪","state":"ready","parts":[]}"#),
            Error::InvalidResponse,
        ),
        (
            json(r#"{"id":"upload/雪","region_id":"server-region","state":"ready"}"#),
            Error::InvalidResponse,
        ),
        (
            json(r#"{"id":"upload/雪","region_id":"server-region","state":"ready","parts":[{}]}"#),
            Error::InvalidResponse,
        ),
    ];
    for (wire, expected) in cases {
        let (platform, base) = listener().await;
        let (storage, origin) = listener().await;
        let c = client(&base);
        let server_origin = origin.clone();
        let (release, held) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut completion = uploads(&platform, &storage, &server_origin, Duration::ZERO).await;
            send(&mut completion, &wire).await;
            timeout(WATCH, held).await.unwrap().unwrap();
            no_more(&platform).await;
            no_more(&storage).await;
        });
        let result = timeout(
            WATCH,
            c.request_image_build_from_archive(
                Bytes::from_static(b"abc"),
                &origin,
                upload_options(),
            ),
        )
        .await
        .unwrap();
        let error = result.unwrap_err();
        assert_eq!(error, expected);
        safe_error(&error);
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn completion_cannot_reset_the_single_observed_overall_deadline() {
    let (platform, base) = listener().await;
    let (storage, origin) = listener().await;
    let c = client(&base);
    let server_origin = origin.clone();
    let (started, observed) = oneshot::channel();
    let (release, held) = oneshot::channel();
    let server = tokio::spawn(async move {
        // Spend most of the shared budget in a real, observed declaration.
        let mut completion = uploads(
            &platform,
            &storage,
            &server_origin,
            Duration::from_millis(1200),
        )
        .await;
        started.send(()).unwrap();
        // A fresh per-phase two-second timer would still be running here.
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_millis(1500), completion.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        timeout(WATCH, held).await.unwrap().unwrap();
        no_more(&platform).await;
        no_more(&storage).await;
    });
    let operation = c.request_image_build_from_archive_with_budget(
        Bytes::from_static(b"abc"),
        &origin,
        upload_options(),
        Duration::from_secs(2),
    );
    tokio::pin!(operation);
    tokio::select! {
        signal = timeout(WATCH, observed) => { signal.unwrap().unwrap(); },
        result = &mut operation => panic!("operation ended before completion was observed: {result:?}"),
    }
    let error = timeout(Duration::from_millis(1500), &mut operation)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::WaitTimeout);
    safe_error(&error);
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

async fn chunked_padded(stream: &mut TcpStream, document: &str, size: usize) {
    let mut body = document.as_bytes().to_vec();
    body.resize(size, b' ');
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n".to_vec();
    for chunk in body.chunks(8_192) {
        wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        wire.extend_from_slice(chunk);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");
    // An over-limit receiver may close as soon as it has received the last chunk.
    let _ = timeout(WATCH, stream.write_all(&wire)).await.unwrap();
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn chunked_actual_response_limits_apply_to_declaration_and_completion() {
    for phase in ["declaration", "completion"] {
        for size in [65_536, 65_537] {
            let (platform, base) = listener().await;
            let (storage, origin) = listener().await;
            let c = client(&base);
            let server_origin = origin.clone();
            let (release, held) = oneshot::channel();
            let server = tokio::spawn(async move {
                if phase == "declaration" {
                    let mut declaration = accept(&platform).await;
                    let (head, _) = request(&mut declaration).await;
                    platform_headers(&head, "/prefix/build-contexts");
                    chunked_padded(
                        &mut declaration,
                        r#"{"id":"upload","region_id":"r","state":"ready","parts":[]}"#,
                        size,
                    )
                    .await;
                } else {
                    let mut complete =
                        uploads(&platform, &storage, &server_origin, Duration::ZERO).await;
                    chunked_padded(&mut complete, r#"{"id":"upload/雪","region_id":"server-region","state":"ready","parts":[]}"#, size).await;
                }
                if size == 65_536 {
                    let mut image = accept(&platform).await;
                    let (head, _) = request(&mut image).await;
                    platform_headers(&head, "/prefix/images");
                    send(&mut image, &json(r#"{"id":"accepted"}"#)).await;
                }
                timeout(WATCH, held).await.unwrap().unwrap();
                no_more(&platform).await;
                no_more(&storage).await;
            });
            let options = if phase == "completion" {
                upload_options()
            } else {
                ImageContextBuildOptions::default()
            };
            let result = timeout(
                WATCH,
                c.request_image_build_from_archive(Bytes::from_static(b"abc"), &origin, options),
            )
            .await
            .unwrap();
            if size == 65_536 {
                assert_eq!(result.unwrap().expose_image_id(), "accepted");
            } else {
                assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            }
            release.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}
