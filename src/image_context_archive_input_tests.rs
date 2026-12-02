//! Input/preflight and wire evidence for opaque archive uploads. Local fixtures only.
use super::*;
use bytes::Bytes;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "synthetic-input-key";

async fn fixture() -> (TcpListener, String, String, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let base = format!("{origin}/prefix");
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base.clone()),
        },
        WATCH,
        65_536,
    )
    .unwrap();
    (listener, origin, base, client)
}

async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err(),
        "unexpected connection"
    );
}

async fn request(listener: &TcpListener) -> (TcpStream, String, Vec<u8>) {
    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    let header_end = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        assert!(data.len() <= 70_000);
        if let Some(n) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break n + 4;
        }
    };
    let head = String::from_utf8(data[..header_end].to_vec()).unwrap();
    let length: usize = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    assert!(length <= 65_536);
    while data.len() - header_end < length {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
    }
    assert_eq!(data.len() - header_end, length);
    (stream, head, data[header_end..].to_vec())
}

async fn respond(mut stream: TcpStream, body: &str) {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    timeout(WATCH, stream.write_all(head.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, stream.write_all(body.as_bytes()))
        .await
        .unwrap()
        .unwrap();
}

fn platform_headers(head: &str) {
    let head = head.to_ascii_lowercase();
    assert!(head.contains(&format!("authorization: bearer {KEY}")));
    assert!(head.contains("accept: application/json"));
    assert!(head.contains("accept-encoding: identity"));
    assert!(head.contains("content-type: application/json"));
    assert!(head.contains("x-daytona-source: sdk-rust"));
    assert!(!head.contains("x-daytona-region"));
    assert!(!head.contains("idempotency"));
}

#[tokio::test]
async fn ready_default_and_custom_preserve_inputs_and_hash() {
    for custom in [false, true] {
        let (listener, origin, _, client) = fixture().await;
        let server = tokio::spawn(async move {
            let (stream, head, body) = request(&listener).await;
            assert!(head.starts_with("POST /prefix/build-contexts HTTP/1.1\r\n"));
            platform_headers(&head);
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let mut expected = serde_json::json!({"dockerfile": if custom { "  雪/Dockerfile\n" } else { "Dockerfile" }, "bytes": 3, "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"});
            if custom {
                expected["region_id"] = "us-west".into();
            }
            assert_eq!(body, expected);
            respond(
                stream,
                r#"{"id":"context","region_id":"server-region","state":"ready","parts":[]}"#,
            )
            .await;
            let (stream, head, body) = request(&listener).await;
            assert!(head.starts_with("POST /prefix/images HTTP/1.1\r\n"));
            platform_headers(&head);
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let mut expected =
                serde_json::json!({"context_upload_id":"context","region_id":"server-region"});
            if custom {
                expected["name"] = " name 雪 ".into();
                expected["cpu_arch"] = "arm64".into();
            }
            assert_eq!(body, expected);
            respond(stream, r#"{"id":"image-id"}"#).await;
            no_more(&listener).await;
        });
        let options = if custom {
            ImageContextBuildOptions {
                dockerfile: "  雪/Dockerfile\n",
                image: ImageBuildOptions {
                    name: Some(" name 雪 "),
                    region: Some("us-west"),
                    cpu_arch: Some(ImagePullArchitecture::Arm64),
                    ..Default::default()
                },
            }
        } else {
            ImageContextBuildOptions::default()
        };
        assert_eq!(
            format!("{options:?}"),
            "ImageContextBuildOptions([REDACTED])"
        );
        let result = timeout(
            WATCH,
            client.request_image_build_from_archive(Bytes::from_static(b"abc"), &origin, options),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result.expose_image_id(), "image-id");
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn upload_slices_complete_and_expiry() {
    let (listener, origin, _, client) = fixture().await;
    let destination = origin.clone();
    let server = tokio::spawn(async move {
        let (stream, head, _) = request(&listener).await;
        assert!(head.starts_with("POST /prefix/build-contexts "));
        let declaration = serde_json::json!({"id":"ctx /雪","region_id":"returned-region","state":"uploading","parts":[{"part_number":1,"bytes":1,"url":format!("{destination}/p%2Fone?sig=one%2Ftwo")},{"part_number":2,"bytes":2,"url":format!("{destination}/p2?sig=two")}]});
        respond(stream, &declaration.to_string()).await;
        for (path, expected) in [
            ("/p%2Fone?sig=one%2Ftwo", &b"a"[..]),
            ("/p2?sig=two", &b"bc"[..]),
        ] {
            let (stream, head, body) = request(&listener).await;
            assert!(head.starts_with(&format!("PUT {path} HTTP/1.1\r\n")));
            let lower = head.to_ascii_lowercase();
            for forbidden in ["authorization:", "cookie:", "x-daytona-", KEY] {
                assert!(!lower.contains(forbidden));
            }
            assert_eq!(body, expected);
            respond(stream, "").await;
        }
        let (stream, head, body) = request(&listener).await;
        assert!(head
            .starts_with("POST /prefix/build-contexts/ctx%20%2F%E9%9B%AA/complete HTTP/1.1\r\n"));
        platform_headers(&head);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"region_id":"returned-region"})
        );
        respond(
            stream,
            r#"{"id":"ctx /雪","region_id":"returned-region","state":"ready","parts":[]}"#,
        )
        .await;
        let (stream, head, body) = request(&listener).await;
        assert!(head.starts_with("POST /prefix/images "));
        platform_headers(&head);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"context_upload_id":"ctx /雪","region_id":"returned-region","idle_expiry_seconds":-1,"cpu_arch":"amd64"})
        );
        respond(stream, r#"{"id":"image"}"#).await;
        no_more(&listener).await;
    });
    let archive = Bytes::from_static(b"abc");
    let retained = archive.clone();
    let part = archive.slice(1..3);
    assert_eq!(part.as_ptr(), unsafe_free_pointer_offset(&retained, 1));
    let options = ImageContextBuildOptions {
        dockerfile: "Dockerfile",
        image: ImageBuildOptions {
            idle_expiry_seconds: Some(-1),
            cpu_arch: Some(ImagePullArchitecture::Amd64),
            ..Default::default()
        },
    };
    assert_eq!(
        timeout(
            WATCH,
            client.request_image_build_from_archive(archive, &origin, options)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_image_id(),
        "image"
    );
    assert_eq!(&retained[..], b"abc");
    timeout(WATCH, server).await.unwrap().unwrap();
}

fn unsafe_free_pointer_offset(bytes: &Bytes, offset: usize) -> *const u8 {
    bytes[offset..].as_ptr()
}

#[tokio::test]
async fn preflight_order_is_no_io_and_errors_are_redacted() {
    let (listener, origin, base, client) = fixture().await;
    let long_name = "name-secret-\"\\".repeat(8_000);
    let invalid_archive = Bytes::new();
    let cases = [
        (
            ImageContextBuildOptions {
                dockerfile: " ",
                image: ImageBuildOptions {
                    name: Some(" \u{1c}"),
                    region: Some(" bad"),
                    idle_expiry_seconds: Some(0),
                    ..Default::default()
                },
            },
            invalid_archive.clone(),
            "not an origin",
            Error::InvalidConfig,
        ),
        (
            ImageContextBuildOptions {
                dockerfile: " ",
                image: ImageBuildOptions {
                    name: Some("ok"),
                    region: Some(" bad"),
                    idle_expiry_seconds: Some(0),
                    ..Default::default()
                },
            },
            invalid_archive.clone(),
            "not an origin",
            Error::InvalidRegion,
        ),
        (
            ImageContextBuildOptions {
                dockerfile: " ",
                image: ImageBuildOptions {
                    name: Some("ok"),
                    idle_expiry_seconds: Some(0),
                    ..Default::default()
                },
            },
            invalid_archive.clone(),
            "not an origin",
            Error::InvalidConfig,
        ),
        (
            ImageContextBuildOptions {
                dockerfile: " ",
                image: ImageBuildOptions {
                    name: Some("ok"),
                    idle_expiry_seconds: Some(1),
                    ..Default::default()
                },
            },
            invalid_archive.clone(),
            "not an origin",
            Error::InvalidConfig,
        ),
        (
            ImageContextBuildOptions {
                dockerfile: " \u{2003}\n",
                image: ImageBuildOptions::default(),
            },
            invalid_archive.clone(),
            "not an origin",
            Error::InvalidConfig,
        ),
        (
            ImageContextBuildOptions::default(),
            invalid_archive.clone(),
            "not an origin",
            Error::InvalidConfig,
        ),
        (
            ImageContextBuildOptions::default(),
            Bytes::from_static(b"x"),
            "not an origin",
            Error::InvalidConfig,
        ),
        (
            ImageContextBuildOptions {
                dockerfile: "Dockerfile",
                image: ImageBuildOptions {
                    name: Some(&long_name),
                    ..Default::default()
                },
            },
            Bytes::from_static(b"x"),
            &origin,
            Error::ResponseTooLarge,
        ),
    ];
    for (options, archive, trusted, expected) in cases {
        let error = timeout(
            WATCH,
            client.request_image_build_from_archive(archive, trusted, options),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, expected);
        for rendered in [format!("{error:?}"), format!("{error}")] {
            for secret in [
                KEY,
                base.as_str(),
                origin.as_str(),
                "name-secret",
                "Dockerfile",
            ] {
                assert!(!rendered.contains(secret));
            }
        }
    }
    for expiry in [-2, 0, 9_007_199_254_740_992, i64::MAX] {
        let options = ImageContextBuildOptions {
            image: ImageBuildOptions {
                idle_expiry_seconds: Some(expiry),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            client
                .request_image_build_from_archive(Bytes::from_static(b"x"), &origin, options)
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    let large = Bytes::from(vec![0x61; 16_777_217]);
    assert_eq!(
        client
            .request_image_build_from_archive(large, &origin, ImageContextBuildOptions::default())
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    // Origin validation precedes both bounded serialization checks.
    assert_eq!(
        client
            .request_image_build_from_archive(
                Bytes::from_static(b"x"),
                "not an origin",
                ImageContextBuildOptions {
                    image: ImageBuildOptions {
                        name: Some(&long_name),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    let huge_dockerfile = "\"雪\\".repeat(14_000);
    assert_eq!(
        client
            .request_image_build_from_archive(
                Bytes::from_static(b"x"),
                &origin,
                ImageContextBuildOptions {
                    dockerfile: &huge_dockerfile,
                    ..Default::default()
                }
            )
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    assert_eq!(
        client
            .request_image_build_from_archive_with_budget(
                Bytes::from_static(b"x"),
                &origin,
                ImageContextBuildOptions::default(),
                Duration::ZERO
            )
            .await
            .unwrap_err(),
        Error::WaitTimeout
    );
    no_more(&listener).await;
}

#[tokio::test]
async fn archive_maximum_is_inclusive() {
    let (listener, origin, _, client) = fixture().await;
    let server = tokio::spawn(async move {
        let (stream, _, body) = request(&listener).await;
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["bytes"], 16_777_216);
        respond(
            stream,
            r#"{"id":"context","region_id":"r","state":"ready","parts":[]}"#,
        )
        .await;
        let (stream, _, _) = request(&listener).await;
        respond(stream, r#"{"id":"image"}"#).await;
        no_more(&listener).await;
    });
    let archive = Bytes::from(vec![0x61; 16_777_216]);
    assert_eq!(
        timeout(
            WATCH,
            client.request_image_build_from_archive(
                archive,
                &origin,
                ImageContextBuildOptions::default()
            )
        )
        .await
        .unwrap()
        .unwrap()
        .expose_image_id(),
        "image"
    );
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn declaration_serialized_size_boundary_includes_escaped_multibyte_text() {
    let seed = "雪\"\\";
    let baseline = serde_json::to_vec(
        &serde_json::json!({"dockerfile": seed, "bytes": 1, "sha256": "0".repeat(64)}),
    )
    .unwrap()
    .len();
    let dockerfile = format!("{seed}{}", "x".repeat(65_536 - baseline));
    let over = format!("{dockerfile}x");
    let (listener, origin, _, client) = fixture().await;
    assert_eq!(
        client
            .request_image_build_from_archive(
                Bytes::from_static(b"a"),
                &origin,
                ImageContextBuildOptions {
                    dockerfile: &over,
                    ..Default::default()
                }
            )
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    no_more(&listener).await;
    let server = tokio::spawn(async move {
        let (stream, _, body) = request(&listener).await;
        assert_eq!(body.len(), 65_536);
        respond(
            stream,
            r#"{"id":"context","region_id":"r","state":"ready","parts":[]}"#,
        )
        .await;
        let (stream, _, _) = request(&listener).await;
        respond(stream, r#"{"id":"image"}"#).await;
        no_more(&listener).await;
    });
    assert_eq!(
        timeout(
            WATCH,
            client.request_image_build_from_archive(
                Bytes::from_static(b"a"),
                &origin,
                ImageContextBuildOptions {
                    dockerfile: &dockerfile,
                    ..Default::default()
                }
            )
        )
        .await
        .unwrap()
        .unwrap()
        .expose_image_id(),
        "image"
    );
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn invariant_image_size_boundary_uses_placeholder_region() {
    let seed = "雪\"\\";
    // Image preflight uses minimal placeholders; the selected region is declaration-only.
    let baseline = serde_json::to_vec(
        &serde_json::json!({"context_upload_id":"x", "region_id":"x", "name":seed}),
    )
    .unwrap()
    .len();
    let name = format!("{seed}{}", "x".repeat(65_536 - baseline));
    let over = format!("{name}x");
    let (listener, origin, _, client) = fixture().await;
    assert_eq!(
        client
            .request_image_build_from_archive(
                Bytes::from_static(b"a"),
                &origin,
                ImageContextBuildOptions {
                    image: ImageBuildOptions {
                        name: Some(&over),
                        region: Some("us-west"),
                        ..Default::default()
                    },
                    ..Default::default()
                }
            )
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    no_more(&listener).await;
    let server = tokio::spawn(async move {
        let (stream, _, body) = request(&listener).await;
        let declaration: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            declaration["region_id"].as_str().unwrap(),
            "r".repeat(10_000)
        );
        respond(
            stream,
            r#"{"id":"x","region_id":"x","state":"ready","parts":[]}"#,
        )
        .await;
        let (stream, _, body) = request(&listener).await;
        assert_eq!(body.len(), 65_536);
        respond(stream, r#"{"id":"image"}"#).await;
        no_more(&listener).await;
    });
    let selected_region = "r".repeat(10_000);
    let options = ImageContextBuildOptions {
        image: ImageBuildOptions {
            name: Some(&name),
            region: Some(&selected_region),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        timeout(
            WATCH,
            client.request_image_build_from_archive(Bytes::from_static(b"a"), &origin, options)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_image_id(),
        "image"
    );
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn competing_invalid_inputs_stop_at_the_first_preflight_stage() {
    use std::sync::{Arc, Mutex};
    let (listener, origin, _, client) = fixture().await;
    let huge = "x".repeat(66_000);
    let stages = [
        "name",
        "region",
        "expiry",
        "pair",
        "dockerfile",
        "size",
        "origin",
        "declaration",
        "image",
    ];
    let cases = [
        (
            ImageContextBuildOptions {
                dockerfile: " ",
                image: ImageBuildOptions {
                    name: Some("n"),
                    idle_expiry_seconds: Some(1),
                    ..Default::default()
                },
            },
            Bytes::new(),
            "invalid",
            4,
        ),
        (
            ImageContextBuildOptions {
                dockerfile: " ",
                ..Default::default()
            },
            Bytes::new(),
            "invalid",
            5,
        ),
        (
            ImageContextBuildOptions::default(),
            Bytes::new(),
            "invalid",
            6,
        ),
        (
            ImageContextBuildOptions::default(),
            Bytes::from_static(b"x"),
            "invalid",
            7,
        ),
        (
            ImageContextBuildOptions {
                dockerfile: &huge,
                image: ImageBuildOptions {
                    name: Some(&huge),
                    ..Default::default()
                },
            },
            Bytes::from_static(b"x"),
            origin.as_str(),
            8,
        ),
        (
            ImageContextBuildOptions {
                image: ImageBuildOptions {
                    name: Some(&huge),
                    ..Default::default()
                },
                ..Default::default()
            },
            Bytes::from_static(b"x"),
            origin.as_str(),
            9,
        ),
    ];
    for (options, archive, trusted, count) in cases {
        let trace = Arc::new(Mutex::new(Vec::new()));
        let error = timeout(
            WATCH,
            client.request_image_build_from_archive_with_controls(
                archive,
                trusted,
                options,
                WATCH,
                Duration::from_secs(1),
                Some(trace.clone()),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(
            error,
            if count >= 8 {
                Error::ResponseTooLarge
            } else {
                Error::InvalidConfig
            }
        );
        assert_eq!(*trace.lock().unwrap(), stages[..count]);
    }
    no_more(&listener).await;
}

#[tokio::test(start_paused = true)]
async fn synchronous_expiry_at_equality_stops_before_next_stage() {
    use std::sync::{Arc, Mutex};
    let (listener, origin, _, client) = fixture().await;
    for (expired, expected) in [
        ("name", vec!["name"]),
        (
            "dockerfile",
            vec!["name", "region", "expiry", "pair", "dockerfile"],
        ),
        (
            "hash",
            vec![
                "name",
                "region",
                "expiry",
                "pair",
                "dockerfile",
                "size",
                "origin",
                "declaration",
                "image",
                "hash",
            ],
        ),
    ] {
        let trace = Arc::new(Mutex::new(Vec::new()));
        let error = client
            .request_image_build_from_archive_expiring_after(
                Bytes::from_static(b"abc"),
                &origin,
                ImageContextBuildOptions::default(),
                expired,
                trace.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(error, Error::WaitTimeout);
        assert_eq!(*trace.lock().unwrap(), expected);
    }
    no_more(&listener).await;
}

#[tokio::test]
async fn shortened_platform_request_timeout_stops_without_next_phase() {
    let (listener, origin, base, _) = fixture().await;
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base),
        },
        Duration::from_millis(100),
        65_536,
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, head, _) = request(&listener).await;
        assert!(head.starts_with("POST /prefix/build-contexts HTTP/1.1\r\n"));
        let mut byte = [0; 1];
        match timeout(WATCH, stream.read(&mut byte)).await.unwrap() {
            Ok(0) | Err(_) => (),
            Ok(_) => panic!("unexpected request data"),
        }
        no_more(&listener).await;
    });
    let error = timeout(
        WATCH,
        client.request_image_build_from_archive(
            Bytes::from_static(b"abc"),
            &origin,
            ImageContextBuildOptions::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::Timeout);
    timeout(WATCH, server).await.unwrap().unwrap();
}
