use crate::{
    sandbox_inline_build_test_support::{idle, read_request, reply, server},
    DaytonaClient, DaytonaConfig, Error,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const GOOD: &str =
    r#"{"port":1234,"public":false,"url":"url-secret","created_at":"2024-02-29T23:59:59+01:00"}"#;

async fn run(
    body: &[u8],
    headers: &str,
    cap: usize,
    public: bool,
) -> Result<crate::PreviewEndpoint, Error> {
    let (client, listener) = server().await;
    let client = if cap == 65_536 {
        client
    } else {
        DaytonaClient::build(
            DaytonaConfig {
                api_key: Some("api-secret".into()),
                api_url: Some(format!(
                    "http://{}/inline-build",
                    listener.local_addr().unwrap()
                )),
            },
            Duration::from_secs(5),
            cap,
        )
        .unwrap()
    };
    let (result, ()) = tokio::join!(
        client.expose_preview_port("id-secret", 1234, public),
        async {
            let (_, _, stream) = read_request(&listener).await;
            reply(stream, 200, headers, body).await;
        }
    );
    idle(&listener).await;
    if let Err(err) = &result {
        for s in [format!("{err:?}"), err.to_string()] {
            for secret in ["id-secret", "api-secret", "url-secret"] {
                assert!(!s.contains(secret));
            }
        }
    }
    result
}

#[tokio::test]
async fn preview_expose_wire_both_visibilities_and_boundary_ports() {
    for (port, public) in [(1, false), (65535, true)] {
        let (client, listener) = server().await;
        let body = format!(
            r#"{{"port":{port},"public":{public},"url":"url-secret","created_at":"2024-02-29T23:59:59+01:00","extra":true}}"#
        );
        let (result, ()) = tokio::join!(
            client.expose_preview_port(" a/%?#雪😀\u{1}", port, public),
            async {
                let (headers, bytes, stream) = read_request(&listener).await;
                assert!(headers.starts_with(&format!("PUT /inline-build/sandboxes/%20a%2F%25%3F%23%E9%9B%AA%F0%9F%98%80%01/ports/{port} HTTP/1.1\r\n")));
                let lower = headers.to_ascii_lowercase();
                for expected in [
                    "authorization: bearer sandbox-build-test-token".to_owned(),
                    "accept: application/json".into(),
                    "accept-encoding: identity".into(),
                    "content-type: application/json".into(),
                    "x-daytona-source: sdk-rust".into(),
                    format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
                    format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
                ] {
                    assert!(
                        lower.lines().any(|line| line == expected),
                        "missing {expected}"
                    );
                }
                assert_eq!(bytes, format!(r#"{{"public":{public}}}"#).as_bytes());
                reply(
                    stream,
                    201,
                    "Content-Type: application/json\r\n",
                    body.as_bytes(),
                )
                .await;
            }
        );
        let endpoint = result.unwrap();
        assert_eq!(endpoint.port(), i32::from(port));
        assert_eq!(endpoint.public(), public);
        assert_eq!(endpoint.expose_url(), "url-secret");
        assert_eq!(endpoint.expose_created_at(), "2024-02-29T23:59:59+01:00");
        assert!(!format!("{endpoint:?}").contains("url-secret"));
        idle(&listener).await;
    }
}

#[tokio::test]
async fn preview_expose_preflight_order_and_no_traffic() {
    let (client, listener) = server().await;
    for port in [0, 2280, 2281, 22220] {
        for id in ["", "valid"] {
            assert!(matches!(
                client.expose_preview_port(id, port, false).await,
                Err(Error::InvalidConfig)
            ));
        }
    }
    for id in ["", " \u{1c}\u{1f}\u{85}", ".", ".."] {
        assert!(matches!(
            client.expose_preview_port(id, 1234, false).await,
            Err(Error::InvalidSandboxId)
        ));
    }
    idle(&listener).await;
}

#[tokio::test]
async fn preview_expose_strict_projection_and_json() {
    let headers = "Content-Type: application/json\r\n";
    let valid: serde_json::Value = serde_json::from_str(GOOD).unwrap();
    for field in ["port", "public", "url", "created_at"] {
        for replacement in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!([])),
        ] {
            let mut object = valid.clone();
            if let Some(value) = replacement {
                object[field] = value;
            } else {
                object.as_object_mut().unwrap().remove(field);
            }
            let body = serde_json::to_vec(&object).unwrap();
            assert!(
                matches!(
                    run(&body, headers, 65_536, false).await,
                    Err(Error::InvalidResponse)
                ),
                "{field}: {body:?}"
            );
        }
    }
    for body in [
        "[]",
        "null",
        r#"{"port":-0,"public":false,"url":"x","created_at":"2024-01-01T00:00:00Z"}"#,
        r#"{"port":1235,"public":false,"url":"x","created_at":"2024-01-01T00:00:00Z"}"#,
        r#"{"port":1234,"public":true,"url":"x","created_at":"2024-01-01T00:00:00Z"}"#,
        r#"{"port":1234,"port":1234,"public":false,"url":"x","created_at":"2024-01-01T00:00:00Z"}"#,
        "{",
        "{} {}",
        r#"{"port":1234,"public":false,"url":"x","created_at":"2023-02-29T00:00:00Z"}"#,
        r#"{"port":1234,"public":false,"url":"x","created_at":"2024-01-01T00:00:00"}"#,
        r#"{"port":1234,"public":false,"url":"x","created_at":"nope"}"#,
    ] {
        assert!(
            matches!(
                run(body.as_bytes(), headers, 65_536, false).await,
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
    assert!(matches!(
        run(GOOD.as_bytes(), headers, 65_536, true).await,
        Err(Error::InvalidResponse)
    ));
    let empty_url = GOOD.replace("url-secret", "");
    assert_eq!(
        run(empty_url.as_bytes(), headers, 65_536, false)
            .await
            .unwrap()
            .expose_url(),
        ""
    );
    for bad_headers in [
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: ???\r\n",
    ] {
        assert!(matches!(
            run(GOOD.as_bytes(), bad_headers, 65_536, false).await,
            Err(Error::InvalidResponse)
        ));
    }
    let gzip = [
        0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(matches!(
        run(
            &gzip,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            65_536,
            false
        )
        .await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn preview_expose_inclusive_body_limits() {
    let headers = "Content-Type: application/json\r\n";
    for (size, cap, ok) in [
        (65_536, 65_536, true),
        (65_537, 65_536, false),
        (256, 256, true),
        (257, 256, false),
    ] {
        let body = format!("{}{}", GOOD, " ".repeat(size - GOOD.len()));
        let result = run(body.as_bytes(), headers, cap, false).await;
        if ok {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
}

#[tokio::test]
async fn preview_expose_status_before_stalled_body_and_redirect_no_follow() {
    for status in [404, 302] {
        let (client, listener) = server().await;
        let (sent, received) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (_, _, mut stream) = read_request(&listener).await;
            let head = format!("HTTP/1.1 {status} Test\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nLocation: http://{}/leak\r\nContent-Length: 1000\r\n\r\n", listener.local_addr().unwrap());
            stream.write_all(head.as_bytes()).await.unwrap();
            let _ = sent.send(());
            idle(&listener).await;
        });
        let operation = client.expose_preview_port("id", 1234, false);
        let (result, _) = tokio::join!(timeout(Duration::from_secs(2), operation), received);
        assert!(matches!(result.unwrap(), Err(Error::HttpStatus { status: s }) if s == status));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn preview_expose_drop_closes_observed_inflight() {
    for after_chunk in [false, true] {
        let (mut client, listener) = server().await;
        let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(chunk_tx);
        let (seen, observed) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move {
            let (_, _, mut stream) = read_request(&listener).await;
            if after_chunk {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
            }
            seen.send(()).unwrap();
            let mut b = [0; 1];
            let closed = timeout(Duration::from_secs(5), stream.read(&mut b))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            idle(&listener).await;
        });
        let operation =
            tokio::spawn(async move { client.expose_preview_port("id", 1234, false).await });
        timeout(Duration::from_secs(5), observed)
            .await
            .unwrap()
            .unwrap();
        if after_chunk {
            assert_eq!(
                timeout(Duration::from_secs(5), chunks.recv())
                    .await
                    .unwrap(),
                Some(1)
            );
        }
        operation.abort();
        assert!(operation.await.unwrap_err().is_cancelled());
        server_task.await.unwrap();
    }
}

#[tokio::test]
async fn preview_expose_chunked_actual_stream_limits() {
    for size in [65_536, 65_537] {
        let (client, listener) = server().await;
        let body = format!("{}{}", GOOD, " ".repeat(size - GOOD.len()));
        let (result, ()) = tokio::join!(client.expose_preview_port("id", 1234, false), async {
            let (_, _, mut stream) = read_request(&listener).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            for chunk in body.as_bytes().chunks(8192) {
                let head = format!("{:x}\r\n", chunk.len());
                if stream.write_all(head.as_bytes()).await.is_err()
                    || stream.write_all(chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        });
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        idle(&listener).await;
    }
}

#[tokio::test]
async fn preview_expose_stalled_body_times_out_without_retry() {
    let (_, listener) = server().await;
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("api-secret".into()),
            api_url: Some(format!(
                "http://{}/inline-build",
                listener.local_addr().unwrap()
            )),
        },
        Duration::from_millis(250),
        65_536,
    )
    .unwrap();
    let (result, ()) = tokio::join!(client.expose_preview_port("id", 1234, false), async {
        let (_, _, mut stream) = read_request(&listener).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
        let mut b = [0; 1];
        let closed = timeout(Duration::from_secs(5), stream.read(&mut b))
            .await
            .unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
    });
    assert!(matches!(result, Err(Error::Timeout)));
    idle(&listener).await;
}

#[tokio::test]
async fn preview_expose_independent_clients_keep_base_and_key_isolated() {
    let (_, first) = server().await;
    let (_, second) = server().await;
    let make_client = |listener: &tokio::net::TcpListener, prefix: &str, key: &str| {
        DaytonaClient::build(
            DaytonaConfig {
                api_key: Some(key.into()),
                api_url: Some(format!(
                    "http://{}/{prefix}",
                    listener.local_addr().unwrap()
                )),
            },
            Duration::from_secs(5),
            65_536,
        )
        .unwrap()
    };
    let a = make_client(&first, "first-prefix", "first-synthetic-key");
    let b = make_client(&second, "second-prefix", "second-synthetic-key");
    async fn serve(listener: &tokio::net::TcpListener, prefix: &str, key: &str) {
        let (head, body, stream) = read_request(listener).await;
        assert!(head.starts_with(&format!(
            "PUT /{prefix}/sandboxes/id%2Fisolated/ports/1234 HTTP/1.1\r\n"
        )));
        let auth: Vec<_> = head
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("authorization:"))
            .collect();
        assert_eq!(auth.len(), 1);
        assert_eq!(
            auth[0].to_ascii_lowercase(),
            format!("authorization: bearer {key}")
        );
        assert_eq!(body, br#"{"public":false}"#);
        reply(
            stream,
            200,
            "Content-Type: application/json\r\n",
            GOOD.as_bytes(),
        )
        .await;
    }
    let (ra, rb, (), ()) = tokio::join!(
        a.expose_preview_port("id/isolated", 1234, false),
        b.expose_preview_port("id/isolated", 1234, false),
        serve(&first, "first-prefix", "first-synthetic-key"),
        serve(&second, "second-prefix", "second-synthetic-key"),
    );
    assert!(ra.is_ok());
    assert!(rb.is_ok());
    tokio::join!(idle(&first), idle(&second));
}
