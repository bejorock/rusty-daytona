use super::*;
use crate::{DaytonaClient, DaytonaConfig};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
const TOKEN: &str = "bearer-sentinel";
const PLATFORM: &str = "platform-sentinel";
const RESPONSE: &str = "response-sentinel";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: TOKEN.into(),
        expires_at: "expiry".into(),
    }
}

async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|s| s == b"\r\n\r\n") {
            let head = std::str::from_utf8(&data[..i]).unwrap();
            let len = header(head, "content-length").map_or(0, |v| v.parse().unwrap());
            if data.len() >= i + 4 + len {
                assert_eq!(data.len(), i + 4 + len);
                return (head.to_owned(), data[i + 4..].to_vec());
            }
        }
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}

fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

fn assert_private(error: &Error, endpoint: &str) {
    for rendered in [format!("{error:?}"), error.to_string()] {
        for secret in [TOKEN, PLATFORM, RESPONSE, endpoint] {
            assert!(!rendered.contains(secret));
        }
    }
}

async fn prepare_via_platform(
    endpoint: &str,
    token: &str,
) -> (
    PreparedToolbox,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let (platform, platform_url) = listener().await;
    let (done, completed) = tokio::sync::oneshot::channel();
    let endpoint = endpoint.to_owned();
    let token = token.to_owned();
    let task = tokio::spawn(async move {
        let (mut first, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        let (head, _) = request(&mut first).await;
        assert_eq!(
            head.lines().next().unwrap(),
            "GET /prefix/sandboxes/id HTTP/1.1"
        );
        let detail = serde_json::json!({"id":"id","name":"name","status":"future","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint});
        first
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                detail.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        let (mut second, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut second).await;
        assert_eq!(
            head.lines().next().unwrap(),
            "POST /prefix/sandboxes/id/access-token HTTP/1.1"
        );
        assert_eq!(
            header(&head, "authorization"),
            Some("Bearer platform-sentinel")
        );
        assert_eq!(body, br#"{"operations":["toolbox:exec"],"ports":[]}"#);
        let grant = serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-02-28T12:34:56+01:00","operations":["toolbox:exec"],"ports":[]});
        second
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                grant.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        timeout(WATCH, completed).await.unwrap().unwrap();
        quiet(&platform).await;
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(PLATFORM.into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let result = client.prepare_toolbox("id").await.unwrap();
    (result, done, task)
}

#[tokio::test]
async fn wire_prepared_isolation_and_waits() {
    let (first, first_url) = listener().await;
    let (second, second_url) = listener().await;
    let (a, platform_a_done, platform_a) =
        prepare_via_platform(&first_url, "bearer-a-sentinel").await;
    let (b, platform_b_done, platform_b) =
        prepare_via_platform(&second_url, "bearer-b-sentinel").await;
    let (first_done, first_completed) = tokio::sync::oneshot::channel();
    let (second_done, second_completed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for expected in [
            None,
            Some(0),
            Some(1),
            Some(1),
            Some(1),
            Some(1234),
            Some(30000),
        ] {
            let (mut stream, _) = timeout(WATCH, first.accept()).await.unwrap().unwrap();
            let (head, body) = request(&mut stream).await;
            assert_eq!(
                head.lines().next().unwrap(),
                "POST /prefix/id/volumes/vol_A-1/pull HTTP/1.1"
            );
            assert_eq!(
                header(&head, "authorization"),
                Some("Bearer bearer-a-sentinel")
            );
            assert_eq!(header(&head, "content-type"), Some("application/json"));
            assert_eq!(header(&head, "accept"), Some("application/json"));
            assert_eq!(header(&head, "accept-encoding"), Some("identity"));
            assert_eq!(header(&head, "x-daytona-source"), Some("sdk-rust"));
            assert_eq!(
                header(&head, "x-daytona-sdk-version"),
                Some(env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(
                header(&head, "user-agent"),
                Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
            );
            assert!(!head.contains(PLATFORM));
            assert!(!head.contains("bearer-b-sentinel"));
            let mut expected_body = serde_json::json!({"requestId":"caller_1"});
            if let Some(wait) = expected {
                expected_body["waitMs"] = wait.into();
            }
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                expected_body
            );
            stream
                .write_all(&reply(
                    202,
                    "Content-Type: application/json\r\n",
                    br#"{"requestId":"different","status":"pulled","manifestId":"m"}"#,
                ))
                .await
                .unwrap();
        }
        timeout(WATCH, first_completed).await.unwrap().unwrap();
        quiet(&first).await;
    });
    let server2 = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, second.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut stream).await;
        assert_eq!(
            head.lines().next().unwrap(),
            "POST /prefix/id/volumes/v/pull HTTP/1.1"
        );
        assert_eq!(
            header(&head, "authorization"),
            Some("Bearer bearer-b-sentinel")
        );
        assert!(!head.contains(PLATFORM));
        assert!(!head.contains("bearer-a-sentinel"));
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            serde_json::json!({"requestId":"r"})
        );
        stream
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"requestId":"r","status":"pending"}"#,
            ))
            .await
            .unwrap();
        timeout(WATCH, second_completed).await.unwrap().unwrap();
        quiet(&second).await;
    });
    for wait in [
        None,
        Some(Duration::ZERO),
        Some(Duration::from_nanos(1)),
        Some(Duration::from_micros(999)),
        Some(Duration::from_millis(1)),
        Some(Duration::from_micros(1_234_500)),
        Some(Duration::from_secs(30)),
    ] {
        let result = timeout(WATCH, a.pull_attached_volume("vol_A-1", "caller_1", wait))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.status(), AttachedVolumePullStatus::Pulled);
        assert_eq!(result.expose_request_id(), "different");
        assert_eq!(result.expose_raw_status(), "pulled");
        assert_eq!(result.expose_manifest_id(), Some("m"));
    }
    assert_eq!(
        b.pull_attached_volume("v", "r", None)
            .await
            .unwrap()
            .status(),
        AttachedVolumePullStatus::Pending
    );
    first_done.send(()).unwrap();
    second_done.send(()).unwrap();
    platform_a_done.send(()).unwrap();
    platform_b_done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    timeout(WATCH, server2).await.unwrap().unwrap();
    timeout(WATCH, platform_a).await.unwrap().unwrap();
    timeout(WATCH, platform_b).await.unwrap().unwrap();
}

#[tokio::test]
async fn preflight_and_unrounded_deadline() {
    let (listener, endpoint) = listener().await;
    let toolbox = prepared(endpoint);
    let too_long = Some(Duration::from_secs(30) + Duration::from_nanos(1));
    for (volume, request, wait) in [
        ("", "", too_long),
        ("valid", "", too_long),
        ("valid", "valid", too_long),
        ("a/b", "r", None),
        ("v", "r.x", None),
        ("é", "r", None),
        ("v", "\0", None),
    ] {
        assert!(matches!(
            toolbox.pull_attached_volume(volume, request, wait).await,
            Err(Error::InvalidConfig)
        ));
    }
    let long = "a".repeat(129);
    assert!(matches!(
        toolbox.pull_attached_volume(&long, "r", None).await,
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        toolbox.pull_attached_volume("v", &long, None).await,
        Err(Error::InvalidConfig)
    ));
    assert!(valid_id(&"a".repeat(128)));
    for (input, expected) in [
        (None, Duration::from_secs(35)),
        (Some(Duration::ZERO), Duration::from_secs(5)),
        (
            Some(Duration::from_nanos(1)),
            Duration::from_secs(5) + Duration::from_nanos(1),
        ),
        (
            Some(Duration::from_micros(1_234_500)),
            Duration::from_secs(5) + Duration::from_micros(1_234_500),
        ),
    ] {
        assert_eq!(pull_spec("v", "r", input).unwrap().1, expected);
    }
    quiet(&listener).await;
}

async fn exchange(
    body: Vec<u8>,
    status: u16,
    headers: &'static str,
) -> Result<AttachedVolumePullResult, Error> {
    let (listener, endpoint) = listener().await;
    let task = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream).await;
        stream
            .write_all(&reply(status, headers, &body))
            .await
            .unwrap();
        quiet(&listener).await;
    });
    let result = timeout(
        WATCH,
        prepared(endpoint.clone()).pull_attached_volume("v", "r", None),
    )
    .await
    .unwrap();
    if let Err(error) = &result {
        assert_private(error, &endpoint);
    }
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn projection_and_strict_json() {
    for (raw, status) in [
        ("pulled", AttachedVolumePullStatus::Pulled),
        ("unchanged", AttachedVolumePullStatus::Unchanged),
        ("pending", AttachedVolumePullStatus::Pending),
        ("unknown", AttachedVolumePullStatus::Unknown),
        ("", AttachedVolumePullStatus::Unknown),
        (
            "unknown_default_open_api",
            AttachedVolumePullStatus::Unknown,
        ),
        ("Pulled", AttachedVolumePullStatus::Unknown),
        (RESPONSE, AttachedVolumePullStatus::Unknown),
    ] {
        for manifest in [
            None,
            Some(Value::Null),
            Some(Value::String(String::new())),
            Some(Value::String("manifest-secret-雪".into())),
        ] {
            let mut value = serde_json::json!({"requestId":"id-secret", "status":raw, "manifest_id":"ignored", "extra":{"x":[true,1]}});
            if let Some(m) = &manifest {
                value["manifestId"] = m.clone();
            }
            let result = exchange(
                value.to_string().into_bytes(),
                200,
                "Content-Type: application/json\r\n",
            )
            .await
            .unwrap();
            assert_eq!(result.status(), status);
            assert_eq!(result.expose_request_id(), "id-secret");
            assert_eq!(result.expose_raw_status(), raw);
            assert_eq!(
                result.expose_manifest_id(),
                manifest.as_ref().and_then(Value::as_str)
            );
            assert_eq!(
                format!("{result:?}"),
                "AttachedVolumePullResult([REDACTED])"
            );
        }
    }
    for body in [
        "null",
        "[]",
        "{}",
        r#"{"status":"pending"}"#,
        r#"{"requestId":null,"status":"pending"}"#,
        r#"{"requestId":1,"status":"pending"}"#,
        r#"{"requestId":"id"}"#,
        r#"{"requestId":"id","status":null}"#,
        r#"{"requestId":"id","status":true}"#,
        r#"{"requestId":"response-sentinel","status":"pending","manifestId":1}"#,
        r#"{"request_id":"id","status":"pending"}"#,
        r#"{"requestId":"id","status":"pending","extra":{"x":1,"x":2}}"#,
        r#"{"requestId":"id","status":"pending"} true"#,
    ] {
        assert!(
            matches!(
                exchange(
                    body.as_bytes().to_vec(),
                    200,
                    "Content-Type: application/json\r\n"
                )
                .await,
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
    assert!(matches!(
        exchange(
            b"{\"requestId\":\"id\",\"status\":\"pending\",\"extra\":\"\xff\"}".to_vec(),
            200,
            "Content-Type: application/json\r\n"
        )
        .await,
        Err(Error::InvalidResponse)
    ));
    for headers in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
    ] {
        assert!(matches!(
            exchange(
                br#"{"requestId":"id","status":"pending"}"#.to_vec(),
                200,
                headers
            )
            .await,
            Err(Error::InvalidResponse)
        ));
    }
}

#[tokio::test]
async fn status_first_and_no_redirect_or_retry() {
    for status in [302, 403, 409, 429] {
        let (listener, endpoint) = listener().await;
        let (redirect, redirect_url) = self::listener().await;
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nLocation: {redirect_url}/leak\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
            timeout(WATCH, release_rx).await.unwrap().unwrap();
            quiet(&listener).await;
            quiet(&redirect).await;
        });
        let error = timeout(
            WATCH,
            prepared(endpoint.clone()).pull_attached_volume(
                "id-sentinel",
                "request-sentinel",
                None,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_private(&error, &endpoint);
        for display in [format!("{error:?}"), error.to_string()] {
            assert!(!display.contains("id-sentinel"));
            assert!(!display.contains("request-sentinel"));
        }
        release_tx.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn observed_streamed_cap() {
    for size in [65_536, 65_537] {
        let (listener, endpoint) = listener().await;
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(observed_tx).is_none()));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            let initial = br#"{"requestId":"r","status":"pending"}"#;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n").await.unwrap();
            stream.write_all(initial).await.unwrap();
            timeout(WATCH, release_rx).await.unwrap().unwrap();
            stream
                .write_all(&vec![b' '; size - initial.len()])
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
            quiet(&listener).await;
        });
        let operation = tokio::spawn(async move {
            prepared(endpoint)
                .pull_attached_volume("v", "r", None)
                .await
        });
        timeout(WATCH, observed_rx).await.unwrap().unwrap();
        release_tx.send(()).unwrap();
        let result = timeout(WATCH, operation).await.unwrap().unwrap();
        if size == 65_536 {
            assert_eq!(result.unwrap().status(), AttachedVolumePullStatus::Pending);
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn observed_cancellation_and_short_transport_deadline() {
    for (body_phase, deadline) in [(false, false), (true, false), (false, true), (true, true)] {
        let (listener, endpoint) = listener().await;
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
        if body_phase {
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(chunk_tx).is_none()));
        } else {
            drop(chunk_tx);
        }
        let task = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            if body_phase {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"requestId\":").await.unwrap();
            }
            accepted_tx.send(()).unwrap();
            let mut buf = [0; 8];
            match timeout(WATCH, stream.read(&mut buf)).await.unwrap() {
                Ok(0) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                other => panic!("expected peer closure: {other:?}"),
            }
            quiet(&listener).await;
        });
        let operation = tokio::spawn(async move {
            let toolbox = prepared(endpoint);
            if deadline {
                post_toolbox_json(
                    &toolbox,
                    "/volumes/v/pull",
                    Duration::from_millis(500),
                    br#"{"requestId":"r"}"#.to_vec(),
                    |body| JsonParser::parse(body),
                )
                .await
                .map(|_| ())
            } else {
                toolbox
                    .pull_attached_volume("v", "r", None)
                    .await
                    .map(|_| ())
            }
        });
        timeout(WATCH, accepted_rx).await.unwrap().unwrap();
        if body_phase {
            timeout(WATCH, chunk_rx).await.unwrap().unwrap();
        }
        if deadline {
            assert_eq!(
                timeout(WATCH, operation).await.unwrap().unwrap(),
                Err(Error::Timeout)
            );
        } else {
            operation.abort();
            assert!(timeout(WATCH, operation)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled());
        }
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn maximum_identifier_lengths_are_sent() {
    let (listener, endpoint) = listener().await;
    let id = "a".repeat(128);
    let expected = id.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut stream).await;
        assert_eq!(
            head.lines().next().unwrap(),
            format!("POST /prefix/volumes/{expected}/pull HTTP/1.1")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            serde_json::json!({"requestId":expected})
        );
        stream
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"requestId":"r","status":"pending"}"#,
            ))
            .await
            .unwrap();
        quiet(&listener).await;
    });
    assert_eq!(
        prepared(endpoint)
            .pull_attached_volume(&id, &id, None)
            .await
            .unwrap()
            .status(),
        AttachedVolumePullStatus::Pending
    );
    timeout(WATCH, server).await.unwrap().unwrap();
}
