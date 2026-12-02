use super::*;
use crate::{
    CreateSandboxRequest, DaytonaClient, DaytonaConfig, Error, LinuxSandboxCreateOptions,
    LinuxSandboxResources, SandboxCreatePort, SandboxCreateSource, SandboxCreateVolumeMount,
    SandboxState,
};
use serde_json::{json, Value};
use std::{future::poll_fn, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const MOCK_AUTH: &str = "synthetic-platform-token";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, base)
}

fn client(base: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(MOCK_AUTH.into()),
            api_url: Some(base.into()),
        },
        WATCH,
        100_000,
    )
    .unwrap()
}

async fn no_pending(listener: &TcpListener) {
    poll_fn(|cx| match listener.poll_accept(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(other) => panic!("unexpected follow-up connection: {other:?}"),
    })
    .await;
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
        assert!(bytes.len() <= 100_000);
        if let Some(pos) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8(bytes[..split].to_vec()).unwrap();
    let len: usize = headers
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
        assert!(bytes.len() <= 100_000);
    }
    assert_eq!(bytes.len() - split, len);
    (headers, bytes[split..].to_vec())
}

fn response(status: u16, body: &[u8]) -> Vec<u8> {
    let mut result = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    result.extend_from_slice(body);
    result
}

async fn exchange(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
    key: &str,
    wire: Vec<u8>,
) -> (Result<crate::SandboxCreateAccepted, Error>, String, Vec<u8>) {
    let (listener, base) = listener().await;
    let client = client(&base);
    let (send, receive) = oneshot::channel();
    let (done, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        stream.write_all(&wire).await.unwrap();
        send.send(request).unwrap();
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_pending(&listener).await;
    });
    let result = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_options(image, options, key),
    )
    .await
    .unwrap();
    let (head, body) = timeout(WATCH, receive).await.unwrap().unwrap();
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    (result, head, body)
}

fn ok() -> Vec<u8> {
    response(
        202,
        br#"{"id":"created","name":"visible","status":"running","token":"discard-me"}"#,
    )
}

fn relevant_headers(head: &str) -> BTreeMap<String, String> {
    head.lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            let name = name.to_ascii_lowercase();
            [
                "authorization",
                "accept",
                "accept-encoding",
                "content-type",
                "idempotency-key",
                "x-daytona-source",
                "x-daytona-sdk-version",
                "user-agent",
            ]
            .contains(&name.as_str())
            .then(|| (name, value.trim().to_owned()))
        })
        .collect()
}

fn assert_safe(error: &Error, secrets: &[&str]) {
    let output = format!("{error:?} {error}");
    for secret in secrets {
        assert!(!output.contains(secret), "error leaked a sentinel");
    }
}

#[tokio::test]
async fn default_and_empty_environment_match_legacy_default() {
    let empty = BTreeMap::new();
    assert!(create_env(None).is_none());
    assert!(create_env(Some(&empty)).is_none());
    let (result, new_head, none) =
        exchange(None, LinuxSandboxCreateOptions::default(), "key", ok()).await;
    assert!(result.is_ok());
    let (result, _, empty_body) = exchange(
        None,
        LinuxSandboxCreateOptions {
            env: Some(&empty),
            ..Default::default()
        },
        "key",
        ok(),
    )
    .await;
    assert!(result.is_ok());
    assert_eq!(
        serde_json::from_slice::<Value>(&none).unwrap(),
        json!({"wait_seconds":0})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&none).unwrap(),
        serde_json::from_slice::<Value>(&empty_body).unwrap()
    );

    let (listener, base) = listener().await;
    let sdk = client(&base);
    let (send, recv) = oneshot::channel();
    let (done, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        stream.write_all(&ok()).await.unwrap();
        send.send(request).unwrap();
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_pending(&listener).await;
    });
    timeout(
        WATCH,
        sdk.request_sandbox_create(CreateSandboxRequest {
            source: SandboxCreateSource::DefaultImage,
            idempotency_key: "key".into(),
        }),
    )
    .await
    .unwrap()
    .unwrap();
    let (head, legacy) = timeout(WATCH, recv).await.unwrap().unwrap();
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    assert!(head.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
    assert_eq!(relevant_headers(&head), relevant_headers(&new_head));
    assert_eq!(
        serde_json::from_slice::<Value>(&legacy).unwrap(),
        serde_json::from_slice::<Value>(&none).unwrap()
    );
}

#[tokio::test]
async fn registered_image_raw_environment_is_unchanged_and_not_interpolated() {
    let env = BTreeMap::from([
        ("".into(), "".into()),
        ("A=B".into(), "line\n\0\r\t".into()),
        (" 雪 ".into(), "☃ ${HOME} ".into()),
        ("DAYTONA_RESERVED".into(), "value".into()),
    ]);
    let before = env.clone();
    assert!(std::ptr::eq(create_env(Some(&env)).unwrap(), &env));
    let (result, head, body) = exchange(
        Some("\u{1c} img_example \u{2003}"),
        LinuxSandboxCreateOptions {
            env: Some(&env),
            ..Default::default()
        },
        "key with spaces",
        ok(),
    )
    .await;
    assert_eq!(result.unwrap().state, SandboxState::Started);
    assert!(head.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
    let actual: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        actual,
        json!({"image":"img_example", "wait_seconds":0, "env":env})
    );
    assert_eq!(body.len(), serde_json::to_vec(&actual).unwrap().len());
    assert!(body.windows(2).any(|w| w == b"\\n"));
    assert!(body.windows(6).any(|w| w == b"\\u0000"));
    assert_eq!(env, before);
}

#[tokio::test]
async fn combined_request_has_exact_environment_and_other_options() {
    let env = BTreeMap::from([("A".into(), "${HOME}\n雪".into())]);
    let labels = BTreeMap::from([("other".into(), "label".into())]);
    let ports = [SandboxCreatePort::tcp(8080)];
    let volumes = [SandboxCreateVolumeMount {
        volume_id: "vol",
        mount_path: "/data",
        subpath: Some("folder"),
        read_only: Some(true),
    }];
    let options = LinuxSandboxCreateOptions {
        name: Some(" user "),
        labels: Some(&labels),
        env: Some(&env),
        resources: LinuxSandboxResources {
            cpu: Some(0.25),
            cpu_max: Some(1.5),
            memory: Some(1.25),
            memory_max: Some(2.0),
            disk: Some(0.5),
            disk_max: Some(3.0),
        },
        ports: Some(&ports),
        volumes: Some(&volumes),
    };
    let (result, head, body) =
        exchange(Some(" image:test "), options, "key with spaces", ok()).await;
    let result = result.unwrap();
    assert_eq!(result.id, "created");
    assert_eq!(result.name.as_deref(), Some("visible"));
    assert_eq!(result.state, SandboxState::Started);
    assert!(!format!("{result:?}").contains("discard-me"));
    assert!(head.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
    let lower = head.to_ascii_lowercase();
    for expected in [
        format!("authorization: bearer {MOCK_AUTH}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        "idempotency-key: key with spaces".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.lines().any(|line| line == expected));
    }
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({
            "image":"image:test", "name":" user ", "labels":{"name":" user ","other":"label"},
            "env":{"A":"${HOME}\n雪"}, "wait_seconds":0,
            "cpu":0.25, "cores_max":1.5, "memory_mib":1280, "memory_max_mib":2048,
            "disk_mib":512, "disk_max_mib":3072,
            "ports":[{"port":8080,"proto":"tcp"}],
            "volumes":[{"volume":"vol","mount_path":"/data","subpath":"folder","read_only":true}]
        })
    );
    let text = std::str::from_utf8(&body).unwrap();
    for (name, value) in [
        ("memory_mib", 1280),
        ("memory_max_mib", 2048),
        ("disk_mib", 512),
        ("disk_max_mib", 3072),
    ] {
        let token = format!("\"{name}\":{value}");
        let suffix = text.split_once(&token).unwrap().1;
        assert!(suffix.starts_with(',') || suffix.starts_with('}'));
    }
    assert_eq!(labels, BTreeMap::from([("other".into(), "label".into())]));
    assert_eq!(env, BTreeMap::from([("A".into(), "${HOME}\n雪".into())]));
}

#[tokio::test]
async fn cap_key_precedence_and_redaction() {
    let (listener, base) = listener().await;
    let sdk = client(&base);
    let sentinel = "env-key-sensitive";
    let secret = "env-value-sensitive";
    let mut env = BTreeMap::from([(sentinel.into(), format!("雪\"{secret}"))]);
    let options = LinuxSandboxCreateOptions {
        env: Some(&env),
        name: Some("name-sensitive"),
        ..Default::default()
    };
    let debug = format!("{options:?}");
    for text in [sentinel, secret, "name-sensitive", "Some", "1"] {
        assert!(!debug.contains(text));
    }
    let error = sdk
        .request_linux_sandbox_create_with_options(
            Some("image-sensitive"),
            options,
            " invalid-key ",
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidIdempotencyKey);
    assert_safe(
        &error,
        &[
            sentinel,
            secret,
            "name-sensitive",
            "image-sensitive",
            "invalid-key",
            MOCK_AUTH,
        ],
    );
    for key in ["", " edge", "edge ", "a\nb", "é"] {
        let error = sdk
            .request_linux_sandbox_create_with_options(
                None,
                LinuxSandboxCreateOptions {
                    env: Some(&env),
                    ..Default::default()
                },
                key,
            )
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidIdempotencyKey);
        assert_safe(&error, &[sentinel, secret, MOCK_AUTH]);
    }
    // Measure the actual body semantics, then fill with ASCII bytes; multibyte and
    // escaped data remain present. Object ordering does not affect byte length.
    let base_len = serde_json::to_vec(&json!({"wait_seconds":0,"env":env}))
        .unwrap()
        .len();
    env.get_mut(sentinel)
        .unwrap()
        .push_str(&"x".repeat(65_536 - base_len));
    let (result, _, body) = exchange(
        None,
        LinuxSandboxCreateOptions {
            env: Some(&env),
            ..Default::default()
        },
        "internal space",
        ok(),
    )
    .await;
    assert!(result.is_ok());
    assert_eq!(body.len(), 65_536);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["env"],
        serde_json::to_value(&env).unwrap()
    );
    env.get_mut(sentinel).unwrap().push('x');
    for (key, expected) in [
        ("valid", Error::InvalidConfig),
        (" bad ", Error::InvalidIdempotencyKey),
    ] {
        let error = sdk
            .request_linux_sandbox_create_with_options(
                None,
                LinuxSandboxCreateOptions {
                    env: Some(&env),
                    ..Default::default()
                },
                key,
            )
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        assert_safe(&error, &[sentinel, secret, MOCK_AUTH]);
    }
    no_pending(&listener).await;
}

#[tokio::test]
async fn raw_environment_status_and_decoder_are_inherited() {
    let env = BTreeMap::from([("env-secret".into(), "value-secret\0".into())]);
    for (wire, expected) in [
        (
            response(400, b"not json"),
            Error::HttpStatus { status: 400 },
        ),
        (response(202, br#"{"id":"."}"#), Error::InvalidResponse),
        (response(202, b"not json"), Error::InvalidResponse),
    ] {
        let (result, _, body) = exchange(
            None,
            LinuxSandboxCreateOptions {
                env: Some(&env),
                ..Default::default()
            },
            "key-secret",
            wire,
        )
        .await;
        let error = result.unwrap_err();
        assert_eq!(error, expected);
        assert_safe(
            &error,
            &["env-secret", "value-secret", "key-secret", MOCK_AUTH],
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["env"],
            serde_json::to_value(&env).unwrap()
        );
    }
}

#[tokio::test]
async fn name_and_labels_are_independent_of_environment() {
    let env = BTreeMap::from([("odd=key".into(), "${HOME}".into())]);
    let original = env.clone();
    let empty = BTreeMap::new();
    let ordinary_name_label = BTreeMap::from([("name".into(), "unrelated".into())]);
    for (name, labels, expected) in [
        (None, Some(&empty), json!({"wait_seconds":0,"env":env})),
        (
            None,
            Some(&ordinary_name_label),
            json!({"wait_seconds":0,"env":env,"labels":{"name":"unrelated"}}),
        ),
        (
            Some(" raw "),
            Some(&empty),
            json!({"wait_seconds":0,"env":env,"name":" raw ","labels":{"name":" raw "}}),
        ),
    ] {
        let (result, _, body) = exchange(
            None,
            LinuxSandboxCreateOptions {
                name,
                labels,
                env: Some(&env),
                ..Default::default()
            },
            "key",
            ok(),
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
    }
    assert_eq!(env, original);
    let (listener, base) = listener().await;
    let sdk = client(&base);
    let labels = BTreeMap::from([
        ("".into(), "sensitive-label".into()),
        ("name".into(), "different".into()),
    ]);
    for (image, name, expected) in [
        (
            Some("\u{1c}\u{2003}"),
            Some("\u{1f}"),
            Error::InvalidCreateSource,
        ),
        (None, Some("\u{1f}"), Error::InvalidConfig),
        (None, Some("name-sensitive"), Error::InvalidConfig),
    ] {
        let error = sdk
            .request_linux_sandbox_create_with_options(
                image,
                LinuxSandboxCreateOptions {
                    name,
                    labels: Some(&labels),
                    env: Some(&env),
                    ..Default::default()
                },
                " bad-key ",
            )
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        assert_safe(
            &error,
            &[
                "sensitive-label",
                "name-sensitive",
                "bad-key",
                "odd=key",
                MOCK_AUTH,
            ],
        );
    }
    let labels = BTreeMap::from([("name".into(), "different".into())]);
    let error = sdk
        .request_linux_sandbox_create_with_options(
            None,
            LinuxSandboxCreateOptions {
                name: Some("name-sensitive"),
                labels: Some(&labels),
                env: Some(&env),
                ..Default::default()
            },
            " bad-key ",
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    assert_safe(
        &error,
        &[
            "different",
            "name-sensitive",
            "bad-key",
            "odd=key",
            MOCK_AUTH,
        ],
    );
    no_pending(&listener).await;
}

#[tokio::test]
async fn registered_image_default_options_match_legacy() {
    let (result, new_head, body) = exchange(
        Some(" img "),
        LinuxSandboxCreateOptions::default(),
        "key",
        ok(),
    )
    .await;
    assert!(result.is_ok());
    let (listener, base) = listener().await;
    let sdk = client(&base);
    let (send, recv) = oneshot::channel();
    let (done, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        stream.write_all(&ok()).await.unwrap();
        send.send(request).unwrap();
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_pending(&listener).await;
    });
    timeout(WATCH, sdk.request_sandbox_create_from_image(" img ", "key"))
        .await
        .unwrap()
        .unwrap();
    let (head, legacy) = timeout(WATCH, recv).await.unwrap().unwrap();
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    assert!(head.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
    assert_eq!(relevant_headers(&head), relevant_headers(&new_head));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        serde_json::from_slice::<Value>(&legacy).unwrap()
    );
}

#[tokio::test]
async fn integration_decoder_representatives_and_long_key() {
    for (body, expected_status) in [
        (
            br#"{"id":"ok","status":"future-state"}"#.as_slice(),
            Some("future-state"),
        ),
        (br#"{"id":"ok","status":42}"#.as_slice(), None),
    ] {
        let (result, _, _) = exchange(
            None,
            LinuxSandboxCreateOptions::default(),
            "key",
            response(202, body),
        )
        .await;
        let accepted = result.unwrap();
        assert_eq!(accepted.state, SandboxState::Unknown);
        assert_eq!(accepted.status.as_deref(), expected_status);
    }
    for body in [
        br#"{}"#.as_slice(),
        br#"{"id":" \u001c"}"#.as_slice(),
        br#"{"id":".."}"#.as_slice(),
        br#"{"id":"one","id":"two"}"#.as_slice(),
    ] {
        let (result, _, _) = exchange(
            None,
            LinuxSandboxCreateOptions::default(),
            "secret-key",
            response(202, body),
        )
        .await;
        let err = result.unwrap_err();
        assert_eq!(err, Error::InvalidResponse);
        assert_safe(&err, &["secret-key", MOCK_AUTH]);
    }
    for headers in [
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json, application/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        let wire = format!("HTTP/1.1 202 Accepted\r\n{headers}Content-Length: 11\r\nConnection: close\r\n\r\n{{\"id\":\"ok\"}}").into_bytes();
        let (result, _, _) = exchange(
            None,
            LinuxSandboxCreateOptions::default(),
            "secret-key",
            wire,
        )
        .await;
        let err = result.unwrap_err();
        assert_eq!(err, Error::InvalidResponse);
        assert_safe(&err, &["secret-key", MOCK_AUTH]);
    }
    let key = format!("long-key-{}", "x".repeat(512));
    let labels = BTreeMap::from([("   ".to_owned(), "value".to_owned())]);
    let (result, head, body) = exchange(
        None,
        LinuxSandboxCreateOptions {
            labels: Some(&labels),
            ..Default::default()
        },
        &key,
        ok(),
    )
    .await;
    assert!(result.is_ok());
    assert_eq!(relevant_headers(&head).get("idempotency-key"), Some(&key));
    assert_eq!(head.matches(&key).count(), 1);
    assert!(!String::from_utf8(body.clone()).unwrap().contains(&key));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["labels"]["   "],
        "value"
    );
}

#[tokio::test]
async fn integration_redirect_is_not_followed() {
    let (source, base) = listener().await;
    let (destination, _) = listener().await;
    let location = format!("http://{}/redirected", destination.local_addr().unwrap());
    let sdk = client(&base);
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, source.accept()).await.unwrap().unwrap();
        read_request(&mut stream).await;
        stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        source
    });
    let err = timeout(
        WATCH,
        sdk.request_linux_sandbox_create_with_options(
            None,
            LinuxSandboxCreateOptions::default(),
            "secret-key",
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err, Error::HttpStatus { status: 302 });
    assert_safe(&err, &["secret-key", MOCK_AUTH]);
    let source = timeout(WATCH, server).await.unwrap().unwrap();
    no_pending(&source).await;
    no_pending(&destination).await;
}
