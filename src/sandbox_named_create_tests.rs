use super::*;
use crate::{DaytonaConfig, SandboxState};
use std::{future::poll_fn, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const API_KEY: &str = "synthetic-api-secret";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, base)
}
fn client(base: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(API_KEY.into()),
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
        Poll::Ready(other) => panic!("unexpected connection: {other:?}"),
    })
    .await;
}
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        assert!(data.len() <= 100_000);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(data[..split].to_vec()).unwrap();
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    while data.len() - split < len {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
    }
    assert_eq!(data.len() - split, len);
    (head, data[split..].to_vec())
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}
fn json(body: &[u8]) -> Vec<u8> {
    response(202, "Content-Type: application/json\r\n", body)
}
async fn exchange(
    source: NamedSandboxCreateSource<'_>,
    name: &str,
    labels: Option<&BTreeMap<String, String>>,
    key: &str,
    wire: Vec<u8>,
) -> (Result<SandboxCreateAccepted, Error>, String, Vec<u8>) {
    let (listener, base) = listener().await;
    let client = client(&base);
    let (send, receive) = oneshot::channel();
    let (done, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = request(&mut stream).await;
        stream.write_all(&wire).await.unwrap();
        send.send(request).unwrap();
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_pending(&listener).await;
    });
    let result = timeout(
        WATCH,
        client.request_named_sandbox_create(source, name, labels, key),
    )
    .await
    .unwrap();
    let (head, body) = timeout(WATCH, receive).await.unwrap().unwrap();
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    (result, head, body)
}
fn safe(error: &Error, secrets: &[&str]) {
    let text = format!("{error:?} {error}");
    for secret in secrets {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn all_sources_wire_and_projection() {
    let name = " \u{2003}雪 name\t";
    let mut labels = BTreeMap::new();
    labels.insert("name".into(), name.into());
    labels.insert("Name".into(), "".into());
    labels.insert(" ".into(), "🌻".into());
    let original = labels.clone();
    let empty = BTreeMap::new();
    for (source, labels, path, field, value) in [
        (
            NamedSandboxCreateSource::DefaultImage,
            None,
            "/prefix/sandboxes",
            None,
            "",
        ),
        (
            NamedSandboxCreateSource::Image("\u{1c} image 雪 \u{1f}"),
            Some(&empty),
            "/prefix/sandboxes",
            Some("image"),
            "image 雪",
        ),
        (
            NamedSandboxCreateSource::Snapshot(" \t snap 雪 \u{2003}"),
            Some(&labels),
            "/prefix/sandboxes/from-snapshot",
            Some("snapshot"),
            "snap 雪",
        ),
    ] {
        let (result, head, body) = exchange(source, name, labels, "key with spaces", json(br#"{"id":"id","name":"visible","status":"running","access_token":"token-secret","extra":"extra-secret"}"#)).await;
        let result = result.unwrap();
        assert_eq!(result.id, "id");
        assert_eq!(result.name.as_deref(), Some("visible"));
        assert_eq!(result.state, SandboxState::Started);
        assert!(!format!("{result:?}").contains("token-secret"));
        assert!(!format!("{result:?}").contains("extra-secret"));
        assert!(format!("{result:?}").contains("visible"));
        assert!(head.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
        let lower = head.to_ascii_lowercase();
        for line in [
            format!("authorization: bearer {API_KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "idempotency-key: key with spaces".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.lines().any(|actual| actual == line));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(serde_json::to_vec(&parsed).unwrap().len(), body.len());
        assert_eq!(parsed["name"], name);
        assert_eq!(parsed["wait_seconds"], 0);
        let mut expected = labels.cloned().unwrap_or_default();
        expected.insert("name".into(), name.into());
        assert_eq!(parsed["labels"], serde_json::to_value(expected).unwrap());
        let object = parsed.as_object().unwrap();
        assert_eq!(object.len(), 3 + usize::from(field.is_some()));
        if let Some(field) = field {
            assert_eq!(parsed[field], value);
        }
    }
    assert_eq!(labels, original);
    for source in [
        NamedSandboxCreateSource::Image("source-secret"),
        NamedSandboxCreateSource::Snapshot("source-secret"),
    ] {
        assert!(!format!("{source:?}").contains("source-secret"));
    }
}

#[tokio::test]
async fn validation_order_and_redaction() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let mut labels = BTreeMap::new();
    labels.insert("".into(), "label-secret".into());
    labels.insert("name".into(), "conflict-secret".into());
    let cases = [
        (
            NamedSandboxCreateSource::Image("\u{1c}\u{2003}"),
            "\u{1f}",
            Error::InvalidCreateSource,
        ),
        (
            NamedSandboxCreateSource::Snapshot("\u{1e}\t"),
            "\u{1f}",
            Error::InvalidCreateSource,
        ),
        (
            NamedSandboxCreateSource::DefaultImage,
            "\u{1f}\u{2003}",
            Error::InvalidSandboxName,
        ),
        (
            NamedSandboxCreateSource::DefaultImage,
            "name-secret",
            Error::InvalidLabelKey,
        ),
    ];
    for (source, name, expected) in cases {
        let error = client
            .request_named_sandbox_create(source, name, Some(&labels), " key-secret ")
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        safe(
            &error,
            &[
                "name-secret",
                "label-secret",
                "conflict-secret",
                "key-secret",
                API_KEY,
            ],
        );
    }
    labels.remove("");
    let error = client
        .request_named_sandbox_create(
            NamedSandboxCreateSource::DefaultImage,
            " conflict-secret ",
            Some(&labels),
            " key-secret ",
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    safe(&error, &["conflict-secret", "key-secret"]);
    for key in ["", " key-secret", "key-secret ", "key\nsecret", "key-é"] {
        let error = client
            .request_named_sandbox_create(
                NamedSandboxCreateSource::DefaultImage,
                "name-secret",
                None,
                key,
            )
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidIdempotencyKey);
        safe(&error, &["name-secret", "key-secret", API_KEY]);
    }
    let huge = "x".repeat(65_536);
    assert_eq!(
        client
            .request_named_sandbox_create(
                NamedSandboxCreateSource::Image(&huge),
                "name",
                None,
                " bad "
            )
            .await
            .unwrap_err(),
        Error::InvalidIdempotencyKey
    );
    assert_eq!(
        client
            .request_named_sandbox_create(
                NamedSandboxCreateSource::Image(&huge),
                "name",
                None,
                "valid"
            )
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    no_pending(&listener).await;
}

#[tokio::test]
async fn exact_serialized_cap_and_long_key() {
    // Escaped quotes and a multibyte character are included in both cases.
    let prefix = "雪\"";
    let base = serde_json::to_vec(&Body {
        name: "n",
        labels: BTreeMap::from([("name", "n")]),
        wait_seconds: 0,
        image: Some(prefix),
        snapshot: None,
    })
    .unwrap()
    .len();
    let image = format!("{prefix}{}", "x".repeat(65_536 - base));
    let key = "k".repeat(300);
    let (result, _, body) = exchange(
        NamedSandboxCreateSource::Image(&image),
        "n",
        None,
        &key,
        json(br#"{"id":"ok"}"#),
    )
    .await;
    assert!(result.is_ok());
    assert_eq!(body.len(), 65_536);
    let (listener, base) = listener().await;
    let client = client(&base);
    let over = format!("{image}x");
    assert_eq!(
        client
            .request_named_sandbox_create(NamedSandboxCreateSource::Image(&over), "n", None, &key)
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        client
            .request_named_sandbox_create(
                NamedSandboxCreateSource::Image(&over),
                "n",
                None,
                " bad "
            )
            .await
            .unwrap_err(),
        Error::InvalidIdempotencyKey
    );
    no_pending(&listener).await;
}

#[tokio::test]
async fn response_status_headers_and_projection() {
    for (wire, expected) in [
        (
            response(
                302,
                "Location: /redirect\r\nContent-Type: a, b\r\n",
                b"secret",
            ),
            Error::HttpStatus { status: 302 },
        ),
        (
            response(409, "Content-Encoding: gzip\r\n", b"malformed secret"),
            Error::HttpStatus { status: 409 },
        ),
        (
            response(
                202,
                "Content-Type: application/json, text/plain\r\n",
                br#"{"id":"id"}"#,
            ),
            Error::InvalidResponse,
        ),
        (
            response(
                202,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                br#"{"id":"id"}"#,
            ),
            Error::InvalidResponse,
        ),
        (json(b"not json"), Error::InvalidResponse),
        (json(br#"{"id":"."}"#), Error::InvalidResponse),
        (json(br#"{"name":"missing"}"#), Error::InvalidResponse),
    ] {
        let (result, _, _) = exchange(
            NamedSandboxCreateSource::DefaultImage,
            "name-secret",
            None,
            "key-secret",
            wire,
        )
        .await;
        let error = result.unwrap_err();
        assert_eq!(error, expected);
        safe(
            &error,
            &["name-secret", "key-secret", API_KEY, "malformed secret"],
        );
    }
    for body in [
        br#"{"id":"ok","name":7,"status":"future-state"}"#.as_slice(),
        br#"{"id":"ok"}"#.as_slice(),
    ] {
        let (result, _, _) = exchange(
            NamedSandboxCreateSource::DefaultImage,
            "n",
            None,
            "key",
            json(body),
        )
        .await;
        let result = result.unwrap();
        assert_eq!(result.state, SandboxState::Unknown);
        assert_eq!(result.name, None);
    }
}
