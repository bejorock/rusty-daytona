use super::*;
use crate::{
    DaytonaClient, DaytonaConfig, LinuxSandboxCreateOptions, LinuxSandboxResources,
    SandboxCreatePort, SandboxState,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, future::poll_fn, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const API_KEY: &str = "synthetic-volume-api-secret";
const KEY: &str = "synthetic volume key";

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
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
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
        assert!(bytes.len() <= 100_000);
    }
    assert_eq!(bytes.len() - split, len);
    (head, bytes[split..].to_vec())
}

fn response(status: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

async fn exchange(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
    key: &str,
    wire: Vec<u8>,
) -> (Result<crate::SandboxCreateAccepted, Error>, String, Vec<u8>) {
    let (listener, base) = listener().await;
    let client = client(&base);
    let (send, recv) = oneshot::channel();
    let (done, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let req = read_request(&mut stream).await;
        stream.write_all(&wire).await.unwrap();
        send.send(req).unwrap();
        timeout(WATCH, wait).await.unwrap().unwrap();
        no_pending(&listener).await;
    });
    let result = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_options(image, options, key),
    )
    .await
    .unwrap();
    let (head, body) = timeout(WATCH, recv).await.unwrap().unwrap();
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    (result, head, body)
}

async fn rejected(image: Option<&str>, options: LinuxSandboxCreateOptions<'_>, key: &str) -> Error {
    let (listener, base) = listener().await;
    let client = client(&base);
    let error = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_options(image, options, key),
    )
    .await
    .unwrap()
    .unwrap_err();
    no_pending(&listener).await;
    error
}

fn mount<'a>(id: &'a str, path: &'a str) -> SandboxCreateVolumeMount<'a> {
    SandboxCreateVolumeMount {
        volume_id: id,
        mount_path: path,
        subpath: None,
        read_only: None,
    }
}

#[tokio::test]
async fn joint_request_projects_volumes_and_all_options() {
    let name = "  名前 \t";
    let labels = BTreeMap::from([("team".to_owned(), "赤".to_owned())]);
    let env = BTreeMap::from([("SECRET".to_owned(), "synthetic-env".to_owned())]);
    let ports = [SandboxCreatePort::tcp(8080)];
    let mounts = [
        SandboxCreateVolumeMount {
            volume_id: " \u{2003}vol-雪 \t",
            mount_path: "  /data/雪 \u{1c}",
            subpath: None,
            read_only: None,
        },
        SandboxCreateVolumeMount {
            volume_id: "two",
            mount_path: "relative",
            subpath: Some(""),
            read_only: Some(false),
        },
        SandboxCreateVolumeMount {
            volume_id: "three",
            mount_path: "/data",
            subpath: Some(" \t"),
            read_only: Some(true),
        },
        SandboxCreateVolumeMount {
            volume_id: "four",
            mount_path: "/other",
            subpath: Some("../x"),
            read_only: Some(false),
        },
        mount("two", "relative"),
    ];
    let options = LinuxSandboxCreateOptions {
        name: Some(name),
        labels: Some(&labels),
        env: Some(&env),
        resources: LinuxSandboxResources {
            cpu: Some(1.5),
            memory: Some(2.0),
            ..Default::default()
        },
        ports: Some(&ports),
        volumes: Some(&mounts),
    };
    let (result, head, body) = exchange(Some(" \u{1c}image-雪\t"), options, KEY, response(202, br#"{"id":"sandbox-id","name":"server-name","status":"running","token":"hidden-token"}"#)).await;
    let accepted = result.unwrap();
    assert_eq!(accepted.id, "sandbox-id");
    assert_eq!(accepted.name.as_deref(), Some("server-name"));
    assert_eq!(accepted.state, SandboxState::Started);
    assert!(!format!("{accepted:?}").contains("hidden-token"));
    let lower = head.to_ascii_lowercase();
    assert_eq!(
        head.lines().next().unwrap(),
        "POST /prefix/sandboxes HTTP/1.1"
    );
    for header in [
        format!("authorization: bearer {API_KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        format!("idempotency-key: {KEY}"),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(
            lower
                .lines()
                .any(|line| line == header.to_ascii_lowercase()),
            "missing {header}"
        );
    }
    let actual: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        actual,
        json!({"wait_seconds":0, "image":"image-雪", "name":name, "labels":{"name":name,"team":"赤"}, "env":{"SECRET":"synthetic-env"}, "cpu":1.5, "memory_mib":2048, "ports":[{"port":8080,"proto":"tcp"}], "volumes":[
            {"volume":" \u{2003}vol-雪 \t", "mount_path":"  /data/雪 \u{1c}"},
            {"volume":"two", "mount_path":"relative"},
            {"volume":"three", "mount_path":"/data", "subpath":" \t", "read_only":true},
            {"volume":"four", "mount_path":"/other", "subpath":"../x"},
            {"volume":"two", "mount_path":"relative"}
        ]})
    );
    assert_eq!(
        labels,
        BTreeMap::from([("team".to_owned(), "赤".to_owned())])
    );
}

#[tokio::test]
async fn absent_and_empty_volumes_are_distinct_and_debug_is_fully_redacted() {
    for (volumes, expected) in [(None, None), (Some(&[][..]), Some(json!([])))] {
        let (result, _, body) = exchange(
            None,
            LinuxSandboxCreateOptions {
                volumes,
                ..Default::default()
            },
            KEY,
            response(202, br#"{"id":"ok"}"#),
        )
        .await;
        result.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value.get("volumes"), expected.as_ref());
    }
    let first = SandboxCreateVolumeMount {
        volume_id: "sentinel-id",
        mount_path: "sentinel-path",
        subpath: Some("sentinel-subpath"),
        read_only: Some(true),
    };
    let second = mount("different-id", "different-path");
    assert_eq!(format!("{first:?}"), format!("{:?}", first.clone()));
    assert_eq!(format!("{first:?}"), format!("{second:?}"));
    let debug = format!("{first:?}");
    for secret in [
        "sentinel-id",
        "sentinel-path",
        "sentinel-subpath",
        "true",
        "Some",
        "None",
    ] {
        assert!(!debug.contains(secret));
    }
}

#[tokio::test]
async fn invalid_volumes_and_preflight_precedence_are_local_and_redacted() {
    let bads = ["", " \u{2003}\t", "\u{1c}\u{1d}\u{1e}\u{1f}"];
    for bad in bads {
        for bad_id in [true, false] {
            for later in [false, true] {
                let invalid = if bad_id {
                    mount(bad, "sentinel-path")
                } else {
                    mount("sentinel-id", bad)
                };
                let mut mounts = vec![invalid];
                if later {
                    mounts.insert(0, mount("good", "/good"));
                }
                let error = rejected(
                    None,
                    LinuxSandboxCreateOptions {
                        volumes: Some(&mounts),
                        ..Default::default()
                    },
                    KEY,
                )
                .await;
                assert_eq!(error, Error::InvalidConfig);
                let text = format!("{error:?} {error}");
                for secret in ["sentinel-id", "sentinel-path", KEY, API_KEY] {
                    assert!(!text.contains(secret));
                }
            }
        }
    }
    let invalid = [mount(" \u{1f}", "/secret")];
    let labels = BTreeMap::from([
        ("".to_owned(), "bad".to_owned()),
        ("name".to_owned(), "conflict".to_owned()),
    ]);
    let huge = "x".repeat(70_000);
    let env = BTreeMap::from([("big".to_owned(), huge)]);
    let options = LinuxSandboxCreateOptions {
        name: Some("valid"),
        labels: Some(&labels),
        env: Some(&env),
        volumes: Some(&invalid),
        ..Default::default()
    };
    assert_eq!(
        rejected(Some(" \u{1c}"), options.clone(), " bad").await,
        Error::InvalidCreateSource
    );
    assert_eq!(
        rejected(
            None,
            LinuxSandboxCreateOptions {
                name: Some("\u{2003}"),
                ..options.clone()
            },
            " bad"
        )
        .await,
        Error::InvalidConfig
    );
    // Isolate blank-name validation: all other options and the key are valid.
    assert_eq!(
        rejected(
            None,
            LinuxSandboxCreateOptions {
                name: Some("\u{2003}"),
                ..Default::default()
            },
            KEY
        )
        .await,
        Error::InvalidConfig
    );
    assert_eq!(
        rejected(None, options.clone(), " bad").await,
        Error::InvalidConfig
    );
    let bad_resources = LinuxSandboxCreateOptions {
        resources: LinuxSandboxResources {
            cpu: Some(0.0),
            ..Default::default()
        },
        ..options.clone()
    };
    assert_eq!(
        rejected(None, bad_resources, " bad").await,
        Error::InvalidConfig
    );
    let bad_ports = [SandboxCreatePort::tcp(0)];
    assert_eq!(
        rejected(
            None,
            LinuxSandboxCreateOptions {
                ports: Some(&bad_ports),
                ..options
            },
            " bad"
        )
        .await,
        Error::InvalidConfig
    );
}

#[tokio::test]
async fn suspicious_paths_are_forwarded_and_status_is_authoritative() {
    let mounts = [
        mount("one", "/"),
        SandboxCreateVolumeMount {
            volume_id: "two",
            mount_path: "/etc/../x",
            subpath: Some("../outside"),
            read_only: Some(true),
        },
        mount("three", "relative/.."),
    ];
    let (result, _, body) = exchange(
        None,
        LinuxSandboxCreateOptions {
            volumes: Some(&mounts),
            ..Default::default()
        },
        KEY,
        response(400, b"not json"),
    )
    .await;
    assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 400 });
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        value["volumes"],
        json!([{"volume":"one","mount_path":"/"},{"volume":"two","mount_path":"/etc/../x","subpath":"../outside","read_only":true},{"volume":"three","mount_path":"relative/.."}])
    );
}

#[tokio::test]
async fn compact_body_cap_counts_escaped_utf8_volume_values() {
    let special = "雪\"\\\n";
    let base = format!("{special}{}\0", "x".repeat(64_000));
    let volume = [mount(&base, "/target")];
    let (_, _, body) = exchange(
        None,
        LinuxSandboxCreateOptions {
            volumes: Some(&volume),
            ..Default::default()
        },
        KEY,
        response(202, br#"{"id":"ok"}"#),
    )
    .await;
    assert!(body.len() < 65_536);
    let pad = 65_536 - body.len();
    let exact = format!("{base}{}", "x".repeat(pad));
    let volume = [mount(&exact, "/target")];
    let (result, _, body) = exchange(
        None,
        LinuxSandboxCreateOptions {
            volumes: Some(&volume),
            ..Default::default()
        },
        KEY,
        response(202, br#"{"id":"ok"}"#),
    )
    .await;
    result.unwrap();
    assert_eq!(body.len(), 65_536);
    let over = format!("{exact}x");
    let volume = [mount(&over, "/target")];
    let options = LinuxSandboxCreateOptions {
        volumes: Some(&volume),
        ..Default::default()
    };
    assert_eq!(
        rejected(None, options.clone(), " bad").await,
        Error::InvalidIdempotencyKey
    );
    assert_eq!(rejected(None, options, KEY).await, Error::InvalidConfig);
}

#[tokio::test]
async fn invalid_key_and_bad_success_are_not_followed_up() {
    let mounts = [mount("vol", "/path")];
    for key in ["", " leading", "trailing ", "control\n", "雪"] {
        assert_eq!(
            rejected(
                None,
                LinuxSandboxCreateOptions {
                    volumes: Some(&mounts),
                    ..Default::default()
                },
                key
            )
            .await,
            Error::InvalidIdempotencyKey
        );
    }
    let (result, _, _) = exchange(
        None,
        LinuxSandboxCreateOptions {
            volumes: Some(&mounts),
            ..Default::default()
        },
        KEY,
        response(202, br#"{"id":".."}"#),
    )
    .await;
    assert_eq!(result.unwrap_err(), Error::InvalidResponse);
}

#[tokio::test]
async fn status_precedes_stalled_diagnostic_and_ambiguous_headers() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let (observed, wait_observed) = oneshot::channel();
    let (release, wait_release) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let _request = read_request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 400 Test\r\nContent-Type: text/plain, application/json\r\nContent-Encoding: gzip\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
        observed.send(()).unwrap();
        timeout(WATCH, wait_release).await.unwrap().unwrap();
        no_pending(&listener).await;
    });
    let mounts = [mount("volume", "/path")];
    let future = client.request_linux_sandbox_create_with_options(
        None,
        LinuxSandboxCreateOptions {
            volumes: Some(&mounts),
            ..Default::default()
        },
        KEY,
    );
    let run = async {
        let ((), result) = tokio::join!(
            async { timeout(WATCH, wait_observed).await.unwrap().unwrap() },
            future
        );
        result
    };
    assert_eq!(
        timeout(WATCH, run).await.unwrap().unwrap_err(),
        Error::HttpStatus { status: 400 }
    );
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn isolated_invalid_volume_precedes_invalid_key_and_empty_label_is_rejected() {
    let invalid = [mount(" \u{1f}", "/data")];
    assert_eq!(
        rejected(
            None,
            LinuxSandboxCreateOptions {
                volumes: Some(&invalid),
                ..Default::default()
            },
            " bad "
        )
        .await,
        Error::InvalidConfig
    );
    let labels = BTreeMap::from([("".to_owned(), "value".to_owned())]);
    assert_eq!(
        rejected(
            None,
            LinuxSandboxCreateOptions {
                labels: Some(&labels),
                ..Default::default()
            },
            KEY
        )
        .await,
        Error::InvalidConfig
    );
}
