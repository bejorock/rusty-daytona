use super::*;
use crate::{
    DaytonaClient, DaytonaConfig, LinuxSandboxCreateOptions, LinuxSandboxResources,
    SandboxCreateAccepted, SandboxCreateVolumeMount, SandboxState,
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

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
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
        assert!(data.len() <= 100_000);
    }
    assert_eq!(data.len() - split, len);
    (head, data[split..].to_vec())
}

async fn exchange(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
    key: &str,
) -> (Result<SandboxCreateAccepted, Error>, String, Vec<u8>) {
    exchange_wire(image, options, key, None).await
}

async fn exchange_wire(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
    key: &str,
    wire: Option<Vec<u8>>,
) -> (Result<SandboxCreateAccepted, Error>, String, Vec<u8>) {
    let (listener, base) = listener().await;
    let client = client(&base);
    let (send, receive) = oneshot::channel();
    let (done, wait) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        let body =
            br#"{"id":"accepted","name":"visible","status":"running","token":"response-secret"}"#;
        let head = format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        if let Some(wire) = wire {
            stream.write_all(&wire).await.unwrap();
        } else {
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        }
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

#[test]
fn borrowed_validation_and_protocol_serialization() {
    let empty: [SandboxCreatePort; 0] = [];
    assert_eq!(create_ports(None).unwrap(), None);
    assert_eq!(create_ports(Some(&empty)).unwrap(), Some(empty.as_slice()));
    let ports = [
        SandboxCreatePort::tcp(1),
        SandboxCreatePort {
            port: 65_535,
            proto: SandboxCreatePortProtocol::Udp,
        },
        SandboxCreatePort::tcp(1),
    ];
    let result = create_ports(Some(&ports)).unwrap().unwrap();
    assert!(std::ptr::eq(result.as_ptr(), ports.as_ptr()));
    assert_eq!(result, ports);
    assert_eq!(
        serde_json::to_value(result).unwrap(),
        json!([
            {"port":1,"proto":"tcp"},
            {"port":65535,"proto":"udp"},
            {"port":1,"proto":"tcp"}
        ])
    );
    assert_eq!(
        create_ports(Some(&[SandboxCreatePort::tcp(0)])).unwrap_err(),
        Error::InvalidConfig
    );
}

#[tokio::test]
async fn all_options_one_request_ports_order_and_headers() {
    let name = " \u{2003}雪 name\t";
    let labels = BTreeMap::from([
        ("name".to_owned(), name.to_owned()),
        ("team".to_owned(), "label-secret".to_owned()),
    ]);
    let original_labels = labels.clone();
    let env = BTreeMap::from([("A".to_owned(), "env-secret".to_owned())]);
    let original_env = env.clone();
    let ports = [
        SandboxCreatePort::tcp(1),
        SandboxCreatePort {
            port: 65_535,
            proto: SandboxCreatePortProtocol::Tcp,
        },
        SandboxCreatePort {
            port: 8080,
            proto: SandboxCreatePortProtocol::Udp,
        },
        SandboxCreatePort::tcp(1),
    ];
    let volumes = [SandboxCreateVolumeMount {
        volume_id: "volume-secret",
        mount_path: "/data",
        subpath: Some("folder"),
        read_only: Some(true),
    }];
    let options = LinuxSandboxCreateOptions {
        name: Some(name),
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
    let debug = format!("{options:?}");
    for secret in [
        name,
        "label-secret",
        "env-secret",
        "volume-secret",
        "8080",
        "1.5",
    ] {
        assert!(!debug.contains(secret));
    }
    assert_eq!(debug, format!("{:?}", LinuxSandboxCreateOptions::default()));
    let (result, head, body) =
        exchange(Some(" \u{1c}image:test\u{1f} "), options, "key with spaces").await;
    let accepted = result.unwrap();
    assert_eq!(accepted.id, "accepted");
    assert_eq!(accepted.name.as_deref(), Some("visible"));
    assert_eq!(accepted.state, SandboxState::Started);
    assert!(!format!("{accepted:?}").contains("response-secret"));
    assert!(head.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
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
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(serde_json::to_vec(&value).unwrap().len(), body.len());
    assert_eq!(
        value,
        json!({
            "wait_seconds":0, "image":"image:test", "name":name, "labels":labels, "env":env,
            "cpu":0.25, "cores_max":1.5, "memory_mib":1280, "memory_max_mib":2048,
            "disk_mib":512, "disk_max_mib":3072,
            "ports":[{"port":1,"proto":"tcp"},{"port":65535,"proto":"tcp"},{"port":8080,"proto":"udp"},{"port":1,"proto":"tcp"}],
            "volumes":[{"volume":"volume-secret","mount_path":"/data","subpath":"folder","read_only":true}]
        })
    );
    assert_eq!(labels, original_labels);
    assert_eq!(env, original_env);
}

#[tokio::test]
async fn omitted_empty_and_single_port_public_wire() {
    let empty = [];
    let single = [SandboxCreatePort::tcp(65535)];
    for (ports, expected) in [
        (None, None),
        (Some(empty.as_slice()), Some(json!([]))),
        (
            Some(single.as_slice()),
            Some(json!([{"port":65535,"proto":"tcp"}])),
        ),
    ] {
        let options = LinuxSandboxCreateOptions {
            ports,
            ..Default::default()
        };
        let (result, _, body) = exchange(None, options, "key").await;
        assert!(result.is_ok());
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value.get("ports"), expected.as_ref());
        assert_eq!(value["wait_seconds"], 0);
        assert!(value.get("image").is_none());
    }
}

#[tokio::test]
async fn zero_port_rejected_before_later_invalid_options_without_traffic() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let ports = [
        SandboxCreatePort::tcp(1),
        SandboxCreatePort {
            port: 0,
            proto: SandboxCreatePortProtocol::Udp,
        },
    ];
    let volumes = [SandboxCreateVolumeMount {
        volume_id: "",
        mount_path: "bad-volume-secret",
        subpath: None,
        read_only: None,
    }];
    let labels = BTreeMap::from([("".to_owned(), "label-secret".to_owned())]);
    let options = LinuxSandboxCreateOptions {
        ports: Some(&ports),
        volumes: Some(&volumes),
        labels: Some(&labels),
        ..Default::default()
    };
    let error = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_options(None, options, " bad-key-secret "),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    let text = format!("{error:?} {error}");
    for secret in [
        API_KEY,
        "bad-volume-secret",
        "label-secret",
        "bad-key-secret",
    ] {
        assert!(!text.contains(secret));
    }
    no_pending(&listener).await;
}

#[tokio::test]
async fn port_request_obeys_key_cap_and_status_first() {
    let ports = [SandboxCreatePort::tcp(1)];
    let prefix = "雪\"";
    let base_len = serde_json::to_vec(
        &json!({"wait_seconds":0,"image":prefix,"ports":[{"port":1,"proto":"tcp"}]}),
    )
    .unwrap()
    .len();
    let image = format!("{prefix}{}", "x".repeat(65_536 - base_len));
    let options = LinuxSandboxCreateOptions {
        ports: Some(&ports),
        ..Default::default()
    };
    let (result, _, body) = exchange(Some(&image), options.clone(), "valid key").await;
    assert!(result.is_ok());
    assert_eq!(body.len(), 65_536);
    let (listener, base) = listener().await;
    let client = client(&base);
    let over = format!("{image}x");
    let err = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_options(Some(&over), options.clone(), " bad "),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err, Error::InvalidIdempotencyKey);
    let err = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_options(Some(&over), options.clone(), "valid"),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err, Error::InvalidConfig);
    no_pending(&listener).await;
    let wire = b"HTTP/1.1 409 Conflict\r\nContent-Type: application/json, text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (result, _, _) = exchange_wire(None, options, "valid", Some(wire)).await;
    assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 409 });
}
