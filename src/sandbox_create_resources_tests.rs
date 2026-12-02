use super::*;
use crate::{DaytonaClient, DaytonaConfig, LinuxSandboxCreateOptions};
use serde::Serialize;
use serde_json::{json, Value};
use std::{future::poll_fn, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);

#[derive(Serialize)]
struct Flattened {
    marker: bool,
    #[serde(flatten)]
    resources: LinuxSandboxResourceWire,
}

fn object(resources: &LinuxSandboxResources) -> Value {
    serde_json::to_value(Flattened {
        marker: true,
        resources: resources.wire().unwrap(),
    })
    .unwrap()
}

fn one(index: usize, value: f64) -> LinuxSandboxResources {
    let mut r = LinuxSandboxResources::default();
    match index {
        0 => r.cpu = Some(value),
        1 => r.cpu_max = Some(value),
        2 => r.memory = Some(value),
        3 => r.memory_max = Some(value),
        4 => r.disk = Some(value),
        5 => r.disk_max = Some(value),
        _ => unreachable!(),
    }
    r
}

#[test]
fn independent_fields_flatten_and_integer_encoding() {
    let names = [
        "cpu",
        "cores_max",
        "memory_mib",
        "memory_max_mib",
        "disk_mib",
        "disk_max_mib",
    ];
    assert_eq!(
        object(&LinuxSandboxResources::default()),
        json!({"marker":true})
    );
    for (i, name) in names.iter().enumerate() {
        let value = if i == 0 {
            0.25
        } else if i == 1 {
            1.5
        } else {
            1.25
        };
        let wire = object(&one(i, value));
        assert_eq!(wire.as_object().unwrap().len(), 2);
        if i < 2 {
            assert_eq!(wire[*name].as_f64(), Some(value));
        } else {
            assert_eq!(wire[*name].as_i64(), Some(1280));
            let text = serde_json::to_string(&one(i, value).wire().unwrap()).unwrap();
            assert!(text.contains(&format!("\"{name}\":1280")));
            assert!(!text.contains("1280.0"));
            assert!(!text.contains("\"1280\""));
        }
    }
    let r = LinuxSandboxResources {
        cpu: Some(9.25),
        cpu_max: Some(0.5),
        memory: Some(2.0),
        memory_max: Some(1.0),
        disk: Some(3.0),
        disk_max: Some(0.5),
    };
    let v = object(&r);
    assert_eq!(v["cpu"], 9.25);
    assert_eq!(v["cores_max"], 0.5);
    assert_eq!(v["memory_mib"], 2048);
    assert_eq!(v["memory_max_mib"], 1024);
    assert_eq!(v["disk_mib"], 3072);
    assert_eq!(v["disk_max_mib"], 512);
}

#[test]
fn resource_boundaries_and_redaction() {
    let tiny = f64::from_bits(1);
    assert!(one(0, tiny).wire().is_ok());
    assert!(one(0, f64::MAX).wire().is_ok());
    for v in [0.5, 1.0, 1.5, 1024.0] {
        assert!(one(1, v).wire().is_ok());
    }
    for v in [tiny, 0.25, 0.75, f64::MAX] {
        assert!(matches!(one(1, v).wire(), Err(Error::InvalidConfig)));
    }
    for i in 0..6 {
        for v in [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(one(i, v).wire(), Err(Error::InvalidConfig)));
        }
    }
    for i in 2..6 {
        for (v, expected) in [
            (1.0 / 1024.0, 1),
            (f64::from(i32::MAX) / 1024.0, i64::from(i32::MAX)),
        ] {
            let value = object(&one(i, v));
            let name = [
                "",
                "",
                "memory_mib",
                "memory_max_mib",
                "disk_mib",
                "disk_max_mib",
            ][i];
            assert_eq!(value[name].as_i64(), Some(expected));
        }
        for v in [
            tiny,
            0.5 / 1024.0,
            (1.0 + f64::EPSILON) / 1024.0,
            (1.0 - f64::EPSILON) / 1024.0,
            2147483648.0 / 1024.0,
            f64::MAX,
        ] {
            assert!(
                matches!(one(i, v).wire(), Err(Error::InvalidConfig)),
                "field {i} value {v}"
            );
        }
    }
    let default = format!("{:?}", LinuxSandboxResources::default());
    let populated = format!("{:?}", one(0, 123456.25));
    assert_eq!(default, populated);
    assert!(!populated.contains("123456"));
    assert!(!populated.contains("Some"));
}

async fn local_client() -> (TcpListener, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", listener.local_addr().unwrap());
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("synthetic-secret".into()),
            api_url: Some(base),
        },
        WATCH,
        100_000,
    )
    .unwrap();
    (listener, client)
}

async fn no_pending(listener: &TcpListener) {
    poll_fn(|cx| match listener.poll_accept(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(other) => panic!("unexpected connection: {other:?}"),
    })
    .await;
}

#[tokio::test]
async fn invalid_resources_never_connect() {
    let (listener, client) = local_client().await;
    for i in 0..6 {
        let mut bad = vec![0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY];
        if i == 1 {
            bad.extend([0.25, f64::MAX]);
        }
        if i >= 2 {
            bad.extend([
                f64::from_bits(1),
                0.5 / 1024.0,
                2147483648.0 / 1024.0,
                f64::MAX,
            ]);
        }
        for value in bad {
            let options = LinuxSandboxCreateOptions {
                resources: one(i, value),
                ..Default::default()
            };
            let err = timeout(
                WATCH,
                client.request_linux_sandbox_create_with_options(None, options, "key"),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert!(matches!(err, Error::InvalidConfig));
            assert!(!format!("{err:?} {err}").contains("synthetic-secret"));
            no_pending(&listener).await;
        }
    }
}

#[tokio::test]
async fn actual_request_has_exact_integer_tokens_and_inverted_values() {
    let (listener, client) = local_client().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let mut data = Vec::new();
        let mut buf = [0; 4096];
        let (split, length) = loop {
            let n = timeout(WATCH, stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            assert!(data.len() < 100_000);
            if let Some(pos) = data.windows(4).position(|x| x == b"\r\n\r\n") {
                let split = pos + 4;
                let headers = std::str::from_utf8(&data[..split]).unwrap();
                assert!(headers.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                break (split, length);
            }
        };
        while data.len() - split < length {
            let n = timeout(WATCH, stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
        }
        let body = std::str::from_utf8(&data[split..]).unwrap();
        let parsed: Value = serde_json::from_str(body).unwrap();
        for (name, val) in [
            ("memory_mib", 2147483647),
            ("memory_max_mib", 1),
            ("disk_mib", 2048),
            ("disk_max_mib", 512),
        ] {
            assert_eq!(parsed[name].as_i64(), Some(val));
            assert!(body.contains(&format!("\"{name}\":{val}")));
            assert!(!body.contains(&format!("\"{name}\":{val}.0")));
        }
        assert_eq!(parsed["cpu"], 2.25);
        assert_eq!(parsed["cores_max"], 0.5);
        stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"ok\"}").await.unwrap();
        listener
    });
    let options = LinuxSandboxCreateOptions {
        resources: LinuxSandboxResources {
            cpu: Some(2.25),
            cpu_max: Some(0.5),
            memory: Some(f64::from(i32::MAX) / 1024.0),
            memory_max: Some(1.0 / 1024.0),
            disk: Some(2.0),
            disk_max: Some(0.5),
        },
        ..Default::default()
    };
    let accepted = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_options(None, options, "key"),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(accepted.id, "ok");
    let listener = timeout(WATCH, server).await.unwrap().unwrap();
    no_pending(&listener).await;
}

#[tokio::test]
async fn public_independent_resource_boundaries_and_omissions() {
    let names = [
        "cpu",
        "cores_max",
        "memory_mib",
        "memory_max_mib",
        "disk_mib",
        "disk_max_mib",
    ];
    let mut cases = vec![(0, f64::from_bits(1), None), (1, 0.5, None)];
    for i in 2..6 {
        cases.push((i, 1.0 / 1024.0, Some(1_i64)));
        cases.push((i, f64::from(i32::MAX) / 1024.0, Some(i64::from(i32::MAX))));
    }
    for (index, value, integer) in cases {
        let (listener, client) = local_client().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let mut data = Vec::new();
            let mut buf = [0; 4096];
            let (split, len) = loop {
                let n = timeout(WATCH, stream.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0);
                data.extend_from_slice(&buf[..n]);
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let split = pos + 4;
                    let head = std::str::from_utf8(&data[..split]).unwrap();
                    let len = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap();
                    break (split, len);
                }
            };
            while data.len() - split < len {
                let n = timeout(WATCH, stream.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0);
                data.extend_from_slice(&buf[..n]);
            }
            let text = std::str::from_utf8(&data[split..split + len]).unwrap();
            let body: Value = serde_json::from_str(text).unwrap();
            assert_eq!(body.as_object().unwrap().len(), 2);
            assert_eq!(body["wait_seconds"], 0);
            if let Some(n) = integer {
                assert_eq!(body[names[index]].as_i64(), Some(n));
                let token = format!("\"{}\":{}", names[index], n);
                let after = text.split_once(&token).unwrap().1;
                assert!(after.starts_with(',') || after.starts_with('}'));
            } else {
                assert_eq!(body[names[index]].as_f64(), Some(value));
            }
            stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"ok\"}").await.unwrap();
            listener
        });
        let options = LinuxSandboxCreateOptions {
            resources: one(index, value),
            ..Default::default()
        };
        timeout(
            WATCH,
            client.request_linux_sandbox_create_with_options(None, options, "key"),
        )
        .await
        .unwrap()
        .unwrap();
        no_pending(&timeout(WATCH, server).await.unwrap().unwrap()).await;
    }
    let (listener, client) = local_client().await;
    for index in 2..6 {
        for value in [(1.0 + f64::EPSILON) / 1024.0, (1.0 - f64::EPSILON) / 1024.0] {
            let options = LinuxSandboxCreateOptions {
                resources: one(index, value),
                ..Default::default()
            };
            assert!(matches!(
                timeout(
                    WATCH,
                    client.request_linux_sandbox_create_with_options(None, options, "key")
                )
                .await
                .unwrap(),
                Err(Error::InvalidConfig)
            ));
            no_pending(&listener).await;
        }
    }
}
