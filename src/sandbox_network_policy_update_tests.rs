use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-bearer-marker";
const ID: &str = "id-marker/a %?#雪";
const TAG: &str = "W/\"etag-marker\"";
const GOOD: &str = r#"{"desired_revision":7,"applied_revision":3,"desired":{"version":2,"block_all":true,"allow_cidrs":["cidr-marker","cidr-marker"],"allow_domains":["domain-marker",""]},"applied":{"version":1,"block_all":false,"allow_cidrs":[],"allow_domains":null},"applied_start_id":"start-marker","status":"pending-marker","error":"error-marker"}"#;

fn client(base: &str, key: &str, duration: Duration) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_url: Some(base.into()),
            api_key: Some(key.into()),
        },
        duration,
        1_000_000,
    )
    .unwrap()
}
async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, url)
}
async fn read_request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    let end = loop {
        let n = timeout(Duration::from_secs(10), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|x| x == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap())
        })
        .unwrap();
    while bytes.len() - end < length {
        let n = timeout(Duration::from_secs(10), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    (head, bytes[end..].to_vec())
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
fn good(status: u16) -> Vec<u8> {
    reply(
        status,
        "Content-Type: application/json\r\nETag: \"response-marker\"\r\n",
        GOOD.as_bytes(),
    )
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}
async fn exchange(
    input: SandboxNetworkPolicyInput,
    response: Vec<u8>,
) -> (Result<SandboxNetworkPolicyInfo, Error>, String, Vec<u8>) {
    let (listener, base) = listen().await;
    let (finished, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let (head, body) = read_request(&mut stream).await;
        let _ = stream.write_all(&response).await;
        wait.await.unwrap();
        no_extra(&listener).await;
        (head, body)
    });
    let result = client(&base, KEY, Duration::from_secs(5))
        .update_sandbox_network_policy(ID, input, TAG)
        .await;
    finished.send(()).unwrap();
    let (head, body) = server.await.unwrap();
    (result, head, body)
}
fn redact(e: &Error) {
    for text in [format!("{e:?}"), format!("{e}")] {
        for secret in [
            KEY,
            ID,
            TAG,
            "domain-marker",
            "cidr-marker",
            "server-marker",
            "response-marker",
            "127.0.0.1",
        ] {
            assert!(!text.contains(secret), "secret appeared in error");
        }
    }
}
fn project(info: &SandboxNetworkPolicyInfo) {
    assert_eq!(info.desired_revision(), 7);
    assert_eq!(info.applied_revision(), Some(3));
    assert_eq!(info.etag(), "\"response-marker\"");
    assert_eq!(info.applied_start_id(), Some("start-marker"));
    assert_eq!(info.status(), Some("pending-marker"));
    assert_eq!(info.error(), Some("error-marker"));
    let desired = info.desired().unwrap();
    assert_eq!(desired.version(), 2);
    assert!(desired.block_all());
    assert_eq!(desired.allow_cidrs(), ["cidr-marker", "cidr-marker"]);
    assert_eq!(desired.allow_domains().unwrap(), ["domain-marker", ""]);
    let applied = info.applied().unwrap();
    assert_eq!(applied.version(), 1);
    assert!(!applied.block_all());
    assert!(applied.allow_cidrs().is_empty());
    assert!(applied.allow_domains().is_none());
}
#[tokio::test]
async fn wire_and_projection() {
    let input = SandboxNetworkPolicyInput {
        block_all: Some(true),
        allow_cidrs: Some(vec!["x\"\n雪".into(), "x\"\n雪".into()]),
        allow_domains: Some(Some(vec!["".into(), "d".into()])),
    };
    for status in [200, 202] {
        let (result, head, body) = exchange(input.clone(), good(status)).await;
        project(&result.unwrap());
        assert!(head.starts_with(
            "PUT /prefix/sandboxes/id-marker%2Fa%20%25%3F%23%E9%9B%AA/network-policy HTTP/1.1\r\n"
        ));
        let lower = head.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
            format!("if-match: {TAG}"),
        ] {
            assert_eq!(
                lower
                    .lines()
                    .filter(|l| *l == header.to_ascii_lowercase())
                    .count(),
                1
            );
        }
        assert_eq!(body, "{\"block_all\":true,\"allow_cidrs\":[\"x\\\"\\n雪\",\"x\\\"\\n雪\"],\"allow_domains\":[\"\",\"d\"]}".as_bytes());
    }
}
#[tokio::test]
async fn distinctions_and_header_rules() {
    let cases = [
        (SandboxNetworkPolicyInput::default(), "{}"),
        (
            SandboxNetworkPolicyInput {
                block_all: Some(false),
                allow_cidrs: Some(vec![]),
                allow_domains: Some(None),
            },
            "{\"block_all\":false,\"allow_cidrs\":[],\"allow_domains\":null}",
        ),
        (
            SandboxNetworkPolicyInput {
                allow_domains: Some(Some(vec![])),
                ..Default::default()
            },
            "{\"allow_domains\":[]}",
        ),
    ];
    for (input, expected) in cases {
        let (result, _, body) = exchange(input, good(202)).await;
        result.unwrap();
        assert_eq!(body, expected.as_bytes());
    }
    for valid in ["*", "opaque", "a b", "\"quoted\"", "W/\"weak\""] {
        let value = if_match_header(valid).unwrap();
        assert!(value.is_sensitive());
        assert_eq!(value.as_bytes(), valid.as_bytes());
    }
    for bad in [
        "", " ", " a", "a ", "\ta", "a\t", "a\rb", "a\nb", "a\u{7f}b", "é",
    ] {
        assert!(matches!(if_match_header(bad), Err(Error::InvalidConfig)));
    }
    let a = SandboxNetworkPolicyInput::default();
    let b = SandboxNetworkPolicyInput {
        block_all: Some(true),
        allow_cidrs: Some(vec!["cidr-marker".into()]),
        allow_domains: Some(Some(vec!["domain-marker".into()])),
    };
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}
#[tokio::test]
async fn local_precedence_and_limits() {
    let (listener, base) = listen().await;
    let c = client(&base, KEY, Duration::from_secs(5));
    let conflict = SandboxNetworkPolicyInput {
        block_all: Some(false),
        allow_cidrs: Some(vec!["x".repeat(70_000)]),
        allow_domains: Some(Some(vec![])),
    };
    let e = c
        .update_sandbox_network_policy(".", conflict.clone(), " bad")
        .await
        .unwrap_err();
    assert!(matches!(e, Error::InvalidSandboxId));
    redact(&e);
    let e = c
        .update_sandbox_network_policy(ID, conflict.clone(), " bad")
        .await
        .unwrap_err();
    assert!(matches!(e, Error::InvalidConfig));
    redact(&e);
    let e = c
        .update_sandbox_network_policy(ID, conflict, TAG)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::InvalidConfig));
    redact(&e);
    let cidr_conflict = SandboxNetworkPolicyInput {
        allow_cidrs: Some(vec!["x".repeat(70_000)]),
        ..Default::default()
    };
    let e = c
        .update_sandbox_network_policy(ID, cidr_conflict, TAG)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::InvalidConfig));
    redact(&e);
    let invalid = SandboxNetworkPolicyInput {
        block_all: Some(false),
        allow_domains: Some(Some(vec![])),
        ..Default::default()
    };
    assert!(matches!(policy_body(&invalid), Err(Error::InvalidConfig)));
    let valid = SandboxNetworkPolicyInput {
        allow_cidrs: Some(vec!["not-a-cidr".into()]),
        allow_domains: Some(Some(vec![])),
        ..Default::default()
    };
    assert!(policy_body(&valid).is_ok());
    let input = |n| SandboxNetworkPolicyInput {
        block_all: Some(true),
        allow_cidrs: Some(vec![format!("雪\"\n{}", "x".repeat(n))]),
        ..Default::default()
    };
    let overhead = policy_body(&input(0)).unwrap().len();
    let exact = input(POLICY_BODY_LIMIT - overhead);
    assert_eq!(policy_body(&exact).unwrap().len(), POLICY_BODY_LIMIT);
    let e = c
        .update_sandbox_network_policy(ID, input(POLICY_BODY_LIMIT - overhead + 1), TAG)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ResponseTooLarge));
    redact(&e);
    assert!(matches!(
        policy_body(&input(2_000_000)),
        Err(Error::ResponseTooLarge)
    ));
    no_extra(&listener).await;
    let (result, _, body) = exchange(exact, good(202)).await;
    result.unwrap();
    assert_eq!(body.len(), POLICY_BODY_LIMIT);
}
#[tokio::test]
async fn status_first_and_bad_successes() {
    for status in [301, 400, 401, 403, 404, 409, 412, 428, 503] {
        let response = reply(
            status,
            "Content-Type: bad\r\nLocation: /redirect-marker\r\n",
            &vec![b'x'; 70_000],
        );
        let (result, _, _) = exchange(Default::default(), response).await;
        let e = result.unwrap_err();
        assert!(matches!(e, Error::HttpStatus { status: s } if s == status));
        redact(&e);
    }
    for response in [
        reply(202, "Content-Type: application/json\r\nETag: ok\r\n", b""),
        reply(202, "Content-Type: application/json\r\nETag: ok\r\n", b"{}"),
        reply(202, "Content-Type: application/json\r\n", GOOD.as_bytes()),
        reply(
            202,
            "Content-Type: application/json\r\nETag: ok\r\n",
            br#"{"desired_revision":1,"desired":{"version":1,"block_all":true}}"#,
        ),
        reply(
            202,
            "Content-Type: text/plain\r\nETag: ok\r\n",
            GOOD.as_bytes(),
        ),
        reply(
            202,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\nETag: ok\r\n",
            GOOD.as_bytes(),
        ),
        reply(
            202,
            "Content-Type: application/json\r\nETag: ok\r\n",
            b"server-marker",
        ),
    ] {
        let (result, _, _) = exchange(Default::default(), response).await;
        let e = result.unwrap_err();
        assert!(matches!(e, Error::InvalidResponse));
        redact(&e);
    }
}
#[tokio::test]
async fn distinct_clients_do_not_cross() {
    let (l1, b1) = listen().await;
    let (l2, b2) = listen().await;
    let server = |listener: TcpListener| {
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let request = read_request(&mut s).await;
            s.write_all(&good(202)).await.unwrap();
            (listener, request)
        })
    };
    let s1 = server(l1);
    let s2 = server(l2);
    let c1 = client(&b1, "key-one", Duration::from_secs(5));
    let c2 = client(&b2, "key-two", Duration::from_secs(5));
    let (r1, r2) = tokio::join!(
        c1.update_sandbox_network_policy("one", Default::default(), "tag-one"),
        c2.update_sandbox_network_policy("two", Default::default(), "tag-two")
    );
    r1.unwrap();
    r2.unwrap();
    let (l1, (h1, _)) = s1.await.unwrap();
    let (l2, (h2, _)) = s2.await.unwrap();
    for (h, id, key, tag) in [
        (h1, "one", "key-one", "tag-one"),
        (h2, "two", "key-two", "tag-two"),
    ] {
        assert!(h.starts_with(&format!("PUT /prefix/sandboxes/{id}/network-policy ")));
        let h = h.to_ascii_lowercase();
        assert!(h.contains(&format!("authorization: bearer {key}\r\n")));
        assert!(h.contains(&format!("if-match: {tag}\r\n")));
    }
    no_extra(&l1).await;
    no_extra(&l2).await;
}
#[tokio::test]
async fn synchronized_cancellation_and_timeout() {
    for body_phase in [false, true] {
        for cancel in [true, false] {
            let (listener, base) = listen().await;
            let (phase_tx, phase_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = read_request(&mut s).await;
                if body_phase {
                    s.write_all(b"HTTP/1.1 202 Test\r\nContent-Type: application/json\r\nETag: ok\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                }
                phase_tx.send(()).unwrap();
                release_rx.await.unwrap();
                let mut byte = [0u8; 1];
                let close = timeout(Duration::from_secs(5), s.read(&mut byte))
                    .await
                    .unwrap();
                assert!(matches!(close, Ok(0) | Err(_)));
                no_extra(&listener).await;
            });
            let mut c = client(&base, KEY, Duration::from_secs(300));
            let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunk_tx);
            let mut task = tokio::spawn(async move {
                c.update_sandbox_network_policy(ID, Default::default(), TAG)
                    .await
            });
            tokio::select! {
                result = &mut task => panic!("client completed before server phase: {result:?}"),
                result = timeout(Duration::from_secs(20), phase_rx) => result.expect("server phase watchdog").unwrap(),
            }
            if body_phase {
                tokio::select! {
                    result = &mut task => panic!("client completed before body observation: {result:?}"),
                    result = timeout(Duration::from_secs(20), chunk_rx.recv()) => assert!(result.expect("body observation watchdog").expect("body observer dropped") > 0),
                }
            }
            assert!(!task.is_finished(), "client completed before phase action");
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(301)).await;
                tokio::time::resume();
                let e = timeout(Duration::from_secs(20), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err();
                assert!(matches!(e, Error::Timeout));
                redact(&e);
            }
            release_tx.send(()).unwrap();
            timeout(Duration::from_secs(20), server)
                .await
                .unwrap()
                .unwrap();
        }
    }
}
#[tokio::test]
async fn transport_error_is_sanitized() {
    let (listener, base) = listen().await;
    let c = client(&base, KEY, Duration::from_secs(5));
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await;
        drop(stream);
        listener
    });
    let e = c
        .update_sandbox_network_policy(ID, Default::default(), TAG)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Transport));
    redact(&e);
    let l = server.await.unwrap();
    no_extra(&l).await;
    assert!(!format!("{c:?}").contains(KEY));
}
