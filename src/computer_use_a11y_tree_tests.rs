use super::*;
use crate::PreparedToolbox;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/opaque/%2F/雪", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: "synthetic-tree-bearer".into(),
            expires_at: "synthetic-expiry".into(),
        },
    }
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let count = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(count, 0);
        request.extend_from_slice(&chunk[..count]);
        if request.windows(4).any(|part| part == b"\r\n\r\n") {
            return request;
        }
        assert!(request.len() < 16_384);
    }
}

fn tree_body(depth: usize) -> String {
    let mut node = r#"{"id":"leaf","role":"synthetic","name":"node","bounds":{"x":0,"y":0,"width":1,"height":1},"states":[]}"#.to_owned();
    for _ in 0..depth {
        node = format!(
            r#"{{"id":"parent","role":"synthetic","name":"node","bounds":{{"x":0,"y":0,"width":1,"height":1}},"states":[],"children":[{node}]}}"#
        );
    }
    format!(r#"{{"root":{node},"truncated":false}}"#)
}

async fn request_tree(
    scope: ComputerUseA11yScope,
    pid: Option<i64>,
    max_depth: Option<u16>,
    query: &str,
    response_depth: usize,
    valid: bool,
) {
    let (listener, endpoint) = listener().await;
    let expected = format!("GET /opaque/%2F/%E9%9B%AA/computeruse/a11y/tree?{query} HTTP/1.1");
    let body = tree_body(response_depth);
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        let end = request.windows(4).position(|p| p == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(request.len(), end, "GET must have no body");
        let text = std::str::from_utf8(&request).unwrap();
        assert_eq!(text.lines().next(), Some(expected.as_str()));
        let headers = text.to_ascii_lowercase();
        assert!(headers.contains("\r\nauthorization: bearer synthetic-tree-bearer\r\n"));
        assert!(!headers.contains("\r\ntransfer-encoding:"));
        for line in headers.lines() {
            if let Some(value) = line.strip_prefix("content-length:") {
                assert_eq!(value.trim(), "0");
            }
        }
        let mut extra = [0; 1];
        assert!(
            timeout(QUIET, stream.read(&mut extra)).await.is_err(),
            "GET must not send delayed body bytes"
        );
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        drop(stream);
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected extra request"
        );
    });
    let client = prepared(endpoint);
    let result = timeout(WATCH, client.accessibility_tree(scope, pid, max_depth))
        .await
        .unwrap();
    if valid {
        let tree = result.unwrap();
        assert!(!tree.truncated());
        let mut node = tree.root();
        for _ in 0..response_depth {
            assert_eq!(node.expose_id(), "parent");
            let children = node.children().unwrap();
            assert_eq!(children.len(), 1);
            node = &children[0];
        }
        assert_eq!(node.expose_id(), "leaf");
        assert!(node.children().is_none());
    } else {
        assert!(matches!(result, Err(Error::InvalidResponse)));
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn exact_get_scopes_signed_pid_and_depth_defaults() {
    request_tree(
        ComputerUseA11yScope::Focused,
        None,
        None,
        "scope=focused&maxDepth=32",
        0,
        true,
    )
    .await;
    request_tree(
        ComputerUseA11yScope::Pid,
        Some(i64::MIN),
        Some(0),
        "scope=pid&pid=-9223372036854775808&maxDepth=0",
        0,
        true,
    )
    .await;
    request_tree(
        ComputerUseA11yScope::All,
        Some(i64::MAX),
        Some(32),
        "scope=all&pid=9223372036854775807&maxDepth=32",
        0,
        true,
    )
    .await;
    request_tree(
        ComputerUseA11yScope::Pid,
        None,
        Some(0),
        "scope=pid&maxDepth=0",
        0,
        true,
    )
    .await;
    request_tree(
        ComputerUseA11yScope::Focused,
        Some(-1),
        Some(0),
        "scope=focused&pid=-1&maxDepth=0",
        0,
        true,
    )
    .await;
}

#[tokio::test]
async fn depth_above_cap_is_rejected_before_io() {
    let (listener, endpoint) = listener().await;
    let client = prepared(endpoint);
    for depth in [33, u16::MAX] {
        let result = timeout(
            WATCH,
            client.accessibility_tree(ComputerUseA11yScope::All, None, Some(depth)),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(Error::InvalidConfig)));
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "invalid depth performed I/O"
        );
    }
}

#[tokio::test]
async fn actual_tree_respects_requested_depth_below_root() {
    request_tree(
        ComputerUseA11yScope::Focused,
        None,
        Some(0),
        "scope=focused&maxDepth=0",
        1,
        false,
    )
    .await;
    request_tree(
        ComputerUseA11yScope::Focused,
        None,
        Some(2),
        "scope=focused&maxDepth=2",
        2,
        true,
    )
    .await;
    request_tree(
        ComputerUseA11yScope::Focused,
        None,
        Some(2),
        "scope=focused&maxDepth=2",
        3,
        false,
    )
    .await;
    request_tree(
        ComputerUseA11yScope::All,
        None,
        Some(32),
        "scope=all&maxDepth=32",
        32,
        true,
    )
    .await;
    request_tree(
        ComputerUseA11yScope::All,
        None,
        Some(32),
        "scope=all&maxDepth=32",
        33,
        false,
    )
    .await;
}
