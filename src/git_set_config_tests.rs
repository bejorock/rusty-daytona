use super::*;
use serde_json::{json, Value};
use std::{future::Future, io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "platform-secret-061";
const TOKEN: &str = "bearer-secret-061";
const PREFIX: &str = "/endpoint-secret-061";
const K: &str = "key-secret-061";
const V: &str = "value-secret-061";
const P: &str = "path-secret-061";
const SERVER: &str = "body-secret-061";

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
            let h = std::str::from_utf8(&bytes[..end]).unwrap();
            let len: usize = header(h, "content-length").unwrap_or("0").parse().unwrap();
            if bytes.len() >= end + 4 + len {
                return (h.to_owned(), bytes[end + 4..end + 4 + len].to_vec());
            }
        }
    }
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
fn json_response(value: &Value) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        value.to_string().as_bytes(),
    )
}
fn detail(id: &str, endpoint: &str) -> Value {
    json!({"id":id,"name":"n","status":"future","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
}
fn grant(token: &str) -> Value {
    json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:git","toolbox:exec"],"ports":[]})
}
fn sdk_headers(h: &str, key: &str) {
    for (name, expected) in [
        ("authorization", format!("Bearer {key}")),
        ("accept", "application/json".to_owned()),
        ("accept-encoding", "identity".to_owned()),
        ("x-daytona-source", "sdk-rust".to_owned()),
        (
            "x-daytona-sdk-version",
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")).to_owned(),
        ),
    ] {
        assert_eq!(header(h, name), Some(expected.as_str()), "{name}");
    }
}
fn mutation_request(h: &str, body: &[u8], prefix: &str, token: &str) {
    assert_eq!(
        h.lines().next().unwrap(),
        format!("POST {prefix}/id/git/config HTTP/1.1")
    );
    sdk_headers(h, token);
    assert_eq!(header(h, "content-type"), Some("application/json"));
    assert_eq!(
        header(h, "content-length"),
        Some(body.len().to_string().as_str())
    );
    assert!(!h.contains(KEY));
    assert!(!body.windows(KEY.len()).any(|w| w == KEY.as_bytes()));
}
fn redact(error: &Error) {
    let text = format!("{error} {error:?}");
    for secret in [KEY, TOKEN, PREFIX, K, V, P, SERVER] {
        assert!(!text.contains(secret), "error leaked {secret}");
    }
}
async fn no_connection(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(80), listener.accept())
        .await
        .is_err());
}
struct Prepared {
    git: PreparedGitConfig,
    platform: TcpListener,
}
async fn setup(toolbox: &TcpListener, key: &str, token: &str, reverse: bool) -> Prepared {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/platform", platform.local_addr().unwrap());
    let endpoint = format!("http://{}{PREFIX}", toolbox.local_addr().unwrap());
    let mut g = grant(token);
    if reverse {
        g["operations"] = json!(["toolbox:exec", "toolbox:git"]);
    }
    let key_owned = key.to_owned();
    let task = tokio::spawn(async move {
        for (i, reply) in [json_response(&detail("id", &endpoint)), json_response(&g)]
            .into_iter()
            .enumerate()
        {
            let (mut stream, _) = platform.accept().await.unwrap();
            let (h, b) = request(&mut stream).await;
            sdk_headers(&h, &key_owned);
            if i == 0 {
                assert_eq!(
                    h.lines().next().unwrap(),
                    "GET /platform/sandboxes/id HTTP/1.1"
                );
                assert!(b.is_empty());
            } else {
                assert_eq!(
                    h.lines().next().unwrap(),
                    "POST /platform/sandboxes/id/access-token HTTP/1.1"
                );
                assert_eq!(header(&h, "content-type"), Some("application/json"));
                assert_eq!(
                    b,
                    br#"{"operations":["toolbox:git","toolbox:exec"],"ports":[]}"#
                );
            }
            stream.write_all(&reply).await.unwrap();
        }
        platform
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(key.to_owned()),
        api_url: Some(base),
    })
    .unwrap();
    let git = client.prepare_git_config("id").await.unwrap();
    let platform = task.await.unwrap();
    no_connection(toolbox).await;
    Prepared { git, platform }
}
async fn serve(reply: Vec<u8>) -> (Prepared, tokio::task::JoinHandle<(String, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = setup(&listener, KEY, TOKEN, false).await;
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let req = request(&mut stream).await;
        for chunk in reply.chunks(4093) {
            if stream.write_all(chunk).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        no_connection(&listener).await;
        req
    });
    (git, task)
}
fn encoded(key: &str, value: &str, scope: &str, path: Option<&str>) -> String {
    let mut result = format!(
        "{{\"key\":{},\"value\":{},\"scope\":{}",
        serde_json::to_string(key).unwrap(),
        serde_json::to_string(value).unwrap(),
        serde_json::to_string(scope).unwrap()
    );
    if let Some(p) = path {
        result.push_str(&format!(",\"path\":{}", serde_json::to_string(p).unwrap()));
    }
    result.push('}');
    result
}

#[tokio::test]
async fn prepared_pairs_wire_scope_values_and_redaction() {
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ga = setup(&a, KEY, TOKEN, false).await;
    let gb = setup(
        &b,
        "other-platform-secret-061",
        "other-bearer-secret-061",
        true,
    )
    .await;
    for git in [&ga.git, &gb.git] {
        let debug = format!("{git:?}");
        for secret in [
            KEY,
            TOKEN,
            PREFIX,
            "other-platform-secret-061",
            "other-bearer-secret-061",
            "2030-01-01",
        ] {
            assert!(!debug.contains(secret));
        }
    }
    let opts = GitConfigOptions {
        scope: GitConfigScope::Local,
        path: Some(P),
    };
    assert!(!format!("{opts:?}").contains(P));
    let cases = [
        ("", "", GitConfigScope::Global, None),
        (K, V, GitConfigScope::Local, None),
        (K, V, GitConfigScope::Local, Some("")),
        (
            "雪\0\r\n\t\"\\ key",
            " value-雪\u{1}\n\"\\ ",
            GitConfigScope::Local,
            Some("../雪\0\r\n\t\"\\"),
        ),
        (K, V, GitConfigScope::Global, Some(P)),
    ];
    let task_a = tokio::spawn(async move {
        for (key, value, scope, path) in cases {
            let (mut stream, _) = a.accept().await.unwrap();
            let (h, body) = request(&mut stream).await;
            mutation_request(&h, &body, PREFIX, TOKEN);
            assert!(
                !h.contains("other-bearer-secret-061") && !h.contains("other-platform-secret-061")
            );
            let scope = match scope {
                GitConfigScope::Global => "global",
                GitConfigScope::Local => "local",
            };
            assert_eq!(body, encoded(key, value, scope, path).as_bytes());
            stream.write_all(&response(204, "", b"")).await.unwrap();
        }
        no_connection(&a).await;
    });
    let task_b = tokio::spawn(async move {
        let (mut stream, _) = b.accept().await.unwrap();
        let (h, body) = request(&mut stream).await;
        mutation_request(&h, &body, PREFIX, "other-bearer-secret-061");
        // TOKEN is a substring of the other synthetic bearer; compare the actual
        // authorization value rather than treating a substring as a credential.
        assert_ne!(
            header(&h, "authorization"),
            Some("Bearer bearer-secret-061")
        );
        assert!(!h.contains("other-platform-secret-061"));
        assert_eq!(body, encoded(K, V, "global", None).as_bytes());
        stream.write_all(&response(201, "", b"")).await.unwrap();
        no_connection(&b).await;
    });
    for (i, (key, value, scope, path)) in cases.into_iter().enumerate() {
        let options = if i == 0 {
            GitConfigOptions::default()
        } else {
            GitConfigOptions { scope, path }
        };
        ga.git.set_config(key, value, options).await.unwrap();
    }
    gb.git
        .set_config(K, V, GitConfigOptions::default())
        .await
        .unwrap();
    task_a.await.unwrap();
    task_b.await.unwrap();
    no_connection(&ga.platform).await;
    no_connection(&gb.platform).await;
}

#[tokio::test]
async fn strict_grant_metadata_rejected_without_toolbox_connection() {
    let mut fixtures = Vec::new();
    for ops in [
        json!([]),
        json!(["toolbox:git"]),
        json!(["toolbox:git", "toolbox:git"]),
        json!(["toolbox:exec", "toolbox:exec"]),
        json!(["toolbox:git", "toolbox:exec", "toolbox:fs"]),
        json!(["toolbox:git", "toolbox:fs"]),
        json!("toolbox:git"),
        json!(["toolbox:git", 42]),
    ] {
        let mut g = grant(TOKEN);
        g["operations"] = ops;
        fixtures.push(g);
    }
    let mut missing = grant(TOKEN);
    missing.as_object_mut().unwrap().remove("operations");
    fixtures.push(missing);
    for ports in [json!([80]), json!(null), json!(""), json!({})] {
        let mut g = grant(TOKEN);
        g["ports"] = ports;
        fixtures.push(g);
    }
    let mut missing = grant(TOKEN);
    missing.as_object_mut().unwrap().remove("ports");
    fixtures.push(missing);
    for (field, value) in [
        ("access_token", json!("")),
        ("token_type", json!("bearer")),
        ("expires_at", json!("not-a-date")),
    ] {
        let mut g = grant(TOKEN);
        g[field] = value;
        fixtures.push(g);
    }
    for g in fixtures {
        let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", platform.local_addr().unwrap());
        let endpoint = format!("http://{}{PREFIX}", toolbox.local_addr().unwrap());
        let task = tokio::spawn(async move {
            for reply in [json_response(&detail("id", &endpoint)), json_response(&g)] {
                let (mut stream, _) = platform.accept().await.unwrap();
                let _ = request(&mut stream).await;
                stream.write_all(&reply).await.unwrap();
            }
            no_connection(&platform).await;
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base),
        })
        .unwrap();
        let error = client.prepare_git_config("id").await.unwrap_err();
        assert!(matches!(error, Error::InvalidResponse));
        redact(&error);
        no_connection(&toolbox).await;
        task.await.unwrap();
    }
}

#[tokio::test]
async fn discovery_rejects_wrong_identity_endpoint_and_status_before_mint() {
    for kind in [0, 1, 2] {
        let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", platform.local_addr().unwrap());
        let endpoint = format!("http://{}{PREFIX}", toolbox.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = platform.accept().await.unwrap();
            let (h, _) = request(&mut stream).await;
            sdk_headers(&h, KEY);
            let reply = match kind {
                0 => json_response(&detail("other-id", &endpoint)),
                1 => json_response(&detail("id", "http://user:password@127.0.0.1/")),
                _ => response(403, "", b"body-secret-061"),
            };
            stream.write_all(&reply).await.unwrap();
            no_connection(&platform).await;
        });
        let c = DaytonaClient::new(DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base),
        })
        .unwrap();
        let error = c.prepare_git_config("id").await.unwrap_err();
        if kind == 2 {
            assert!(matches!(error, Error::HttpStatus { status: 403 }));
        } else {
            assert!(matches!(error, Error::InvalidResponse));
        }
        redact(&error);
        no_connection(&toolbox).await;
        task.await.unwrap();
    }
}

#[tokio::test]
async fn serialized_request_limit_counts_actual_escaping() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = setup(&listener, KEY, TOKEN, false).await;
    let base = encoded(K, "", "local", Some(P)).len();
    let value = format!(
        "{}{}",
        "\n".repeat((65536 - base) / 2),
        "x".repeat((65536 - base) % 2)
    );
    let expected = encoded(K, &value, "local", Some(P));
    assert_eq!(expected.len(), 65536);
    let oversized = format!("{value}x");
    assert_eq!(encoded(K, &oversized, "local", Some(P)).len(), 65537);
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (h, body) = request(&mut stream).await;
        mutation_request(&h, &body, PREFIX, TOKEN);
        assert_eq!(body, expected.as_bytes());
        stream.write_all(&response(201, "", b"")).await.unwrap();
        no_connection(&listener).await;
    });
    let options = || GitConfigOptions {
        scope: GitConfigScope::Local,
        path: Some(P),
    };
    git.git.set_config(K, &value, options()).await.unwrap();
    let future = git.git.set_config(K, &oversized, options());
    tokio::pin!(future);
    let result = future
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
    assert!(matches!(
        result,
        std::task::Poll::Ready(Err(Error::InvalidConfig))
    ));
    if let std::task::Poll::Ready(Err(error)) = result {
        redact(&error);
    }
    task.await.unwrap();
    no_connection(&git.platform).await;
}

#[tokio::test]
async fn ack_media_strict_json_encoding_and_redaction() {
    let deep = format!("{}0{}", "[".repeat(256), "]".repeat(256));
    let cases: Vec<(&str, &[u8], bool)> = vec![
        ("", b"", true),
        ("Content-Type: application/json\r\n", b"", true),
        (
            "Content-Type: application/problem+json; charset=utf-8\r\n",
            br#"{"a":[1,true,null]}"#,
            true,
        ),
        (
            "Content-Type: text/plain\r\n",
            b"body-secret-061 not json",
            true,
        ),
        ("Content-Type: application/j son\r\n", b"not json", true),
        (
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"not json",
            true,
        ),
        (
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"not json",
            false,
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"nested":{"a":1,"a":2}}"#,
            false,
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"x":[1,]}"#,
            false,
        ),
        (
            "Content-Type: application/json\r\n",
            b"{} body-secret-061",
            false,
        ),
        ("Content-Type: application/json\r\n", b"\xff", false),
        ("Content-Type: application/json\r\n", deep.as_bytes(), false),
        (
            "Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",
            b"",
            true,
        ),
        ("Content-Encoding: identity, identity\r\n", b"", false),
        (
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            b"",
            false,
        ),
        ("Content-Encoding: br\r\n", b"", false),
    ];
    for (headers, body, good) in cases {
        let (git, task) = serve(response(202, headers, body)).await;
        let result = git
            .git
            .set_config(
                K,
                V,
                GitConfigOptions {
                    scope: GitConfigScope::Local,
                    path: Some(P),
                },
            )
            .await;
        if good {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(matches!(error, Error::InvalidResponse));
            redact(&error);
        }
        let (h, b) = task.await.unwrap();
        mutation_request(&h, &b, PREFIX, TOKEN);
        no_connection(&git.platform).await;
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(br#"{"body-secret-061":true}"#).unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Encoding: gzip\r\nContent-Type: application/json\r\n",
        &gzip.finish().unwrap(),
    ))
    .await;
    let error = git
        .git
        .set_config(K, V, GitConfigOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    redact(&error);
    task.await.unwrap();
    no_connection(&git.platform).await;
    for (header_bytes, good) in [
        (b"Content-Type: application/\xff+json\r\n".as_slice(), true),
        (b"Content-Encoding: \xff\r\n".as_slice(), false),
    ] {
        let mut reply = b"HTTP/1.1 200 OK\r\n".to_vec();
        reply.extend_from_slice(header_bytes);
        reply.extend_from_slice(b"Content-Length: 8\r\nConnection: close\r\n\r\nnot json");
        let (git, task) = serve(reply).await;
        let result = git.git.set_config(K, V, GitConfigOptions::default()).await;
        if good {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(matches!(error, Error::InvalidResponse));
            redact(&error);
        }
        task.await.unwrap();
        no_connection(&git.platform).await;
    }
}

#[tokio::test]
async fn streamed_ack_limit_json_and_opaque_with_and_without_misleading_length() {
    for json in [false, true] {
        for size in [65536, 65537] {
            for misleading in [false, true] {
                let mut body = if json { b"\"".to_vec() } else { Vec::new() };
                body.extend(vec![b'x'; size - if json { 2 } else { 0 }]);
                if json {
                    body.push(b'"');
                }
                let media = if json {
                    "application/json"
                } else {
                    "application/octet-stream"
                };
                let length = if misleading {
                    "Content-Length: 1\r\n"
                } else {
                    ""
                };
                let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").into_bytes();
                for chunk in body.chunks(4093) {
                    reply.extend(format!("{:x}\r\n", chunk.len()).as_bytes());
                    reply.extend(chunk);
                    reply.extend(b"\r\n");
                }
                reply.extend(b"0\r\n\r\n");
                let (git, task) = serve(reply).await;
                let result = git.git.set_config(K, V, GitConfigOptions::default()).await;
                if size == 65536 {
                    result.unwrap();
                } else {
                    let error = result.unwrap_err();
                    assert!(matches!(error, Error::ResponseTooLarge));
                    redact(&error);
                }
                task.await.unwrap();
                no_connection(&git.platform).await;
            }
        }
    }
}

#[tokio::test]
async fn status_first_without_escalation_retry_or_redirect() {
    for status in [302, 403, 404, 408] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let git = setup(&listener, KEY, TOKEN, false).await;
        let location = format!("http://{}/{SERVER}", destination.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (h, b) = request(&mut stream).await;
            mutation_request(&h, &b, PREFIX, TOKEN);
            stream.write_all(format!("HTTP/1.1 {status} X\r\nContent-Encoding: gzip\r\nLocation: {location}\r\nContent-Length: 9999\r\n\r\n{SERVER}").as_bytes()).await.unwrap();
            no_connection(&destination).await;
            no_connection(&listener).await;
        });
        let error = timeout(
            Duration::from_millis(200),
            git.git.set_config(
                K,
                V,
                GitConfigOptions {
                    scope: GitConfigScope::Local,
                    path: Some(P),
                },
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(error, Error::HttpStatus { status: s } if s == status));
        redact(&error);
        task.await.unwrap();
        no_connection(&git.platform).await;
    }
}

#[tokio::test]
async fn timeout_and_observed_inflight_cancel_close_socket() {
    for (cancel, headers_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let git = setup(&listener, KEY, TOKEN, false).await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (h, b) = request(&mut stream).await;
            mutation_request(&h, &b, PREFIX, TOKEN);
            if headers_first {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            tx.send(()).unwrap();
            let mut b = [0];
            let result = timeout(Duration::from_secs(2), stream.read(&mut b))
                .await
                .unwrap();
            assert!(
                matches!(result, Ok(0))
                    || matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            no_connection(&listener).await;
        });
        if cancel {
            let future = git.git.set_config(K, V, GitConfigOptions::default());
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("completed before observation"), r = rx => r.unwrap() }
            assert!(matches!(
                future
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop())),
                std::task::Poll::Pending
            ));
        } else {
            let future = git.git.set_config_inner(
                K,
                V,
                GitConfigOptions::default(),
                Duration::from_millis(200),
            );
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("completed before observation"), r = rx => r.unwrap() }
            let error = future.await.unwrap_err();
            assert!(matches!(error, Error::Timeout));
            redact(&error);
        }
        task.await.unwrap();
        no_connection(&git.platform).await;
    }
}
