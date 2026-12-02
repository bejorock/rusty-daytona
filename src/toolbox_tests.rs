use super::*;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(url.into()),
    }
}
fn detail(id: &str, endpoint: Value) -> Value {
    json!({"id":id,"name":"name","status":"future","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
}
fn token() -> Value {
    json!({"access_token":"bearer-secret", "token_type":"Bearer", "expires_at":"2030-02-28T12:34:56+01:00", "operations":["toolbox:exec"], "ports":[], "ignored":"server-secret"})
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
fn json_reply(v: &Value) -> Vec<u8> {
    reply(
        200,
        "Content-Type: application/json\r\n",
        v.to_string().as_bytes(),
    )
}
async fn read_request(s: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let header = std::str::from_utf8(&data[..i]).unwrap();
            let len = header
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= i + 4 + len {
                return data;
            }
        }
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let u = format!("http://{}", l.local_addr().unwrap());
    (l, u)
}
async fn scripted(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for r in replies {
            let (mut s, _) = l.accept().await.unwrap();
            requests.push(read_request(&mut s).await);
            s.write_all(&r).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(40), l.accept())
            .await
            .is_err());
        requests
    });
    (u, task)
}
fn assert_redacted(e: &Error) {
    for t in [e.to_string(), format!("{e:?}")] {
        for secret in [
            "platform-secret",
            "bearer-secret",
            "server-secret",
            "id-secret",
            "url-secret",
        ] {
            assert!(!t.contains(secret));
        }
    }
}
async fn mint_result(body: Vec<u8>) -> Result<PreparedToolbox, Error> {
    let (url, task) = scripted(vec![
        json_reply(&detail(
            "id-secret",
            json!("https://url-secret.example/path"),
        )),
        body,
    ])
    .await;
    let c = DaytonaClient::new(config(&url)).unwrap();
    let r = c.prepare_toolbox("id-secret").await;
    task.await.unwrap();
    if let Err(e) = &r {
        assert_redacted(e);
    }
    r
}
#[tokio::test]
async fn sequence_headers_encoding_and_no_toolbox_request() {
    let (target, target_url) = listener().await;
    let id = "eu-west a/%?#雪";
    let (url, task) = scripted(vec![
        json_reply(&detail(id, json!(format!("{target_url}/private//base/")))),
        json_reply(&token()),
    ])
    .await;
    let c = DaytonaClient::new(config(&format!("{url}/prefix/"))).unwrap();
    let h = c.prepare_toolbox(id).await.unwrap();
    assert_eq!(
        h.endpoint(),
        format!("{target_url}/private//base/eu-west%20a%2F%25%3F%23%E9%9B%AA")
    );
    assert_eq!(h.expose_access_token(), "bearer-secret");
    assert_eq!(h.expires_at(), "2030-02-28T12:34:56+01:00");
    let d = format!("{h:?}");
    for secret in [
        "bearer-secret",
        "platform-secret",
        "private",
        "server-secret",
        target_url.as_str(),
        id,
    ] {
        assert!(!d.contains(secret));
    }
    let reqs = task.await.unwrap();
    let get = String::from_utf8(reqs[0].clone()).unwrap();
    let post = String::from_utf8(reqs[1].clone()).unwrap();
    assert!(get.starts_with("GET /prefix/sandboxes/eu-west%20a%2F%25%3F%23%E9%9B%AA HTTP/1.1\r\n"));
    assert!(post.starts_with(
        "POST /prefix/sandboxes/eu-west%20a%2F%25%3F%23%E9%9B%AA/access-token HTTP/1.1\r\n"
    ));
    for r in [&get, &post] {
        let lower = r.to_ascii_lowercase();
        for line in [
            "authorization: bearer platform-secret",
            "accept: application/json",
            "accept-encoding: identity",
            "x-daytona-source: sdk-rust",
        ] {
            assert!(lower.lines().any(|l| l == line));
        }
        assert!(!lower.contains("region"));
        assert!(!lower.contains("idempotency"));
        assert!(lower.contains(&format!(
            "x-daytona-sdk-version: {}",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(lower.contains(&format!(
            "user-agent: sdk-rust/{}",
            env!("CARGO_PKG_VERSION")
        )));
    }
    assert!(post
        .to_ascii_lowercase()
        .contains("content-type: application/json"));
    assert_eq!(
        serde_json::from_str::<Value>(post.split_once("\r\n\r\n").unwrap().1).unwrap(),
        json!({"operations":["toolbox:exec"],"ports":[]})
    );
    assert!(timeout(Duration::from_millis(40), target.accept())
        .await
        .is_err());
}
#[test]
fn endpoints_reject_unsafe_and_preserve_routing() {
    let id = "a/雪%?#";
    let enc = "a%2F%E9%9B%AA%25%3F%23";
    for (base, expected) in [
        (
            "https://example.test/prefix///",
            format!("https://example.test/prefix/{enc}"),
        ),
        (
            "https://example.test/p/{sandbox_id}//{sandboxId}/",
            format!("https://example.test/p/{enc}//{enc}"),
        ),
        (
            "http://localhost:8123",
            format!("http://localhost:8123/{enc}"),
        ),
    ] {
        assert_eq!(toolbox_endpoint(base, id).unwrap(), expected);
    }
    for base in [
        "",
        " ",
        "https://example.test/ ",
        "https://example.test/\n",
        "https://example.test/\\x",
        "//example.test/a",
        "HTTPS://example.test/a",
        "ftp://example.test/a",
        "https:///a",
        "https://user@example.test/a",
        "https://@example.test/a",
        "https://example.test/a?",
        "https://example.test/a#",
        "https://example.test:bad/a",
        "https://example.test:/a",
        "https://example.test:99999/a",
        "https://{sandbox_id}/a",
        "https://example.test/a/{unknown}",
        "https://example.test/a/x{sandbox_id}",
        "https://example.test/a/}",
        "https://example.test/%2e",
        "https://example.test/a/./b",
        "https://example.test/a/../b",
    ] {
        assert_eq!(
            toolbox_endpoint(base, id),
            Err(Error::InvalidResponse),
            "{base:?}"
        );
    }
}
#[tokio::test]
async fn discovery_failures_stop_before_mint() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url)).unwrap();
    for id in ["", " ", ".", ".."] {
        assert_eq!(
            c.prepare_toolbox(id).await.unwrap_err(),
            Error::InvalidSandboxId
        );
    }
    assert!(timeout(Duration::from_millis(40), l.accept())
        .await
        .is_err());
    let mut missing = detail("id-secret", json!("http://localhost"));
    missing.as_object_mut().unwrap().remove("toolbox_proxy_url");
    missing["toolboxProxyUrl"] = json!("http://localhost");
    for d in [
        missing,
        detail("id-secret", Value::Null),
        detail("id-secret", json!(42)),
        detail("id-secret", json!("")),
        detail("id-secret", json!("http://evil/?")),
        detail("wrong", json!("https://example.test")),
        json!({"id":"id-secret"}),
    ] {
        let (u, t) = scripted(vec![json_reply(&d)]).await;
        let e = DaytonaClient::new(config(&u))
            .unwrap()
            .prepare_toolbox("id-secret")
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidResponse);
        assert_redacted(&e);
        t.await.unwrap();
    }
}
#[tokio::test]
async fn state_and_region_do_not_change_route_and_calls_are_independent() {
    let mut a = detail("id-eu", json!("https://one.test/base"));
    a["status"] = json!("running");
    a["region_id"] = json!("explicit");
    let mut b = detail("id-eu", json!("https://two.test/base"));
    b["status"] = json!("stopped");
    let (u, t) = scripted(vec![
        json_reply(&a),
        json_reply(&token()),
        json_reply(&b),
        json_reply(&token()),
    ])
    .await;
    let c = DaytonaClient::new(config(&u)).unwrap();
    let clone = c.clone();
    let x = c.prepare_toolbox("id-eu").await.unwrap();
    let y = clone.prepare_toolbox("id-eu").await.unwrap();
    assert_eq!(x.endpoint(), "https://one.test/base/id-eu");
    assert_eq!(y.endpoint(), "https://two.test/base/id-eu");
    let reqs = t.await.unwrap();
    for (i, r) in reqs.iter().enumerate() {
        let s = String::from_utf8_lossy(r);
        assert!(s.starts_with(if i % 2 == 0 {
            "GET /sandboxes/id-eu "
        } else {
            "POST /sandboxes/id-eu/access-token "
        }));
        assert!(!s.to_ascii_lowercase().contains("region"));
    }
}
#[tokio::test]
async fn valid_expiry_boundaries_are_preserved() {
    for expiry in [
        "0001-01-01T00:00:00Z",
        "2000-02-29t23:59:59.123456789z",
        "9999-12-31T23:59:59+23:59",
        "2030-01-01T00:00:00-00:00",
    ] {
        let mut p = token();
        p["expires_at"] = json!(expiry);
        let result = mint_result(json_reply(&p)).await.unwrap();
        assert_eq!(result.expires_at(), expiry);
    }
}
#[tokio::test]
async fn strict_token_fields_and_json() {
    for field in [
        "access_token",
        "token_type",
        "expires_at",
        "operations",
        "ports",
    ] {
        for v in [None, Some(Value::Null), Some(json!(42))] {
            let mut p = token();
            let obj = p.as_object_mut().unwrap();
            if let Some(v) = v {
                obj.insert(field.into(), v);
            } else {
                obj.remove(field);
            }
            assert_eq!(
                mint_result(json_reply(&p)).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
        }
    }
    for (field, values) in [
        (
            "access_token",
            vec![
                json!(""),
                json!(" bad"),
                json!("bad "),
                json!("bad\n"),
                json!("é"),
            ],
        ),
        ("token_type", vec![json!("bearer"), json!("")]),
        (
            "expires_at",
            vec![
                json!("2030-02-30T12:00:00Z"),
                json!("2030-01-01"),
                json!("2030-01-01T25:00:00Z"),
                json!("2020-01-01 00:00:00Z"),
                json!("0000-01-01T00:00:00Z"),
                json!("2020-01-01T12:00:60Z"),
                json!("2020-01-01T12:00:00.Z"),
                json!("2020-01-01T12:00:00+24:00"),
            ],
        ),
        (
            "operations",
            vec![
                json!([]),
                json!(["toolbox:exec", "other"]),
                json!(["other"]),
            ],
        ),
        ("ports", vec![json!([80])]),
    ] {
        for value in values {
            let mut p = token();
            p[field] = value;
            assert_eq!(
                mint_result(json_reply(&p)).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
        }
    }
    for body in [
        b"{\"access_token\":\"x\",\"access_token\":\"y\"}".to_vec(),
        b"not json server-secret".to_vec(),
        format!("{}0{}", "[".repeat(130), "]".repeat(130)).into_bytes(),
        b"{\"x\":1e9999}".to_vec(),
    ] {
        assert_eq!(
            mint_result(reply(200, "Content-Type: application/json\r\n", &body))
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    for headers in ["Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n"] { assert_eq!(mint_result(reply(200,headers,token().to_string().as_bytes())).await.unwrap_err(),Error::InvalidResponse); }
}
#[tokio::test]
async fn status_redirect_and_network_errors_are_safe() {
    let (target, target_url) = listener().await;
    for status in [301, 401, 404, 503] {
        let h =
            format!("Location: {target_url}/server-secret\r\nContent-Type: application/json\r\n");
        let e = mint_result(reply(status, &h, b"server-secret bearer-secret"))
            .await
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        assert_redacted(&e);
    }
    assert!(timeout(Duration::from_millis(40), target.accept())
        .await
        .is_err());
    let (l, u) = listener().await;
    drop(l);
    let e = DaytonaClient::new(config(&u))
        .unwrap()
        .prepare_toolbox("id-secret")
        .await
        .unwrap_err();
    assert_eq!(e, Error::Transport);
    assert_redacted(&e);
}
#[tokio::test]
async fn small_body_caps_inclusive_and_streamed() {
    let d = detail("id-secret", json!("https://url-secret.test"));
    let dbytes = d.to_string().into_bytes();
    for (cap, expected) in [(dbytes.len(), true), (dbytes.len() - 1, false)] {
        let replies = if expected {
            vec![json_reply(&d), json_reply(&token())]
        } else {
            vec![json_reply(&d)]
        };
        let (u, t) = scripted(replies).await;
        let c = DaytonaClient::build(config(&u), Duration::from_secs(2), cap).unwrap();
        let r = c.prepare_toolbox("id-secret").await;
        if expected {
            assert!(r.is_ok());
        } else {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        }
        t.await.unwrap();
    }
    let body = token().to_string();
    let cap = dbytes.len().max(body.len());
    for (excess, misleading_length) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let mut bytes = body.clone().into_bytes();
        bytes.extend(vec![b' '; cap - bytes.len() + usize::from(excess)]);
        let (l, u) = listener().await;
        let dr = json_reply(&d);
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(&dr).await.unwrap();
            drop(s);
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            let length = if misleading_length {
                "Content-Length: 1\r\n"
            } else {
                ""
            };
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            for chunk in bytes.chunks(40) {
                s.write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                s.write_all(chunk).await.unwrap();
                s.write_all(b"\r\n").await.unwrap();
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        });
        let c = DaytonaClient::build(config(&u), Duration::from_secs(2), cap).unwrap();
        let r = c.prepare_toolbox("id-secret").await;
        if excess {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        } else {
            assert!(r.is_ok());
        }
        t.await.unwrap();
    }
}
#[tokio::test]
async fn timeout_and_cancellation_during_each_body_do_not_retry() {
    for post in [false, true] {
        for cancel in [false, true] {
            let (l, u) = listener().await;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let t = tokio::spawn(async move {
                if post {
                    let (mut s, _) = l.accept().await.unwrap();
                    read_request(&mut s).await;
                    s.write_all(&json_reply(&detail(
                        "id-secret",
                        json!("https://url-secret.test"),
                    )))
                    .await
                    .unwrap();
                }
                let (mut s, _) = l.accept().await.unwrap();
                read_request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                tx.send(()).unwrap();
                sleep(Duration::from_millis(150)).await;
                assert!(timeout(Duration::from_millis(40), l.accept())
                    .await
                    .is_err());
            });
            let c = DaytonaClient::build(config(&u), Duration::from_millis(60), 10000).unwrap();
            let task = tokio::spawn(async move { c.prepare_toolbox("id-secret").await });
            rx.await.unwrap();
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                let e = task.await.unwrap().unwrap_err();
                assert_eq!(e, Error::Timeout);
                assert_redacted(&e);
            }
            t.await.unwrap();
        }
    }
}

#[tokio::test]
async fn real_mint_limit_independent_of_detail_limit() {
    let d = detail("id-secret", json!("https://url-secret.test"));
    for excess in [false, true] {
        let mut body = token().to_string().into_bytes();
        body.resize(65_536 + usize::from(excess), b' ');
        let (u, t) = scripted(vec![
            json_reply(&d),
            reply(201, "Content-Type: application/problem+json\r\n", &body),
        ])
        .await;
        let c = DaytonaClient::new(config(&u)).unwrap();
        let result = c.prepare_toolbox("id-secret").await;
        if excess {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        } else {
            assert_eq!(result.unwrap().expose_access_token(), "bearer-secret");
        }
        t.await.unwrap();
    }
}

#[tokio::test]
async fn independent_clients_do_not_share_material() {
    let mut a = token();
    a["access_token"] = json!("token-one");
    let mut b = token();
    b["access_token"] = json!("token-two");
    let (u1, t1) = scripted(vec![
        json_reply(&detail("id-secret", json!("https://one.test"))),
        json_reply(&a),
    ])
    .await;
    let (u2, t2) = scripted(vec![
        json_reply(&detail("id-secret", json!("https://two.test"))),
        json_reply(&b),
    ])
    .await;
    let c1 = DaytonaClient::new(config(&u1)).unwrap();
    let c2 = DaytonaClient::new(config(&u2)).unwrap();
    let (x, y) = tokio::join!(
        c1.prepare_toolbox("id-secret"),
        c2.prepare_toolbox("id-secret")
    );
    let x = x.unwrap();
    let y = y.unwrap();
    assert_eq!(
        (x.endpoint(), x.expose_access_token()),
        ("https://one.test/id-secret", "token-one")
    );
    assert_eq!(
        (y.endpoint(), y.expose_access_token()),
        ("https://two.test/id-secret", "token-two")
    );
    for d in [
        format!("{x:?}"),
        format!("{y:?}"),
        format!("{c1:?}"),
        format!("{:?}", config(&u1)),
    ] {
        for s in [
            "token-one",
            "token-two",
            "one.test",
            "two.test",
            "platform-secret",
            u1.as_str(),
        ] {
            assert!(!d.contains(s));
        }
    }
    t1.await.unwrap();
    t2.await.unwrap();
}

#[tokio::test]
async fn discovery_redirect_and_status_never_follow_or_mint() {
    let (target, target_url) = listener().await;
    for status in [302, 401, 404, 503] {
        let h = format!("Location: {target_url}/server-secret\r\n");
        let (u, t) = scripted(vec![reply(status, &h, b"server-secret")]).await;
        let e = DaytonaClient::new(config(&u))
            .unwrap()
            .prepare_toolbox("id-secret")
            .await
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        assert_redacted(&e);
        t.await.unwrap();
    }
    assert!(timeout(Duration::from_millis(40), target.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn compressed_mint_is_rejected_under_feature_unification() {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(token().to_string().as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();
    assert_eq!(
        mint_result(reply(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed
        ))
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}
