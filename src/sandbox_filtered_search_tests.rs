use super::*;
use crate::{DaytonaConfig, ListSandboxesOptions, SandboxState};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-secret-key";
const WATCH: Duration = Duration::from_secs(10);
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/private-prefix", l.local_addr().unwrap());
    (l, url)
}
fn client(url: &str, key: &str, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(url.into()),
        },
        Duration::from_secs(20),
        cap,
    )
    .unwrap()
}
async fn accept(l: &TcpListener) -> (TcpStream, String) {
    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        let mut b = [0; 2048];
        let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
        assert!(n > 0);
        data.extend_from_slice(&b[..n]);
    }
    (s, String::from_utf8(data).unwrap())
}
async fn no_extra(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), l.accept())
        .await
        .is_err());
}
async fn reply(s: &mut TcpStream, body: &str) {
    s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
}
fn detail(id: &str, status: &str) -> Value {
    json!({"id":id,"name":"sensitive-name","status":status,"class":"small","region_id":"r","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]})
}
fn page(items: Vec<Value>, cursor: Option<&str>, relation: &str) -> String {
    json!({"sandboxes":items,"total":9,"total_relation":relation,"next_cursor":cursor}).to_string()
}
fn headers(req: &str, key: &str) {
    let lower = req.to_ascii_lowercase();
    for h in [
        format!("authorization: bearer {key}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.contains(&format!("\r\n{h}\r\n")), "{h}");
    }
    assert!(req.ends_with("\r\n\r\n"));
    assert!(!lower.contains("content-length:"));
}

#[tokio::test]
async fn wire_preflight_projection_and_privacy() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for target in [
            "/private-prefix/sandboxes/search?q=+%C3%A9%2F%2B%0A&image_ref=&image_ref_prefix=a%26b&spot=false&forked_from=%3F&name_prefix=n+%25&id_prefix=%23&cursor=%2F%2B%E9%9B%AA&limit=200",
            "/private-prefix/sandboxes/search?spot=true&limit=1",
            "/private-prefix/sandboxes/search",
        ] {
            let (mut s, req) = accept(&l).await;
            assert!(req.starts_with(&format!("GET {target} HTTP/1.1\r\n")));
            headers(&req, KEY);
            reply(&mut s, &page(vec![detail("first", "running"), detail("gone", "deleting"), detail("gone2", "deleted"), detail("future", "new-state"), detail("first", "running")], Some(""), "gte")).await;
        }
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536);
    for limit in [0, 201] {
        let err = c
            .search_sandboxes(SearchSandboxesOptions {
                q: Some("private-query"),
                limit: Some(limit),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidSearchLimit);
        for text in [format!("{err:?}"), format!("{err}")] {
            assert!(!text.contains("private-query"));
        }
    }
    let options = SearchSandboxesOptions {
        q: Some(" é/+\n"),
        name_prefix: Some("n %"),
        id_prefix: Some("#"),
        image_ref: Some(""),
        image_ref_prefix: Some("a&b"),
        forked_from: Some("?"),
        cursor: Some("/+雪"),
        spot: Some(false),
        limit: Some(200),
    };
    assert_eq!(format!("{options:?}"), "SearchSandboxesOptions([REDACTED])");
    let result = c.search_sandboxes(options).await.unwrap();
    assert_eq!(format!("{result:?}"), "SandboxSearchPage([REDACTED])");
    assert_eq!(
        result
            .expose_items()
            .iter()
            .map(|i| (i.id.as_str(), i.state))
            .collect::<Vec<_>>(),
        [
            ("first", SandboxState::Started),
            ("gone", SandboxState::Destroying),
            ("gone2", SandboxState::Destroyed),
            ("future", SandboxState::Unknown),
            ("first", SandboxState::Started)
        ]
    );
    assert_eq!(result.expose_next_cursor(), Some(""));
    assert_eq!(result.total(), 9);
    assert_eq!(result.expose_raw_total_relation(), "gte");
    assert_eq!(result.total_relation(), SandboxSearchTotalRelation::AtLeast);
    c.clone()
        .search_sandboxes(SearchSandboxesOptions {
            spot: Some(true),
            limit: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    c.search_sandboxes(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn envelope_numbers_items_and_relation() {
    let mut cases: Vec<(String, Option<Error>)> = vec![
        ("null".into(), Some(Error::InvalidResponse)),
        (
            r#"{"total":0,"total_relation":"x"}"#.into(),
            Some(Error::InvalidResponse),
        ),
        (
            r#"{"sandboxes":{},"total":0,"total_relation":"x"}"#.into(),
            Some(Error::InvalidResponse),
        ),
        (
            r#"{"items":[],"total":0,"total_relation":"x"}"#.into(),
            Some(Error::InvalidResponse),
        ),
    ];
    for total in [
        "null",
        "true",
        "\"0\"",
        "-1",
        "9223372036854775808",
        "1.0",
        "1e0",
    ] {
        cases.push((
            format!(r#"{{"sandboxes":[],"total":{total},"total_relation":"x"}}"#),
            Some(Error::InvalidResponse),
        ));
    }
    for body in [
        r#"{"sandboxes":[],"total_relation":"x"}"#,
        r#"{"sandboxes":[],"total":0}"#,
        r#"{"sandboxes":[],"total":0,"total_relation":null}"#,
        r#"{"sandboxes":[],"total":0,"total_relation":1}"#,
        r#"{"sandboxes":[],"total":0,"total_relation":"x","next_cursor":false}"#,
        r#"{"sandboxes":[],"total":0,"total":0,"total_relation":"x"}"#,
        r#"{"sandboxes":[],"total":0,"total_relation":"x"} trailing"#,
    ] {
        cases.push((body.into(), Some(Error::InvalidResponse)));
    }
    cases.push((
        page(
            vec![detail("good", "running"), json!({"id":"bad"})],
            None,
            "eq",
        ),
        Some(Error::InvalidResponse),
    ));
    cases.push((page(vec![detail("x", "running"); 200], None, "eq"), None));
    let mut too_many = vec![detail("x", "running"); 201];
    too_many[0] = json!({});
    cases.push((page(too_many, None, "eq"), Some(Error::ResponseTooLarge)));
    let replies: Vec<_> = cases.iter().map(|x| x.0.clone()).collect();
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for body in replies {
            let (mut s, _) = accept(&l).await;
            reply(&mut s, &body).await;
        }
        for body in [
            r#"{"sandboxes":[],"total":0,"total_relation":"eq"}"#,
            r#"{"sandboxes":[],"total":-0,"total_relation":"gte","next_cursor":null}"#,
            r#"{"sandboxes":[],"total":9223372036854775807,"total_relation":"future","nextCursor":"ignored","extra":{"total":-0}}"#,
            r#"{"sandboxes":[],"total":0,"total_relation":"","next_cursor":""}"#,
        ] {
            let (mut s, _) = accept(&l).await;
            reply(&mut s, body).await;
        }
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536);
    for (body, expected) in cases {
        assert_eq!(
            c.search_sandboxes(Default::default()).await.err(),
            expected,
            "{body}"
        );
    }
    for (total, relation, raw, cursor) in [
        (0, SandboxSearchTotalRelation::Exact, "eq", None),
        (0, SandboxSearchTotalRelation::AtLeast, "gte", None),
        (
            i64::MAX,
            SandboxSearchTotalRelation::Unknown,
            "future",
            None,
        ),
        (0, SandboxSearchTotalRelation::Unknown, "", Some("")),
    ] {
        let p = c.search_sandboxes(Default::default()).await.unwrap();
        assert_eq!(
            (
                p.total(),
                p.total_relation(),
                p.expose_raw_total_relation(),
                p.expose_next_cursor()
            ),
            (total, relation, raw, cursor)
        );
    }
    server.await.unwrap();
}

#[tokio::test]
async fn status_first_no_followup_and_list_cache_isolation() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, req) = accept(&l).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes/search HTTP/1.1"));
        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let (mut s, req) = accept(&l).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes HTTP/1.1"));
        reply(&mut s, &page(vec![], None, "eq")).await;
        for status in [404, 501, 503, 302, 401] {
            let (mut s, req) = accept(&l).await;
            assert!(
                req.starts_with("GET /private-prefix/sandboxes/search?q=private-query HTTP/1.1")
            );
            s.write_all(format!("HTTP/1.1 {status} Error\r\nLocation: http://127.0.0.1:1/redirect-secret\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 99999\r\n\r\nbody-secret").as_bytes()).await.unwrap();
            let mut b = [0];
            assert!(matches!(
                timeout(WATCH, s.read(&mut b)).await.unwrap(),
                Ok(0) | Err(_)
            ));
        }
        let (mut s, req) = accept(&l).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes/search HTTP/1.1"));
        reply(&mut s, &page(vec![], None, "eq")).await;
        let (mut s, req) = accept(&l).await;
        assert!(req.starts_with("GET /private-prefix/sandboxes HTTP/1.1"));
        reply(&mut s, &page(vec![], None, "eq")).await;
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536);
    c.list_sandboxes(Default::default()).await.unwrap();
    for status in [404, 501, 503, 302, 401] {
        let err = c
            .search_sandboxes(SearchSandboxesOptions {
                q: Some("private-query"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        for output in [format!("{err}"), format!("{err:?}")] {
            for secret in [KEY, &url, "private-query", "body-secret", "redirect-secret"] {
                assert!(!output.contains(secret));
            }
        }
    }
    c.search_sandboxes(Default::default()).await.unwrap();
    c.list_sandboxes(ListSandboxesOptions::default())
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn filtered_search_does_not_change_fresh_list_search_mode() {
    for status in [200, 404, 501] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, req) = accept(&l).await;
            assert!(req.starts_with("GET /private-prefix/sandboxes/search?q=filtered HTTP/1.1\r\n"));
            if status == 200 {
                reply(&mut s, &page(vec![], None, "eq")).await;
            } else {
                let body = r#"{"code":"SEARCH_NOT_CONFIGURED"}"#;
                s.write_all(format!("HTTP/1.1 {status} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
            let (mut s, req) = accept(&l).await;
            assert!(req.starts_with("GET /private-prefix/sandboxes/search HTTP/1.1\r\n"));
            reply(&mut s, &page(vec![], None, "eq")).await;
            no_extra(&l).await;
        });
        let c = client(&url, KEY, 65_536);
        let result = c
            .search_sandboxes(SearchSandboxesOptions {
                q: Some("filtered"),
                ..Default::default()
            })
            .await;
        if status == 200 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err(), Some(Error::HttpStatus { status }));
        }
        c.list_sandboxes(Default::default()).await.unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn media_encoding_streamed_limits_and_redacted_errors() {
    use std::io::Write;
    let valid = page(vec![], None, "secret-relation");
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(valid.as_bytes()).unwrap();
    let gzip = gzip.finish().unwrap();
    let mut cases: Vec<(String, Vec<u8>, Option<Error>)> = vec![
        ("Content-Type: application/json\r\nContent-Encoding: gzip\r\n".into(), gzip, Some(Error::InvalidResponse)),
        ("".into(), valid.as_bytes().to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json\r\nContent-Type: application/json\r\n".into(), valid.as_bytes().to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json; charset=\"\r\n".into(), valid.as_bytes().to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n".into(), valid.as_bytes().to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n".into(), valid.as_bytes().to_vec(), Some(Error::InvalidResponse)),
        ("Content-Type: application/json\r\n".into(), vec![0xff], Some(Error::InvalidResponse)),
    ];
    for size in [65_536, 65_537] {
        let mut body = valid.as_bytes().to_vec();
        body.resize(size, b' ');
        cases.push((
            "Content-Type: application/json\r\n".into(),
            body,
            (size > 65_536).then_some(Error::ResponseTooLarge),
        ));
    }
    let replies: Vec<_> = cases
        .iter()
        .map(|(h, b, _)| (h.clone(), b.clone()))
        .collect();
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for (headers, body) in replies {
            let (mut s, _) = accept(&l).await;
            s.write_all(format!("HTTP/1.1 200 OK\r\n{headers}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            for chunk in body.chunks(8192) {
                if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if s.write_all(chunk).await.is_err() {
                    break;
                }
                if s.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        }
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536);
    for (_, _, expected) in cases {
        let result = c
            .search_sandboxes(SearchSandboxesOptions {
                q: Some("private-query"),
                ..Default::default()
            })
            .await;
        assert_eq!(result.as_ref().err().cloned(), expected);
        if let Err(err) = result {
            for output in [format!("{err}"), format!("{err:?}")] {
                for secret in [KEY, &url, "private-query", "secret-relation"] {
                    assert!(!output.contains(secret));
                }
            }
        }
    }
    server.await.unwrap();
}

#[tokio::test]
async fn small_cap_actual_chunks_and_misleading_length() {
    let payload = page(vec![], None, "eq");
    let (l, url) = listener().await;
    let wire_body = payload.clone();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = accept(&l).await;
            let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n", wire_body.len(), wire_body);
            let _ = s.write_all(wire.as_bytes()).await;
        }
        no_extra(&l).await;
    });
    client(&url, KEY, payload.len())
        .search_sandboxes(Default::default())
        .await
        .unwrap();
    assert_eq!(
        client(&url, KEY, payload.len() - 1)
            .search_sandboxes(Default::default())
            .await
            .err(),
        Some(Error::ResponseTooLarge)
    );
    server.await.unwrap();
}

#[tokio::test]
async fn public_cancellation_observed_request_and_body() {
    for body in [false, true] {
        let (l, url) = listener().await;
        let (seen, observed) = tokio::sync::oneshot::channel();
        let (done, completed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = accept(&l).await;
            if body {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n").await.unwrap();
            }
            seen.send(()).unwrap();
            let mut b = [0];
            assert!(matches!(
                timeout(WATCH, s.read(&mut b)).await.unwrap(),
                Ok(0) | Err(_)
            ));
            timeout(WATCH, completed).await.unwrap().unwrap();
            no_extra(&l).await;
        });
        let c = client(&url, KEY, 65_536);
        let (tx, rx) = tokio::sync::oneshot::channel();
        if body {
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| *slot.borrow_mut() = Some(tx));
        }
        let task = tokio::spawn(async move { c.search_sandboxes(Default::default()).await });
        timeout(WATCH, observed).await.unwrap().unwrap();
        if body {
            timeout(WATCH, rx).await.unwrap().unwrap();
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        done.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn distinct_clients_and_clones_keep_keys_and_base() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let mut servers = Vec::new();
    for (l, key) in [(l1, "first-key"), (l2, "second-key")] {
        servers.push(tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, req) = accept(&l).await;
                assert!(req.starts_with("GET /private-prefix/sandboxes/search HTTP/1.1"));
                headers(&req, key);
                reply(&mut s, &page(vec![detail(key, "running")], None, "eq")).await;
            }
            no_extra(&l).await;
        }));
    }
    let c1 = client(&u1, "first-key", 65_536);
    let c2 = client(&u2, "second-key", 65_536);
    for (c, key) in [
        (c1.clone(), "first-key"),
        (c1, "first-key"),
        (c2.clone(), "second-key"),
        (c2, "second-key"),
    ] {
        assert_eq!(
            c.search_sandboxes(Default::default())
                .await
                .unwrap()
                .expose_items()[0]
                .id,
            key
        );
    }
    for task in servers {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn transport_error_redacts_inputs() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (s, _) = accept(&l).await;
        drop(s);
        no_extra(&l).await;
    });
    let err = client(&url, KEY, 65_536)
        .search_sandboxes(SearchSandboxesOptions {
            cursor: Some("secret-cursor"),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err, Error::Transport);
    for formatted in [format!("{err}"), format!("{err:?}")] {
        for secret in [KEY, &url, "secret-cursor"] {
            assert!(!formatted.contains(secret));
        }
    }
    server.await.unwrap();
}

#[tokio::test]
async fn detail_numeric_mode_remains_native() {
    let body = page(vec![detail("id", "running")], None, "eq")
        .replace("\"memory_mib\":3", "\"memory_mib\":-0");
    let expected = serde_json::from_str::<Value>("-0")
        .unwrap()
        .as_i64()
        .is_some();
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = accept(&l).await;
        reply(&mut s, &body).await;
        no_extra(&l).await;
    });
    let result = client(&url, KEY, 65_536)
        .search_sandboxes(Default::default())
        .await;
    assert_eq!(result.is_ok(), expected);
    if !expected {
        assert_eq!(result.err(), Some(Error::InvalidResponse));
    }
    server.await.unwrap();
}

#[test]
fn shared_preflight_stage_order_and_short_circuit() {
    use std::cell::RefCell;
    for fail in 0..=5 {
        let seen = RefCell::new(Vec::new());
        let stage = |n| {
            seen.borrow_mut().push(n);
            if n == fail {
                Err(Error::InvalidConfig)
            } else {
                Ok(())
            }
        };
        let result = validate_search(
            || stage(0),
            || stage(1),
            || stage(2),
            || stage(3),
            || stage(4),
        );
        assert_eq!(result.is_ok(), fail == 5);
        assert_eq!(*seen.borrow(), (0..=fail.min(4)).collect::<Vec<_>>());
    }
}
