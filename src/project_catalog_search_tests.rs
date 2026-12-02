//! Synthetic loopback coverage for the project-token filtered search page.
//! These tests deliberately exercise the public client and real transport.
use crate::{
    DaytonaClient, DaytonaConfig, Error, ProjectReadClient, ProjectTokenAuth, SandboxSearchBounds,
    SandboxSearchClass, SandboxSearchOrder, SandboxSearchResourceBounds, SandboxSearchSelectors,
    SandboxSearchSort, SandboxSearchTimestampBounds, SandboxSearchTotalRelation, SandboxState,
    SearchSandboxesOptions,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-search-jwt";
const PROJECT: &str = "synthetic-search-project";
const OLD: &str = "synthetic-search-token-old";
const NEW: &str = "synthetic-search-token-new";
const KEY: &str = "synthetic-search-api-key";
const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(60);
const MEDIA: &str = "Content-Type: application/json\r\n";

#[derive(Debug)]
struct Request {
    line: String,
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
}
async fn request(stream: &mut TcpStream) -> Request {
    timeout(WATCH, async {
        let mut bytes = Vec::new();
        let end = loop {
            let mut chunk = [0; 2048];
            let n = stream.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&chunk[..n]);
            assert!(bytes.len() < 131_072);
            if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let mut lines = std::str::from_utf8(&bytes[..end]).unwrap().split("\r\n");
        let line = lines.next().unwrap().to_owned();
        let mut headers = BTreeMap::<String, Vec<String>>::new();
        for line in lines.filter(|s| !s.is_empty()) {
            let (key, value) = line.split_once(':').unwrap();
            headers
                .entry(key.to_ascii_lowercase())
                .or_default()
                .push(value.trim().to_owned());
        }
        let len = headers
            .get("content-length")
            .map_or(0, |v| v[0].parse::<usize>().unwrap());
        assert!(len <= 65_536);
        while bytes.len() < end + len {
            let mut chunk = [0; 2048];
            let n = stream.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(bytes.len(), end + len);
        Request {
            line,
            headers,
            body: bytes[end..].to_vec(),
        }
    })
    .await
    .expect("request watchdog")
}
async fn accept(listener: &TcpListener) -> (TcpStream, Request) {
    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let req = request(&mut stream).await;
    (stream, req)
}
async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}
async fn reply(stream: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let _ = stream.write_all(body).await;
}
async fn exchange(listener: &TcpListener, token: &str) {
    let (mut stream, req) = accept(listener).await;
    assert_eq!(req.line, "POST /prefix/auth/token HTTP/1.1");
    assert_eq!(req.headers["authorization"], [format!("Bearer {JWT}")]);
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(body["project_id"], PROJECT);
    assert_eq!(body["subject_token"], JWT);
    reply(
        &mut stream,
        200,
        MEDIA,
        format!(r#"{{"access_token":"{token}","expires_in":120}}"#).as_bytes(),
    )
    .await;
}
async fn fixture() -> (TcpListener, String, ProjectReadClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    let client = ProjectReadClient::new(ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap());
    (listener, url, client)
}
fn get_headers(req: &Request, token: &str) {
    for (name, value) in [
        ("authorization", format!("Bearer {token}")),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
        (
            "user-agent",
            format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(req.headers.get(name), Some(&vec![value]), "{name}");
    }
    assert!(!req.headers.contains_key("content-type"));
    assert!(!req.headers.contains_key("transfer-encoding"));
    assert!(req.body.is_empty());
    assert!(!req.line.contains(JWT));
    assert!(!req.line.contains(PROJECT));
}
fn detail(status: &str) -> Value {
    json!({"id":"sb-region-west","name":"example","status":status,"class":"small","region_id":"","cpu":1.5,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"extra":{"x":1}})
}
fn page(items: Vec<Value>, cursor: Option<&str>) -> String {
    json!({"sandboxes":items,"total":9,"total_relation":"gte","next_cursor":cursor}).to_string()
}
async fn search(client: &ProjectReadClient) -> Result<crate::SandboxSearchPage, Error> {
    client
        .search_sandboxes_with_bounds(Default::default(), Default::default(), Default::default())
        .await
}

#[tokio::test]
async fn exact_full_query_matches_api_key_and_default_cursor_variants() {
    let (listener, url, client) = fixture().await;
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        let mut targets = Vec::new();
        for bearer in [OLD, KEY, OLD, OLD] {
            let (mut stream, req) = accept(&listener).await;
            get_headers(&req, bearer);
            targets.push(req.line);
            reply(
                &mut stream,
                200,
                MEDIA,
                page(vec![detail("running")], Some("/opaque+雪")).as_bytes(),
            )
            .await;
        }
        quiet(&listener).await;
        targets
    });
    let labels = BTreeMap::from([("a".to_string(), "é".to_string())]);
    let options = SearchSandboxesOptions {
        q: Some(" é/+\n"),
        image_ref: Some(""),
        image_ref_prefix: Some("a&b"),
        spot: Some(false),
        forked_from: Some("?"),
        name_prefix: Some("n %"),
        id_prefix: Some("#"),
        cursor: Some("/+雪"),
        limit: Some(200),
    };
    let selectors = SandboxSearchSelectors {
        states: Some(&[
            SandboxState::Creating,
            SandboxState::Started,
            SandboxState::Creating,
            SandboxState::Error,
        ]),
        sandbox_classes: Some(&[SandboxSearchClass::Macos, SandboxSearchClass::Linux]),
        regions: Some(&[" /雪", "r"]),
        sort: Some(SandboxSearchSort::LastActivityAt),
        order: Some(SandboxSearchOrder::Desc),
    };
    let bounds = SandboxSearchBounds {
        labels: Some(&labels),
        resources: SandboxSearchResourceBounds {
            min_cores: Some(1.5),
            max_cores: Some(2.0),
            min_memory_mib: Some(-3),
            max_memory_mib: Some(4),
            min_disk_mib: Some(5),
            max_disk_mib: Some(6),
        },
        timestamps: SandboxSearchTimestampBounds {
            created_start_at: Some("2024-01-01T00:00:00Z"),
            created_end_at: Some("2024-01-02T00:00:00Z"),
            updated_start_at: Some("2024-01-03T00:00:00Z"),
            updated_end_at: Some("2024-01-04T00:00:00Z"),
            last_activity_start_at: Some("2024-01-05T00:00:00Z"),
            last_activity_end_at: Some("2024-01-06T00:00:00Z"),
        },
    };
    let result = client
        .search_sandboxes_with_bounds(options.clone(), selectors.clone(), bounds.clone())
        .await
        .unwrap();
    assert_eq!(result.expose_next_cursor(), Some("/opaque+雪"));
    let key_client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url),
        },
        WATCH,
        65_536,
    )
    .unwrap();
    key_client
        .search_sandboxes_with_bounds(options, selectors, bounds)
        .await
        .unwrap();
    search(&client).await.unwrap();
    client
        .search_sandboxes_with_bounds(
            SearchSandboxesOptions {
                cursor: Some(""),
                limit: Some(1),
                ..Default::default()
            },
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    let targets = server.await.unwrap();
    assert_eq!(targets[0], targets[1]);
    assert_eq!(targets[0], "GET /prefix/sandboxes/search?q=+%C3%A9%2F%2B%0A&status=pending%2Cassigned%2Crunning%2Cfailed%2Clost&class=macos%2Clinux&region_ids=+%2F%E9%9B%AA%2Cr&image_ref=&image_ref_prefix=a%26b&labels=%7B%22a%22%3A%22%5Cu00e9%22%7D&spot=false&forked_from=%3F&min_cores=1.5e0&max_cores=2e0&min_memory_mib=-3&max_memory_mib=4&min_disk_mib=5&max_disk_mib=6&created_start_at=2024-01-01T00%3A00%3A00Z&created_end_at=2024-01-02T00%3A00%3A00Z&updated_start_at=2024-01-03T00%3A00%3A00Z&updated_end_at=2024-01-04T00%3A00%3A00Z&last_activity_start_at=2024-01-05T00%3A00%3A00Z&last_activity_end_at=2024-01-06T00%3A00%3A00Z&sort=last_activity_at&order=desc&name_prefix=n+%25&id_prefix=%23&cursor=%2F%2B%E9%9B%AA&limit=200 HTTP/1.1");
    assert_eq!(targets[2], "GET /prefix/sandboxes/search HTTP/1.1");
    assert_eq!(
        targets[3],
        "GET /prefix/sandboxes/search?cursor=&limit=1 HTTP/1.1"
    );
}

#[tokio::test]
async fn invalid_inputs_are_preflighted_without_any_exchange() {
    let (listener, _, client) = fixture().await;
    let empty = BTreeMap::new();
    let invalid = SandboxSearchBounds {
        labels: Some(&empty),
        resources: SandboxSearchResourceBounds {
            min_cores: Some(f64::NAN),
            ..Default::default()
        },
        timestamps: SandboxSearchTimestampBounds {
            created_start_at: Some("bad"),
            ..Default::default()
        },
    };
    let bad_selectors = SandboxSearchSelectors {
        states: Some(&[SandboxState::Unknown]),
        ..Default::default()
    };
    for limit in [0, 201] {
        assert_eq!(
            client
                .search_sandboxes_with_bounds(
                    SearchSandboxesOptions {
                        limit: Some(limit),
                        ..Default::default()
                    },
                    bad_selectors.clone(),
                    invalid.clone()
                )
                .await
                .unwrap_err(),
            Error::InvalidSearchLimit
        );
    }
    for selectors in [
        bad_selectors,
        SandboxSearchSelectors {
            states: Some(&[]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            sandbox_classes: Some(&[]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            regions: Some(&["a,b"]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            regions: Some(&[""]),
            ..Default::default()
        },
    ] {
        assert_eq!(
            client
                .search_sandboxes_with_bounds(Default::default(), selectors, invalid.clone())
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    let bad_key = BTreeMap::from([("".to_owned(), "v".to_owned())]);
    for bounds in [
        invalid,
        SandboxSearchBounds {
            labels: Some(&bad_key),
            ..Default::default()
        },
        SandboxSearchBounds {
            resources: SandboxSearchResourceBounds {
                max_cores: Some(f64::INFINITY),
                ..Default::default()
            },
            ..Default::default()
        },
        SandboxSearchBounds {
            resources: SandboxSearchResourceBounds {
                min_disk_mib: Some(9_007_199_254_740_992),
                ..Default::default()
            },
            ..Default::default()
        },
        SandboxSearchBounds {
            timestamps: SandboxSearchTimestampBounds {
                updated_end_at: Some("not-a-date"),
                ..Default::default()
            },
            ..Default::default()
        },
    ] {
        assert_eq!(
            client
                .search_sandboxes_with_bounds(Default::default(), Default::default(), bounds)
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    quiet(&listener).await;
}

#[tokio::test]
async fn lexical_total_projection_and_strict_envelopes() {
    let (listener, _, client) = fixture().await;
    let mut cases: Vec<(Vec<u8>, Option<Error>)> = Vec::new();
    for total in ["-0", "0", "9223372036854775807"] {
        cases.push((
            format!(
                r#"{{"sandboxes":[],"total":{total},"total_relation":"future","next_cursor":""}}"#
            )
            .into_bytes(),
            None,
        ));
    }
    for total in ["-1", "1.0", "1e0", "9223372036854775808", "null", "\"0\""] {
        cases.push((
            format!(r#"{{"sandboxes":[],"total":{total},"total_relation":"eq"}}"#).into_bytes(),
            Some(Error::InvalidResponse),
        ));
    }
    for body in [
        r#"{"sandboxes":[],"total_relation":"eq"}"#,
        r#"{"sandboxes":[],"total":0}"#,
        r#"{"sandboxes":[],"total":0,"total_relation":null}"#,
        r#"{"sandboxes":[],"total":0,"total_relation":"eq","next_cursor":1}"#,
        r#"{"sandboxes":[],"total":0,"total_relation":"eq","extra":{"x":1,"x":2}}"#,
        r#"{"sandboxes":[],"total":0,"total_relation":"eq"} true"#,
    ] {
        cases.push((body.as_bytes().to_vec(), Some(Error::InvalidResponse)));
    }
    cases.push((
        b"\xef\xbb\xbf{\"sandboxes\":[],\"total\":0,\"total_relation\":\"eq\"}".to_vec(),
        Some(Error::InvalidResponse),
    ));
    cases.push((
        b"{\"sandboxes\":[],\"total\":0,\"total_relation\":\"eq\",\"x\":\"\xff\"}".to_vec(),
        Some(Error::InvalidResponse),
    ));
    let nested = format!(
        r#"{{"sandboxes":[],"total":0,"total_relation":"eq","extra":{}0{}}}"#,
        "[".repeat(129),
        "]".repeat(129)
    );
    cases.push((nested.into_bytes(), Some(Error::InvalidResponse)));
    let expected: Vec<_> = cases.iter().map(|(_, e)| e.clone()).collect();
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        for (body, _) in cases {
            let (mut stream, req) = accept(&listener).await;
            assert_eq!(req.line, "GET /prefix/sandboxes/search HTTP/1.1");
            reply(&mut stream, 200, MEDIA, &body).await;
        }
        quiet(&listener).await;
    });
    for (index, error) in expected.into_iter().enumerate() {
        let result = search(&client).await;
        if let Some(error) = error {
            assert_eq!(result.unwrap_err(), error, "case {index}");
        } else {
            let result = result.unwrap();
            assert_eq!(result.total(), if index == 2 { i64::MAX } else { 0 });
            assert_eq!(result.expose_next_cursor(), Some(""));
            assert_eq!(result.total_relation(), SandboxSearchTotalRelation::Unknown);
            assert_eq!(result.expose_raw_total_relation(), "future");
        }
    }
    server.await.unwrap();
}

#[tokio::test]
async fn valid_states_and_item_count_are_projected_atomically() {
    let (listener, _, client) = fixture().await;
    let statuses = [
        "queued", "pending", "assigned", "booting", "running", "pausing", "paused", "stopping",
        "stopped", "deleting", "deleted", "failed", "lost", "future",
    ];
    let bodies = vec![
        page(statuses.iter().map(|s| detail(s)).collect(), None),
        page(vec![detail("running"); 200], Some("")),
        page(vec![detail("running"); 201], None),
        page(vec![detail("running"), json!({"id":""})], None),
    ];
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        for body in bodies {
            let (mut stream, _) = accept(&listener).await;
            reply(&mut stream, 200, MEDIA, body.as_bytes()).await;
        }
        quiet(&listener).await;
    });
    let result = search(&client).await.unwrap();
    assert_eq!(result.expose_next_cursor(), None);
    assert_eq!(result.total(), 9);
    assert_eq!(result.total_relation(), SandboxSearchTotalRelation::AtLeast);
    assert_eq!(
        result
            .expose_items()
            .iter()
            .map(|v| v.state)
            .collect::<Vec<_>>(),
        [
            SandboxState::Queued,
            SandboxState::Creating,
            SandboxState::Creating,
            SandboxState::Starting,
            SandboxState::Started,
            SandboxState::Pausing,
            SandboxState::Paused,
            SandboxState::Stopping,
            SandboxState::Stopped,
            SandboxState::Destroying,
            SandboxState::Destroyed,
            SandboxState::Error,
            SandboxState::Error,
            SandboxState::Unknown
        ]
    );
    assert_eq!(result.expose_items()[0].id, "sb-region-west");
    assert_eq!(result.expose_items()[0].region_id, "region-west");
    assert_eq!(result.expose_items()[0].extra["extra"], json!({"x": 1}));
    assert_eq!(search(&client).await.unwrap().expose_items().len(), 200);
    assert_eq!(search(&client).await.unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(search(&client).await.unwrap_err(), Error::InvalidResponse);
    server.await.unwrap();
}

#[tokio::test]
async fn streamed_body_boundary_and_header_rejection() {
    let (listener, _, client) = fixture().await;
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        for (len, misleading) in [
            (65_536, false),
            (65_537, false),
            (65_536, true),
            (65_537, true),
        ] {
            let (mut stream, _) = accept(&listener).await;
            let base = r#"{"sandboxes":[],"total":0,"total_relation":"eq","extra":""}"#;
            let body = base.replacen(
                "\"\"}",
                &format!("\"{}\"}}", "x".repeat(len - base.len())),
                1,
            );
            assert_eq!(body.len(), len);
            let length = if misleading {
                "Content-Length: 1\r\n"
            } else {
                ""
            };
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{length}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
            for chunk in body.as_bytes().chunks(1024) {
                let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
                frame.extend_from_slice(chunk);
                frame.extend_from_slice(b"\r\n");
                if stream.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
        for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json; invalid\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
            let (mut stream, _) = accept(&listener).await;
            reply(&mut stream, 200, headers, page(vec![], None).as_bytes()).await;
        }
        quiet(&listener).await;
    });
    let (observed, received) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(observed));
    assert!(search(&client).await.is_ok());
    timeout(WATCH, received).await.unwrap().unwrap();
    assert_eq!(search(&client).await.unwrap_err(), Error::ResponseTooLarge);
    assert!(search(&client).await.is_ok());
    assert_eq!(search(&client).await.unwrap_err(), Error::ResponseTooLarge);
    for _ in 0..6 {
        assert_eq!(search(&client).await.unwrap_err(), Error::InvalidResponse);
    }
    server.await.unwrap();
}

#[tokio::test]
async fn stalled_unauthorized_replays_identical_filtered_query_only_for_new_token() {
    for (fresh, replay) in [(NEW, true), (OLD, false)] {
        let (listener, url, client) = fixture().await;
        let server = tokio::spawn(async move {
            exchange(&listener, OLD).await;
            let (mut first, first_req) = accept(&listener).await;
            first
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 10000\r\n\r\nunread")
                .await
                .unwrap();
            exchange(&listener, fresh).await;
            let second_req = if replay {
                let (mut stream, req) = accept(&listener).await;
                reply(&mut stream, 200, MEDIA, page(vec![], Some("")).as_bytes()).await;
                Some(req)
            } else {
                None
            };
            quiet(&listener).await;
            drop(first);
            (first_req, second_req)
        });
        let labels = BTreeMap::from([("a".to_string(), "é".to_string())]);
        let options = SearchSandboxesOptions {
            q: Some(" é/+\n"),
            image_ref: Some(""),
            image_ref_prefix: Some("a&b"),
            spot: Some(false),
            forked_from: Some("?"),
            name_prefix: Some("n %"),
            id_prefix: Some("#"),
            cursor: Some("/+雪"),
            limit: Some(200),
        };
        let selectors = SandboxSearchSelectors {
            states: Some(&[
                SandboxState::Creating,
                SandboxState::Started,
                SandboxState::Creating,
                SandboxState::Error,
            ]),
            sandbox_classes: Some(&[SandboxSearchClass::Macos, SandboxSearchClass::Linux]),
            regions: Some(&[" /雪", "r"]),
            sort: Some(SandboxSearchSort::LastActivityAt),
            order: Some(SandboxSearchOrder::Desc),
        };
        let bounds = SandboxSearchBounds {
            labels: Some(&labels),
            resources: SandboxSearchResourceBounds {
                min_cores: Some(1.5),
                max_cores: Some(2.0),
                min_memory_mib: Some(-3),
                max_memory_mib: Some(4),
                min_disk_mib: Some(5),
                max_disk_mib: Some(6),
            },
            timestamps: SandboxSearchTimestampBounds {
                created_start_at: Some("2024-01-01T00:00:00Z"),
                created_end_at: Some("2024-01-02T00:00:00Z"),
                updated_start_at: Some("2024-01-03T00:00:00Z"),
                updated_end_at: Some("2024-01-04T00:00:00Z"),
                last_activity_start_at: Some("2024-01-05T00:00:00Z"),
                last_activity_end_at: Some("2024-01-06T00:00:00Z"),
            },
        };
        let result = timeout(
            WATCH,
            client.search_sandboxes_with_bounds(options, selectors, bounds),
        )
        .await
        .unwrap();
        if replay {
            assert_eq!(result.unwrap().expose_next_cursor(), Some(""));
        } else {
            assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 401 });
        }
        for text in [format!("{client:?}"), format!("{:?}", client.clone())] {
            for secret in [JWT, PROJECT, OLD, NEW, url.as_str(), "é/+"] {
                assert!(!text.contains(secret));
            }
        }
        let (first, second) = server.await.unwrap();
        assert_eq!(first.line, "GET /prefix/sandboxes/search?q=+%C3%A9%2F%2B%0A&status=pending%2Cassigned%2Crunning%2Cfailed%2Clost&class=macos%2Clinux&region_ids=+%2F%E9%9B%AA%2Cr&image_ref=&image_ref_prefix=a%26b&labels=%7B%22a%22%3A%22%5Cu00e9%22%7D&spot=false&forked_from=%3F&min_cores=1.5e0&max_cores=2e0&min_memory_mib=-3&max_memory_mib=4&min_disk_mib=5&max_disk_mib=6&created_start_at=2024-01-01T00%3A00%3A00Z&created_end_at=2024-01-02T00%3A00%3A00Z&updated_start_at=2024-01-03T00%3A00%3A00Z&updated_end_at=2024-01-04T00%3A00%3A00Z&last_activity_start_at=2024-01-05T00%3A00%3A00Z&last_activity_end_at=2024-01-06T00%3A00%3A00Z&sort=last_activity_at&order=desc&name_prefix=n+%25&id_prefix=%23&cursor=%2F%2B%E9%9B%AA&limit=200 HTTP/1.1");
        get_headers(&first, OLD);
        if let Some(second) = second {
            get_headers(&second, NEW);
            assert_eq!(first.line, second.line);
            let mut a = first.headers.clone();
            let mut b = second.headers.clone();
            a.remove("authorization");
            b.remove("authorization");
            assert_eq!(a, b);
            assert_eq!(first.body, second.body);
        }
    }
}

#[tokio::test]
async fn filtered_error_statuses_are_terminal_and_unread() {
    for status in [404, 501, 503] {
        let (listener, url, client) = fixture().await;
        let server = tokio::spawn(async move {
            exchange(&listener, OLD).await;
            let (mut stream, req) = accept(&listener).await;
            assert_eq!(req.line, "GET /prefix/sandboxes/search?q=kept HTTP/1.1");
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: 10000\r\n\r\n{{\"code\":\"SEARCH_NOT_CONFIGURED\"}}").as_bytes()).await.unwrap();
            quiet(&listener).await;
            drop(stream);
        });
        let error = timeout(
            WATCH,
            client.search_sandboxes_with_bounds(
                SearchSandboxesOptions {
                    q: Some("kept"),
                    ..Default::default()
                },
                Default::default(),
                Default::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        for text in [format!("{error}"), format!("{error:?}")] {
            for secret in [
                JWT,
                PROJECT,
                OLD,
                url.as_str(),
                "kept",
                "SEARCH_NOT_CONFIGURED",
            ] {
                assert!(!text.contains(secret));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn refresh_error_and_second_unauthorized_are_terminal() {
    for refresh_failure in [true, false] {
        let (listener, _, client) = fixture().await;
        let server = tokio::spawn(async move {
            exchange(&listener, OLD).await;
            let (mut first, _) = accept(&listener).await;
            reply(&mut first, 401, "", b"").await;
            if refresh_failure {
                let (mut stream, req) = accept(&listener).await;
                assert_eq!(req.line, "POST /prefix/auth/token HTTP/1.1");
                reply(&mut stream, 503, MEDIA, b"{}").await;
            } else {
                exchange(&listener, NEW).await;
                let (mut stream, req) = accept(&listener).await;
                get_headers(&req, NEW);
                reply(&mut stream, 401, "", b"").await;
            }
            quiet(&listener).await;
        });
        assert_eq!(
            search(&client).await.unwrap_err(),
            Error::HttpStatus {
                status: if refresh_failure { 503 } else { 401 }
            }
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn stalled_success_body_obeys_existing_single_deadline() {
    let (listener, url, _) = fixture().await;
    let auth = ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap();
    let client = ProjectReadClient::new_with_timeout_for_test(auth, Duration::from_millis(150));
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        let (mut stream, req) = accept(&listener).await;
        assert_eq!(req.line, "GET /prefix/sandboxes/search HTTP/1.1");
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10000\r\n\r\n{").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        quiet(&listener).await;
    });
    assert_eq!(search(&client).await.unwrap_err(), Error::Timeout);
    server.await.unwrap();
}

#[tokio::test]
async fn root_only_lexical_mode_and_ignored_extras() {
    let (listener, _, client) = fixture().await;
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        let (mut stream, _) = accept(&listener).await;
        let body = br#"{"sandboxes":[],"total":-0,"total_relation":"eq","extra":{"total":1e0,"nested":{"total":-0}}}"#;
        reply(&mut stream, 200, MEDIA, body).await;
        quiet(&listener).await;
    });
    let result = search(&client).await.unwrap();
    assert_eq!(result.total(), 0);
    assert_eq!(result.total_relation(), SandboxSearchTotalRelation::Exact);
    assert_eq!(result.expose_next_cursor(), None);
    server.await.unwrap();
}

#[tokio::test]
async fn public_preflight_traces_actual_order_and_short_circuit() {
    use crate::sandbox_filtered_search::SEARCH_VALIDATION_TRACE;
    let (listener, _, client) = fixture().await;
    let empty = BTreeMap::new();
    for stage in 0..5 {
        SEARCH_VALIDATION_TRACE.with(|t| t.borrow_mut().clear());
        let result = client
            .search_sandboxes_with_bounds(
                SearchSandboxesOptions {
                    limit: (stage == 0).then_some(0),
                    ..Default::default()
                },
                SandboxSearchSelectors {
                    states: (stage <= 1).then_some(&[SandboxState::Unknown][..]),
                    ..Default::default()
                },
                SandboxSearchBounds {
                    labels: (stage <= 2).then_some(&empty),
                    resources: SandboxSearchResourceBounds {
                        min_cores: (stage <= 3).then_some(f64::NAN),
                        ..Default::default()
                    },
                    timestamps: SandboxSearchTimestampBounds {
                        created_start_at: Some("bad"),
                        ..Default::default()
                    },
                },
            )
            .await;
        assert_eq!(
            result.unwrap_err(),
            if stage == 0 {
                Error::InvalidSearchLimit
            } else {
                Error::InvalidConfig
            }
        );
        SEARCH_VALIDATION_TRACE.with(|t| {
            assert_eq!(
                &*t.borrow(),
                &["limit", "selectors", "labels", "resources", "timestamps"][..=stage]
            )
        });
    }
    quiet(&listener).await;
}

// Public search uses the same controlled real-I/O deadline harness as project reads.
mod deadlines {
    use crate::{Error, ProjectReadClient, ProjectTokenAuth};
    use std::{
        future::{poll_fn, Future},
        task::Poll,
        time::{Duration, Instant as WallInstant},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::mpsc,
        task::JoinHandle,
    };

    const WATCHDOG: Duration = Duration::from_secs(5);
    const JWT: &str = "inert-deadline-jwt";
    const BUDGET: &str = r#"{"sandboxes":[],"total":0,"total_relation":"eq"}"#;

    async fn guarded<T>(future: impl Future<Output = T>) -> T {
        let (stop, stopped) = std::sync::mpsc::channel();
        let (fired, alarm) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            if stopped.recv_timeout(WATCHDOG).is_err() {
                let _ = fired.send(());
            }
        });
        let result = tokio::select! { value = future => Some(value), _ = alarm => None };
        let _ = stop.send(());
        thread.join().unwrap();
        result.expect("fixture watchdog expired")
    }

    struct Fixture {
        url: String,
        requests: mpsc::UnboundedReceiver<(String, TcpStream)>,
        server: JoinHandle<()>,
        runnable: JoinHandle<()>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
            self.runnable.abort();
        }
    }
    impl Fixture {
        async fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/deadline-prefix", listener.local_addr().unwrap());
            let (tx, requests) = mpsc::unbounded_channel();
            let server = tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let mut bytes = Vec::new();
                        loop {
                            let mut chunk = [0; 4096];
                            let n = stream.read(&mut chunk).await.unwrap();
                            if n == 0 {
                                return;
                            }
                            bytes.extend_from_slice(&chunk[..n]);
                            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = std::str::from_utf8(&bytes[..end]).unwrap();
                                let length = head
                                    .lines()
                                    .filter_map(|l| l.split_once(':'))
                                    .find_map(|(n, v)| {
                                        n.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().unwrap())
                                    })
                                    .unwrap_or(0);
                                if bytes.len() >= end + 4 + length {
                                    let _ = tx.send((String::from_utf8(bytes).unwrap(), stream));
                                    return;
                                }
                            }
                        }
                    });
                }
            });
            let runnable = tokio::spawn(async {
                loop {
                    tokio::task::yield_now().await;
                }
            });
            Self {
                url,
                requests,
                server,
                runnable,
            }
        }
        fn auth(&self) -> ProjectTokenAuth {
            ProjectTokenAuth::new(&self.url, JWT, "inert-project").unwrap()
        }
        async fn next(&mut self, route: &str, bearer: &str) -> TcpStream {
            let start = WallInstant::now();
            loop {
                if let Ok((request, stream)) = self.requests.try_recv() {
                    assert_eq!(request.lines().next().unwrap(), route);
                    assert!(request
                        .to_ascii_lowercase()
                        .contains(&format!("authorization: bearer {bearer}\r\n")));
                    return stream;
                }
                assert!(start.elapsed() < WATCHDOG, "request watchdog: {route}");
                tokio::task::yield_now().await;
            }
        }
        async fn finish<T>(&mut self, task: JoinHandle<T>) -> T {
            let start = WallInstant::now();
            loop {
                assert!(
                    self.requests.try_recv().is_err(),
                    "unexpected follow-up request"
                );
                if task.is_finished() {
                    return task.await.unwrap();
                }
                assert!(start.elapsed() < WATCHDOG, "completion watchdog");
                tokio::task::yield_now().await;
            }
        }
        async fn quiet(&mut self) {
            for _ in 0..200 {
                tokio::task::yield_now().await;
                assert!(
                    self.requests.try_recv().is_err(),
                    "unexpected follow-up request"
                );
            }
        }
    }
    async fn reply(stream: &mut TcpStream, status: u16, body: &str) {
        let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = stream.write_all(response.as_bytes()).await;
    }
    fn token(text: &str) -> String {
        format!(r#"{{"access_token":"{text}","expires_in":3600}}"#)
    }
    fn client(auth: &ProjectTokenAuth) -> ProjectReadClient {
        ProjectReadClient::new_with_timeout_for_test(auth.clone(), Duration::from_secs(10))
    }
    fn read(client: &ProjectReadClient) -> JoinHandle<Result<crate::SandboxSearchPage, Error>> {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .search_sandboxes_with_bounds(
                    Default::default(),
                    Default::default(),
                    Default::default(),
                )
                .await
        })
    }
    async fn initial(
        f: &mut Fixture,
        c: &ProjectReadClient,
    ) -> JoinHandle<Result<crate::SandboxSearchPage, Error>> {
        let task = read(c);
        let mut exchange = f
            .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
            .await;
        reply(&mut exchange, 200, &token("project-one")).await;
        task
    }
    async fn successful_reuse(f: &mut Fixture, c: &ProjectReadClient, expected: &str) {
        let task = read(c);
        let mut get = f
            .next("GET /deadline-prefix/sandboxes/search HTTP/1.1", expected)
            .await;
        reply(&mut get, 200, BUDGET).await;
        assert!(f.finish(task).await.is_ok());
        f.quiet().await;
    }

    #[tokio::test(start_paused = true)]
    async fn queued_provider_lock_is_in_budget_and_clone_survives_timeout() {
        let mut f = Fixture::new().await;
        let auth = f.auth();
        let (observed, release) = auth.observe_body_for_test();
        let other = auth.clone();
        let holder = tokio::spawn(async move { other.get_token().await });
        let mut exchange = f
            .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
            .await;
        reply(&mut exchange, 200, &token("project-one")).await;
        guarded(observed).await.unwrap(); // Actual body read while holding the provider mutex.
        let c = client(&auth);
        let mut operation = Box::pin(c.search_sandboxes_with_bounds(
            Default::default(),
            Default::default(),
            Default::default(),
        ));
        let pending = poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx))).await;
        assert!(
            pending.is_pending(),
            "operation must first queue behind the lock"
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(matches!(operation.await, Err(Error::Timeout)));
        f.quiet().await;
        release.send(()).unwrap();
        assert!(f.finish(holder).await.is_ok());
        successful_reuse(&mut f, &c.clone(), "project-one").await;
    }

    #[tokio::test(start_paused = true)]
    async fn exchange_get_and_refresh_share_deadline() {
        let mut f = Fixture::new().await;
        let auth = f.auth();
        let c = client(&auth);
        let task = read(&c);
        let mut exchange = f
            .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
            .await;
        tokio::time::advance(Duration::from_secs(3)).await;
        reply(&mut exchange, 200, &token("project-one")).await;
        let mut get = f
            .next(
                "GET /deadline-prefix/sandboxes/search HTTP/1.1",
                "project-one",
            )
            .await;
        tokio::time::advance(Duration::from_secs(3)).await;
        reply(&mut get, 401, "unread").await;
        let mut refresh = f
            .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
            .await;
        tokio::time::advance(Duration::from_secs(4)).await;
        reply(&mut refresh, 200, &token("project-two")).await;
        assert!(matches!(f.finish(task).await, Err(Error::Timeout)));
        f.quiet().await; // In particular no retry GET.
        successful_reuse(&mut f, &c.clone(), "project-one").await;
    }

    #[tokio::test(start_paused = true)]
    async fn ready_refresh_at_deadline_cannot_start_retry() {
        let mut f = Fixture::new().await;
        let auth = f.auth();
        let c = client(&auth);
        let (observed, ready) = tokio::sync::oneshot::channel();
        let (release, barrier) = tokio::sync::oneshot::channel();
        crate::project_read_client::REFRESH_READY_BARRIER
            .with(|slot| *slot.borrow_mut() = Some((observed, barrier)));

        // The operation is manually polled, so neither advancing the clock nor
        // releasing the barrier can schedule it before both conditions hold.
        let mut operation = Box::pin(c.search_sandboxes_with_bounds(
            Default::default(),
            Default::default(),
            Default::default(),
        ));
        let pending = poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx))).await;
        assert!(pending.is_pending());
        let exchange_request = poll_fn(|cx| {
            let result = operation.as_mut().poll(cx);
            assert!(result.is_pending(), "operation finished before exchange");
            match f.requests.try_recv() {
                Ok(request) => Poll::Ready(request),
                Err(_) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        });
        let (request, mut exchange) = guarded(exchange_request).await;
        assert_eq!(
            request.lines().next().unwrap(),
            "POST /deadline-prefix/auth/token HTTP/1.1"
        );
        assert!(request
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {JWT}\r\n")));
        reply(&mut exchange, 200, &token("project-one")).await;
        let get = poll_fn(|cx| {
            let result = operation.as_mut().poll(cx);
            assert!(result.is_pending(), "operation finished before GET1");
            match f.requests.try_recv() {
                Ok(request) => Poll::Ready(request),
                Err(_) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        });
        let (request, mut first) = guarded(get).await;
        assert_eq!(
            request.lines().next().unwrap(),
            "GET /deadline-prefix/sandboxes/search HTTP/1.1"
        );
        reply(&mut first, 401, "unread").await;
        let refresh_request = poll_fn(|cx| {
            let result = operation.as_mut().poll(cx);
            assert!(result.is_pending(), "operation finished before refresh");
            match f.requests.try_recv() {
                Ok(request) => Poll::Ready(request),
                Err(_) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        });
        let (request, mut refresh) = guarded(refresh_request).await;
        assert_eq!(
            request.lines().next().unwrap(),
            "POST /deadline-prefix/auth/token HTTP/1.1"
        );
        reply(&mut refresh, 200, &token("project-two")).await;
        let mut ready = Box::pin(ready);
        guarded(poll_fn(|cx| {
            let result = operation.as_mut().poll(cx);
            assert!(
                result.is_pending(),
                "refresh barrier must suspend the operation"
            );
            match ready.as_mut().poll(cx) {
                Poll::Ready(value) => {
                    value.unwrap();
                    Poll::Ready(())
                }
                Poll::Pending => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }))
        .await;
        // Release a completed refresh. Its test-only boundary advances the paused
        // clock within the same poll that returns the completed phase, exercising
        // the post-poll check rather than just the initial expired-deadline check.
        release.send(Duration::from_secs(10)).unwrap();
        assert!(matches!(operation.await, Err(Error::Timeout)));
        f.quiet().await;
        successful_reuse(&mut f, &c.clone(), "project-two").await;
    }

    #[tokio::test(start_paused = true)]
    async fn successful_projection_at_deadline_is_timeout() {
        let mut f = Fixture::new().await;
        let auth = f.auth();
        let c = client(&auth);
        let (observed, completed) = tokio::sync::oneshot::channel();
        crate::project_read_client::PROJECTION_COMPLETE_OBSERVER.with(|slot| {
            *slot.borrow_mut() = Some((observed, Duration::from_secs(10)));
        });
        let task = initial(&mut f, &c).await;
        let mut get = f
            .next(
                "GET /deadline-prefix/sandboxes/search HTTP/1.1",
                "project-one",
            )
            .await;
        reply(&mut get, 200, BUDGET).await;
        // The observer runs only after the real parser and projector succeeded, and
        // advances the paused clock to equality in the same poll as completion.
        guarded(completed).await.unwrap();
        assert!(matches!(f.finish(task).await, Err(Error::Timeout)));
        f.quiet().await;
    }

    #[tokio::test(start_paused = true)]
    async fn retry_body_is_inside_original_deadline_after_prior_phases() {
        let mut f = Fixture::new().await;
        let auth = f.auth();
        let c = client(&auth);
        let task = read(&c);
        let mut exchange = f
            .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        reply(&mut exchange, 200, &token("project-one")).await;
        let mut first = f
            .next(
                "GET /deadline-prefix/sandboxes/search HTTP/1.1",
                "project-one",
            )
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        reply(&mut first, 401, "unread").await;
        let mut refresh = f
            .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
            .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        reply(&mut refresh, 200, &token("project-two")).await;
        let mut retry = f
            .next(
                "GET /deadline-prefix/sandboxes/search HTTP/1.1",
                "project-two",
            )
            .await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
        retry.write_all(format!("HTTP/1.1 200 Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", BUDGET.len()).as_bytes()).await.unwrap();
        retry.write_all(&BUDGET.as_bytes()[..1]).await.unwrap();
        guarded(rx).await.unwrap(); // Actual retry body chunk was consumed.
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(matches!(f.finish(task).await, Err(Error::Timeout)));
        let _ = retry.write_all(&BUDGET.as_bytes()[1..]).await;
        f.quiet().await;
        successful_reuse(&mut f, &c.clone(), "project-two").await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_observed_first_get_before_401_does_not_refresh() {
        let mut f = Fixture::new().await;
        let auth = f.auth();
        let c = client(&auth);
        let task = initial(&mut f, &c).await;
        let mut first = f
            .next(
                "GET /deadline-prefix/sandboxes/search HTTP/1.1",
                "project-one",
            )
            .await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        reply(&mut first, 401, "unread").await;
        f.quiet().await;
        successful_reuse(&mut f, &c.clone(), "project-one").await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_during_observed_refresh_releases_lock_and_does_not_retry() {
        let mut f = Fixture::new().await;
        let auth = f.auth();
        let c = client(&auth);
        let task = initial(&mut f, &c).await;
        let mut first = f
            .next(
                "GET /deadline-prefix/sandboxes/search HTTP/1.1",
                "project-one",
            )
            .await;
        let (observed, release) = auth.observe_body_for_test();
        reply(&mut first, 401, "unread").await;
        let mut refresh = f
            .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
            .await;
        reply(&mut refresh, 200, &token("project-two")).await;
        guarded(observed).await.unwrap(); // Refresh has read an actual body chunk under the lock.
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let _ = release.send(());
        f.quiet().await;
        successful_reuse(&mut f, &c.clone(), "project-one").await;
    }
}
