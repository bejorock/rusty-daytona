use super::*;
use crate::{
    DaytonaClient, DaytonaConfig, SandboxSearchBounds, SandboxSearchClass, SandboxSearchOrder,
    SandboxSearchResourceBounds, SandboxSearchSelectors, SandboxSearchSort,
    SandboxSearchTimestampBounds, SandboxSearchTotalRelation, SandboxState, SearchSandboxesOptions,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const KEY: &str = "synthetic-label-key-secret";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, url)
}

fn client(url: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url.into()),
        },
        WATCH,
        65_536,
    )
    .unwrap()
}

async fn accept(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut buf = [0; 1024];
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        request.extend_from_slice(&buf[..n]);
    }
    (stream, String::from_utf8(request).unwrap())
}

async fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    stream
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
}

async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}

fn detail(id: &str, status: &str) -> Value {
    json!({"id":id,"name":"example","status":status,"class":"small","region_id":"r","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]})
}

fn page(items: Vec<Value>) -> String {
    json!({"sandboxes":items,"total":9,"total_relation":"gte","next_cursor":"cursor-secret"})
        .to_string()
}

fn assert_headers(request: &str) {
    let headers = request.to_ascii_lowercase();
    for header in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(headers.contains(&format!("\r\n{header}\r\n")));
    }
    assert!(request.ends_with("\r\n\r\n"));
    assert!(!headers.contains("content-length:"));
}

fn assert_safe(error: &crate::Error, secrets: &[&str]) {
    for text in [format!("{error:?}"), format!("{error}")] {
        for secret in secrets {
            assert!(!text.contains(secret));
        }
    }
}

#[test]
fn python_ascii_json_and_validation() {
    assert_eq!(labels_query_value(None).unwrap(), None);
    assert_eq!(
        labels_query_value(Some(&BTreeMap::new())),
        Err(crate::Error::InvalidConfig)
    );
    let labels = BTreeMap::from([
        ("é😀".into(), "% +\n\0\u{7f}".into()),
        ("name".into(), "".into()),
    ]);
    assert_eq!(
        labels_query_value(Some(&labels)).unwrap().unwrap(),
        r#"{"name":"","\u00e9\ud83d\ude00":"% +\n\u0000\u007f"}"#
    );
    let all = (0u8..=127).map(char::from).collect::<String>();
    let map = BTreeMap::from([("all".to_owned(), all.clone())]);
    let encoded = labels_query_value(Some(&map)).unwrap().unwrap();
    assert!(encoded.is_ascii());
    assert!(encoded.contains(r#"\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r"#));
    assert!(encoded.contains(r#"\""#));
    assert!(encoded.contains(r#"\\"#));
    assert!(encoded.contains(r#"\u007f"#));
    let parsed: BTreeMap<String, String> = serde_json::from_str(&encoded).unwrap();
    assert_eq!(parsed["all"], all);
    assert_eq!(
        labels_query_value(Some(&BTreeMap::from([("".into(), "secret".into())]))),
        Err(crate::Error::InvalidConfig)
    );
}

#[tokio::test]
async fn combined_public_wire_and_page() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept(&listener).await;
        let target = request
            .lines()
            .next()
            .unwrap()
            .strip_prefix("GET ")
            .unwrap()
            .strip_suffix(" HTTP/1.1")
            .unwrap();
        assert_eq!(target, "/prefix/sandboxes/search?q=query+%2B&status=running&class=linux&region_ids=us&image_ref=img&image_ref_prefix=pre&labels=%7B%22name%22%3A%22%22%2C%22%5Cu00e9%5Cud83d%5Cude00%22%3A%22%25+%2B%5Cn%5Cu0000%5Cu007f%22%7D&spot=false&forked_from=parent&min_cores=2.5e0&min_memory_mib=-3&created_start_at=2024-02-29t12%3A34%3A56%2B05%3A30&sort=name&order=desc&name_prefix=n&id_prefix=i&cursor=c&limit=4");
        assert_headers(&request);
        let parsed = reqwest::Url::parse(&format!("http://localhost{target}")).unwrap();
        let values: Vec<_> = parsed
            .query_pairs()
            .filter(|(key, _)| key == "labels")
            .map(|(_, value)| value.into_owned())
            .collect();
        assert_eq!(values.len(), 1);
        let decoded: BTreeMap<String, String> = serde_json::from_str(&values[0]).unwrap();
        assert_eq!(
            decoded,
            BTreeMap::from([
                ("name".into(), "".into()),
                ("é😀".into(), "% +\n\0\u{7f}".into())
            ])
        );
        respond(
            &mut stream,
            "200 OK",
            "application/json",
            &page(vec![
                detail("first", "running"),
                detail("second", "future-state"),
            ]),
        )
        .await;
        no_extra(&listener).await;
    });
    let mut labels = BTreeMap::new();
    labels.insert("é😀".into(), "% +\n\0\u{7f}".into());
    labels.insert("name".into(), "".into());
    let bounds = SandboxSearchBounds {
        labels: Some(&labels),
        resources: SandboxSearchResourceBounds {
            min_cores: Some(2.5),
            min_memory_mib: Some(-3),
            ..Default::default()
        },
        timestamps: SandboxSearchTimestampBounds {
            created_start_at: Some("2024-02-29t12:34:56+05:30"),
            ..Default::default()
        },
    };
    assert_eq!(format!("{bounds:?}"), "SandboxSearchBounds([REDACTED])");
    assert_eq!(
        format!("{:?}", SandboxSearchBounds::default()),
        "SandboxSearchBounds([REDACTED])"
    );
    let result = client(&url)
        .search_sandboxes_with_bounds(
            SearchSandboxesOptions {
                q: Some("query +"),
                image_ref: Some("img"),
                image_ref_prefix: Some("pre"),
                spot: Some(false),
                forked_from: Some("parent"),
                name_prefix: Some("n"),
                id_prefix: Some("i"),
                cursor: Some("c"),
                limit: Some(4),
            },
            SandboxSearchSelectors {
                states: Some(&[SandboxState::Started]),
                sandbox_classes: Some(&[SandboxSearchClass::Linux]),
                regions: Some(&["us"]),
                sort: Some(SandboxSearchSort::Name),
                order: Some(SandboxSearchOrder::Desc),
            },
            bounds,
        )
        .await
        .unwrap();
    assert_eq!(
        result
            .expose_items()
            .iter()
            .map(|v| v.id.as_str())
            .collect::<Vec<_>>(),
        ["first", "second"]
    );
    assert_eq!(result.expose_items()[0].state, SandboxState::Started);
    assert_eq!(result.expose_items()[1].state, SandboxState::Unknown);
    assert_eq!(result.total(), 9);
    assert_eq!(result.total_relation(), SandboxSearchTotalRelation::AtLeast);
    assert_eq!(result.expose_next_cursor(), Some("cursor-secret"));
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn legacy_equivalence_omission_and_special_strings() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let mut targets = Vec::new();
        for _ in 0..5 {
            let (mut stream, request) = accept(&listener).await;
            assert_headers(&request);
            targets.push(request.lines().next().unwrap().to_owned());
            respond(&mut stream, "200 OK", "application/json", &page(vec![])).await;
        }
        assert_eq!(targets[0], "GET /prefix/sandboxes/search HTTP/1.1");
        assert_eq!(targets[1], targets[2]);
        assert_eq!(targets[1], "GET /prefix/sandboxes/search?q=x+%2B&status=running&spot=true&sort=name&cursor=%25&limit=2 HTTP/1.1");
        assert_eq!(targets[3], targets[4]);
        assert_eq!(targets[3], "GET /prefix/sandboxes/search?labels=%7B%22+%22%3A%22%22%2C%22name%22%3A%22%5C%22%5C%5C%5Cb%5Cf%5Ct%5Cr%22%7D HTTP/1.1");
        no_extra(&listener).await;
    });
    let c = client(&url);
    c.search_sandboxes_with_bounds(Default::default(), Default::default(), Default::default())
        .await
        .unwrap();
    let options = SearchSandboxesOptions {
        q: Some("x +"),
        spot: Some(true),
        cursor: Some("%"),
        limit: Some(2),
        ..Default::default()
    };
    let selectors = SandboxSearchSelectors {
        states: Some(&[SandboxState::Started]),
        sort: Some(SandboxSearchSort::Name),
        ..Default::default()
    };
    c.search_sandboxes_with_selectors(options.clone(), selectors.clone())
        .await
        .unwrap();
    c.search_sandboxes_with_bounds(options, selectors, Default::default())
        .await
        .unwrap();
    let labels = BTreeMap::from([
        ("name".to_owned(), "\"\\\u{8}\u{c}\t\r".to_owned()),
        (" ".to_owned(), "".to_owned()),
    ]);
    let bounds = SandboxSearchBounds {
        labels: Some(&labels),
        ..Default::default()
    };
    for _ in 0..2 {
        c.search_sandboxes_with_bounds(Default::default(), Default::default(), bounds.clone())
            .await
            .unwrap();
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn invalid_labels_fail_without_io_and_are_redacted() {
    let (listener, url) = listener().await;
    let c = client(&url);
    let empty = BTreeMap::new();
    let invalid_key = BTreeMap::from([
        ("".to_owned(), "label-value-secret".to_owned()),
        ("label-key-secret".to_owned(), "x".to_owned()),
    ]);
    for labels in [&empty, &invalid_key] {
        let bounds = SandboxSearchBounds {
            labels: Some(labels),
            ..Default::default()
        };
        let err = c
            .search_sandboxes_with_bounds(Default::default(), Default::default(), bounds.clone())
            .await
            .unwrap_err();
        assert_eq!(err, crate::Error::InvalidConfig);
        assert_safe(&err, &[KEY, &url, "label-value-secret", "label-key-secret"]);
        let err = c
            .search_sandboxes_with_bounds(
                SearchSandboxesOptions {
                    limit: Some(0),
                    ..Default::default()
                },
                SandboxSearchSelectors {
                    regions: Some(&[]),
                    ..Default::default()
                },
                bounds,
            )
            .await
            .unwrap_err();
        assert_eq!(err, crate::Error::InvalidSearchLimit);
    }
    let competing = SandboxSearchBounds {
        labels: Some(&invalid_key),
        resources: SandboxSearchResourceBounds {
            min_cores: Some(f64::NAN),
            ..Default::default()
        },
        timestamps: SandboxSearchTimestampBounds {
            created_start_at: Some("invalid-timestamp-secret"),
            ..Default::default()
        },
    };
    for selectors in [
        SandboxSearchSelectors::default(),
        SandboxSearchSelectors {
            regions: Some(&[]),
            ..Default::default()
        },
    ] {
        let err = c
            .search_sandboxes_with_bounds(Default::default(), selectors, competing.clone())
            .await
            .unwrap_err();
        assert_eq!(err, crate::Error::InvalidConfig);
        assert_safe(
            &err,
            &[KEY, &url, "label-value-secret", "invalid-timestamp-secret"],
        );
    }
    // Identical errors cannot establish the stage ordering; integration's test seam does that.
    no_extra(&listener).await;
}

#[tokio::test]
async fn public_response_errors_are_redacted_and_do_not_fallback() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let bodies = [
            (
                "200 OK",
                "application/json",
                page(vec![detail("ok", "running"), json!({"id":"bad"})]),
            ),
            (
                "200 OK",
                "application/json",
                page(vec![detail("ok", "running"); 201]),
            ),
            ("200 OK", "text/plain", "response-secret".to_owned()),
            (
                "501 Not Implemented",
                "application/json",
                "response-secret".to_owned(),
            ),
        ];
        for (status, media, body) in bodies {
            let (mut stream, request) = accept(&listener).await;
            assert!(request.starts_with("GET /prefix/sandboxes/search?labels="));
            respond(&mut stream, status, media, &body).await;
        }
        no_extra(&listener).await;
    });
    let c = client(&url);
    let labels = BTreeMap::from([(
        "label-key-secret".to_owned(),
        "label-value-secret".to_owned(),
    )]);
    let bounds = SandboxSearchBounds {
        labels: Some(&labels),
        ..Default::default()
    };
    for expected in [
        crate::Error::InvalidResponse,
        crate::Error::ResponseTooLarge,
        crate::Error::InvalidResponse,
        crate::Error::HttpStatus { status: 501 },
    ] {
        let err = c
            .search_sandboxes_with_bounds(Default::default(), Default::default(), bounds.clone())
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        assert_safe(
            &err,
            &[
                KEY,
                &url,
                "label-key-secret",
                "label-value-secret",
                "response-secret",
            ],
        );
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn public_transport_error_redacts_secrets() {
    let (listener, url) = listener().await;
    let c = client(&url);
    let server = tokio::spawn(async move {
        let (stream, _) = accept(&listener).await;
        drop(stream);
        no_extra(&listener).await;
    });
    let labels = BTreeMap::from([(
        "label-key-secret".to_owned(),
        "label-value-secret".to_owned(),
    )]);
    let err = timeout(
        WATCH,
        c.search_sandboxes_with_bounds(
            Default::default(),
            Default::default(),
            SandboxSearchBounds {
                labels: Some(&labels),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(matches!(
        err,
        crate::Error::Transport | crate::Error::Timeout
    ));
    assert_safe(&err, &[KEY, &url, "label-key-secret", "label-value-secret"]);
    timeout(WATCH, server).await.unwrap().unwrap();
}
