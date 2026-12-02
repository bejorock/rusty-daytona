use super::*;
use crate::{
    DaytonaClient, DaytonaConfig, SandboxSearchBounds, SandboxSearchOrder, SandboxSearchSelectors,
    SandboxSearchSort, SandboxSearchTimestampBounds, SandboxState, SearchSandboxesOptions,
};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const KEY: &str = "synthetic-resource-secret";
const PAGE: &str = r#"{"sandboxes":[{"id":"one","name":"one","status":"running","class":"small","region_id":"r","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]},{"id":"two","name":"two","status":"future-state","class":"small","region_id":"r","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]}],"total":2,"total_relation":"eq","next_cursor":"next"}"#;

async fn setup() -> (TcpListener, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url),
        },
        Duration::from_secs(20),
        65_536,
    )
    .unwrap();
    (listener, client)
}

async fn accept(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut chunk = [0; 2048];
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        assert!(bytes.len() < 32_768);
    }
    (stream, String::from_utf8(bytes).unwrap())
}

async fn reply(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WATCH, stream.write_all(response.as_bytes()))
        .await
        .unwrap()
        .unwrap();
}

async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}

fn check_headers(request: &str) {
    let request = request.to_ascii_lowercase();
    for header in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(request.contains(&format!("\r\n{header}\r\n")));
    }
    assert!(!request.contains("content-length:"));
    assert!(request.ends_with("\r\n\r\n"));
}

fn target(request: &str) -> &str {
    request
        .lines()
        .next()
        .unwrap()
        .strip_prefix("GET ")
        .unwrap()
        .strip_suffix(" HTTP/1.1")
        .unwrap()
}

async fn exchange(
    bounds: SandboxSearchResourceBounds,
    status: &'static str,
    body: &'static str,
) -> (String, Result<crate::SandboxSearchPage, Error>) {
    let (listener, client) = setup().await;
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept(&listener).await;
        reply(&mut stream, status, body).await;
        no_extra(&listener).await;
        request
    });
    let result = timeout(
        WATCH,
        client.search_sandboxes_with_bounds(
            Default::default(),
            Default::default(),
            SandboxSearchBounds {
                resources: bounds,
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    (server.await.unwrap(), result)
}

#[tokio::test]
async fn public_full_request_and_projection() {
    let (listener, client) = setup().await;
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept(&listener).await;
        assert_eq!(target(&request), "/prefix/sandboxes/search?q=a%2B%2F&image_ref_prefix=img&labels=%7B%22k%22%3A%22v%22%7D&spot=false&forked_from=parent&min_cores=-1.5e0&max_cores=2e0&min_memory_mib=-3&max_memory_mib=4&min_disk_mib=-5&max_disk_mib=6&created_start_at=2024-01-01T00%3A00%3A00Z&sort=cores&order=desc&limit=2");
        check_headers(&request);
        reply(&mut stream, "200 OK", PAGE).await;
        no_extra(&listener).await;
    });
    let labels = BTreeMap::from([("k".to_owned(), "v".to_owned())]);
    let page = timeout(
        WATCH,
        client.search_sandboxes_with_bounds(
            SearchSandboxesOptions {
                q: Some("a+/"),
                image_ref_prefix: Some("img"),
                spot: Some(false),
                forked_from: Some("parent"),
                limit: Some(2),
                ..Default::default()
            },
            SandboxSearchSelectors {
                sort: Some(SandboxSearchSort::Cores),
                order: Some(SandboxSearchOrder::Desc),
                ..Default::default()
            },
            SandboxSearchBounds {
                labels: Some(&labels),
                resources: SandboxSearchResourceBounds {
                    min_cores: Some(-1.5),
                    max_cores: Some(2.0),
                    min_memory_mib: Some(-3),
                    max_memory_mib: Some(4),
                    min_disk_mib: Some(-5),
                    max_disk_mib: Some(6),
                },
                timestamps: SandboxSearchTimestampBounds {
                    created_start_at: Some("2024-01-01T00:00:00Z"),
                    ..Default::default()
                },
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        page.expose_items()
            .iter()
            .map(|v| v.id.as_str())
            .collect::<Vec<_>>(),
        ["one", "two"]
    );
    assert_eq!(page.expose_items()[0].state, SandboxState::Started);
    assert_eq!(page.expose_items()[1].state, SandboxState::Unknown);
    assert_eq!(page.total(), 2);
    assert_eq!(page.expose_next_cursor(), Some("next"));
    server.await.unwrap();
}

#[tokio::test]
async fn individual_fields_and_numeric_round_trips() {
    let keys = [
        "min_cores",
        "max_cores",
        "min_memory_mib",
        "max_memory_mib",
        "min_disk_mib",
        "max_disk_mib",
    ];
    for (index, key) in keys.iter().enumerate() {
        let mut bounds = SandboxSearchResourceBounds::default();
        match index {
            0 => bounds.min_cores = Some(0.0),
            1 => bounds.max_cores = Some(0.0),
            2 => bounds.min_memory_mib = Some(0),
            3 => bounds.max_memory_mib = Some(0),
            4 => bounds.min_disk_mib = Some(0),
            _ => bounds.max_disk_mib = Some(0),
        }
        let (request, page) = exchange(bounds, "200 OK", PAGE).await;
        page.unwrap();
        let expected = if index < 2 { "0e0" } else { "0" };
        assert_eq!(
            target(&request),
            format!("/prefix/sandboxes/search?{key}={expected}")
        );
    }
    let (request, result) = exchange(Default::default(), "200 OK", PAGE).await;
    result.unwrap();
    assert_eq!(target(&request), "/prefix/sandboxes/search");

    for value in [
        0.0,
        -0.0,
        -1.25,
        1.5,
        f64::from_bits(1),
        f64::MAX,
        -f64::MAX,
    ] {
        for (index, key_name) in keys.iter().take(2).enumerate() {
            let mut bounds = SandboxSearchResourceBounds::default();
            if index == 0 {
                bounds.min_cores = Some(value);
            } else {
                bounds.max_cores = Some(value);
            }
            let (request, result) = exchange(bounds, "200 OK", PAGE).await;
            result.unwrap();
            let component = target(&request).split_once('?').unwrap().1;
            let (key, text) = component.split_once('=').unwrap();
            assert_eq!(key, *key_name);
            let decoded = text.replace("%2B", "+");
            assert!(
                decoded.len() < 32,
                "extreme numeric output must remain compact"
            );
            assert_eq!(decoded.parse::<f64>().unwrap().to_bits(), value.to_bits());
        }
    }
    for value in [-9_007_199_254_740_991, -123, 0, 123, 9_007_199_254_740_991] {
        for (index, key) in keys.iter().enumerate().skip(2) {
            let mut bounds = SandboxSearchResourceBounds::default();
            match index {
                2 => bounds.min_memory_mib = Some(value),
                3 => bounds.max_memory_mib = Some(value),
                4 => bounds.min_disk_mib = Some(value),
                _ => bounds.max_disk_mib = Some(value),
            }
            let (request, result) = exchange(bounds, "200 OK", PAGE).await;
            result.unwrap();
            assert_eq!(
                target(&request),
                format!("/prefix/sandboxes/search?{key}={value}")
            );
        }
    }
}

#[tokio::test]
async fn invalid_public_calls_do_not_connect_and_are_redacted() {
    let (listener, client) = setup().await;
    for index in 0..2 {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut resources = SandboxSearchResourceBounds::default();
            if index == 0 {
                resources.min_cores = Some(value);
            } else {
                resources.max_cores = Some(value);
            }
            let err = timeout(
                WATCH,
                client.search_sandboxes_with_bounds(
                    SearchSandboxesOptions {
                        q: Some("private-filter"),
                        ..Default::default()
                    },
                    Default::default(),
                    SandboxSearchBounds {
                        resources,
                        ..Default::default()
                    },
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err, Error::InvalidConfig);
            assert!(!format!("{err:?} {err}").contains("private-filter"));
            assert!(!format!("{err:?} {err}").contains(KEY));
        }
    }
    for index in 0..4 {
        for value in [
            -9_007_199_254_740_992,
            9_007_199_254_740_992,
            i64::MIN,
            i64::MAX,
        ] {
            let mut resources = SandboxSearchResourceBounds::default();
            match index {
                0 => resources.min_memory_mib = Some(value),
                1 => resources.max_memory_mib = Some(value),
                2 => resources.min_disk_mib = Some(value),
                _ => resources.max_disk_mib = Some(value),
            }
            let err = timeout(
                WATCH,
                client.search_sandboxes_with_bounds(
                    Default::default(),
                    Default::default(),
                    SandboxSearchBounds {
                        resources,
                        ..Default::default()
                    },
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err, Error::InvalidConfig);
            assert!(!format!("{err:?} {err}").contains(&value.to_string()));
        }
    }
    let bad_resource = SandboxSearchResourceBounds {
        min_cores: Some(f64::NAN),
        ..Default::default()
    };
    let err = client
        .search_sandboxes_with_bounds(
            SearchSandboxesOptions {
                limit: Some(0),
                ..Default::default()
            },
            Default::default(),
            SandboxSearchBounds {
                resources: bad_resource.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err, Error::InvalidSearchLimit);
    let bad_labels = BTreeMap::new();
    for (selectors, bounds) in [
        (
            SandboxSearchSelectors {
                regions: Some(&[]),
                ..Default::default()
            },
            SandboxSearchBounds {
                resources: bad_resource.clone(),
                ..Default::default()
            },
        ),
        (
            SandboxSearchSelectors::default(),
            SandboxSearchBounds {
                labels: Some(&bad_labels),
                resources: bad_resource.clone(),
                ..Default::default()
            },
        ),
        (
            SandboxSearchSelectors::default(),
            SandboxSearchBounds {
                resources: bad_resource.clone(),
                timestamps: SandboxSearchTimestampBounds {
                    created_start_at: Some("invalid-private-timestamp"),
                    ..Default::default()
                },
                ..Default::default()
            },
        ),
    ] {
        let err = timeout(
            WATCH,
            client.search_sandboxes_with_bounds(Default::default(), selectors, bounds),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
        assert!(!format!("{err:?} {err}").contains("invalid-private-timestamp"));
    }
    assert_eq!(
        format!("{:?}", SandboxSearchResourceBounds::default()),
        "SandboxSearchResourceBounds([REDACTED])"
    );
    assert_eq!(
        format!("{bad_resource:?}"),
        "SandboxSearchResourceBounds([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", SandboxSearchBounds::default()),
        "SandboxSearchBounds([REDACTED])"
    );
    let labels = BTreeMap::from([("secret-key".into(), "secret-value".into())]);
    let populated = SandboxSearchBounds {
        labels: Some(&labels),
        resources: bad_resource,
        timestamps: SandboxSearchTimestampBounds {
            created_start_at: Some("secret-time"),
            ..Default::default()
        },
    };
    assert_eq!(format!("{populated:?}"), "SandboxSearchBounds([REDACTED])");
    no_extra(&listener).await;
}

#[tokio::test]
async fn equal_reversed_and_failure_responses() {
    let (request, page) = exchange(
        SandboxSearchResourceBounds {
            min_memory_mib: Some(7),
            max_memory_mib: Some(7),
            ..Default::default()
        },
        "200 OK",
        PAGE,
    )
    .await;
    page.unwrap();
    assert_eq!(
        target(&request),
        "/prefix/sandboxes/search?min_memory_mib=7&max_memory_mib=7"
    );
    let (request, error) = exchange(
        SandboxSearchResourceBounds {
            min_disk_mib: Some(9),
            max_disk_mib: Some(-1),
            ..Default::default()
        },
        "400 Bad Request",
        "private-diagnostic",
    )
    .await;
    assert_eq!(
        target(&request),
        "/prefix/sandboxes/search?min_disk_mib=9&max_disk_mib=-1"
    );
    let error = error.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 400 });
    assert!(!format!("{error:?} {error}").contains("private-diagnostic"));
    let (_, error) = exchange(
        SandboxSearchResourceBounds {
            min_cores: Some(1.0),
            ..Default::default()
        },
        "200 OK",
        "{broken",
    )
    .await;
    assert_eq!(error.unwrap_err(), Error::InvalidResponse);
    let (_, error) = exchange(
        SandboxSearchResourceBounds {
            max_cores: Some(1.0),
            ..Default::default()
        },
        "501 Not Implemented",
        "not json: private-diagnostic",
    )
    .await;
    assert_eq!(error.unwrap_err(), Error::HttpStatus { status: 501 });
}
