use super::*;
use crate::{
    DaytonaClient, DaytonaConfig, SandboxSearchBounds, SandboxSearchClass, SandboxSearchOrder,
    SandboxSearchResourceBounds, SandboxSearchSelectors, SandboxSearchSort, SandboxState,
    SearchSandboxesOptions,
};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const KEY: &str = "synthetic-timestamp-key";
const PAGE: &str = r#"{"sandboxes":[{"id":"first","name":"n","status":"running","class":"small","region_id":"r","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]},{"id":"second","name":"n","status":"future","class":"small","region_id":"r","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]}],"total":2,"total_relation":"eq","next_cursor":"next"}"#;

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
        Duration::from_secs(20),
        65_536,
    )
    .unwrap()
}

async fn accept(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut buf = [0; 2048];
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    (stream, String::from_utf8(bytes).unwrap())
}

async fn reply(stream: &mut TcpStream, body: &str) {
    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
}

fn one(index: usize, value: &str) -> SandboxSearchTimestampBounds<'_> {
    let mut bounds = SandboxSearchTimestampBounds::default();
    match index {
        0 => bounds.created_start_at = Some(value),
        1 => bounds.created_end_at = Some(value),
        2 => bounds.updated_start_at = Some(value),
        3 => bounds.updated_end_at = Some(value),
        4 => bounds.last_activity_start_at = Some(value),
        5 => bounds.last_activity_end_at = Some(value),
        _ => unreachable!(),
    }
    bounds
}

#[test]
fn lexical_calendar_and_boundary_language() {
    for value in [
        "0001-01-01T00:00:00+23:59",
        "9999-12-31T23:59:59-23:59",
        "2000-02-29t12:34:56z",
        "2024-02-29T12:34:56.1Z",
        "2024-02-29t12:34:56.123456789012345678901234567890+05:30",
        "2024-01-01T00:00:00-00:00",
        "2024-01-01T00:00:00+23:59",
        "2024-01-01T00:00:00-23:59",
    ] {
        assert!(one(0, value).validate().is_ok(), "{value}");
    }
    for value in [
        "",
        "0000-01-01T00:00:00Z",
        "10000-01-01T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2023-02-29T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-00-01T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-01-00T00:00:00Z",
        "2024-01-32T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2024-01-01T00:00:60Z",
        "2024-01-01T00:00:00.Z",
        "２０２４-01-01T00:00:00Z",
        " 2024-01-01T00:00:00Z",
        "2024-01-01T00:00:00Z\n",
        "2024-01-01T00:00:00",
        "2024-01-01T00:00Z",
        "2024-01-01T00:00:00,1Z",
        "2024-01-01T00:00:00+24:00",
        "2024-01-01T00:00:00+00:60",
        "2024-01-01T00:00:00+0000",
        "2024-01-01T00:00:00+00:00:00",
        "2024-01-01T00:00:00Zextra",
    ] {
        assert_eq!(
            one(0, value).validate(),
            Err(Error::InvalidConfig),
            "{value:?}"
        );
    }
}

#[test]
fn iteration_and_validation_declaration_order_and_redaction() {
    let names = [
        "created_start_at",
        "created_end_at",
        "updated_start_at",
        "updated_end_at",
        "last_activity_start_at",
        "last_activity_end_at",
    ];
    let all = SandboxSearchTimestampBounds {
        created_start_at: Some("a"),
        created_end_at: Some("b"),
        updated_start_at: Some("c"),
        updated_end_at: Some("d"),
        last_activity_start_at: Some("e"),
        last_activity_end_at: Some("f"),
    };
    let mut pairs = Vec::new();
    all.for_each_query(|k, v| pairs.push((k.to_owned(), v.to_owned())));
    assert_eq!(
        pairs,
        names
            .into_iter()
            .zip(["a", "b", "c", "d", "e", "f"])
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<Vec<_>>()
    );
    for stop in 0..6 {
        let mut observed = Vec::new();
        let result = all.validate_with(|v| {
            observed.push(v.to_owned());
            v != ["a", "b", "c", "d", "e", "f"][stop]
        });
        assert_eq!(result, Err(Error::InvalidConfig));
        assert_eq!(observed, ["a", "b", "c", "d", "e", "f"][..=stop]);
    }
    for (i, name) in names.iter().enumerate() {
        let bounds = one(i, "private-timestamp");
        let mut found = Vec::new();
        bounds.for_each_query(|k, v| found.push((k.to_owned(), v.to_owned())));
        assert_eq!(
            found,
            vec![(name.to_string(), "private-timestamp".to_string())]
        );
        assert_eq!(
            format!("{bounds:?}"),
            "SandboxSearchTimestampBounds([REDACTED])"
        );
    }
    assert_eq!(
        format!("{:?}", SandboxSearchTimestampBounds::default()),
        "SandboxSearchTimestampBounds([REDACTED])"
    );
    let mut count = 0;
    SandboxSearchTimestampBounds::default().for_each_query(|_, _| count += 1);
    assert_eq!(count, 0);
}

// Select the actual public future against a retained listener: an unexpected
// connection is observed immediately rather than inferred from a sleep.
async fn rejected(
    client: &DaytonaClient,
    listener: &TcpListener,
    options: SearchSandboxesOptions<'_>,
    selectors: SandboxSearchSelectors<'_>,
    bounds: SandboxSearchBounds<'_>,
    expected: Error,
) {
    let operation = client.search_sandboxes_with_bounds(options, selectors, bounds);
    let result = timeout(WATCH, async {
        tokio::select! {
            biased;
            connection = listener.accept() => panic!("unexpected connection: {:?}", connection.err()),
            result = operation => result,
        }
    }).await.unwrap().unwrap_err();
    assert_eq!(result, expected);
    for text in [format!("{result}"), format!("{result:?}")] {
        assert!(!text.contains(KEY));
        assert!(!text.contains("secret-invalid"));
    }
}

#[tokio::test]
async fn public_validation_is_pre_io_and_redacted() {
    let (listener, url) = listener().await;
    let client = client(&url);
    for i in 0..6 {
        rejected(
            &client,
            &listener,
            Default::default(),
            Default::default(),
            SandboxSearchBounds {
                timestamps: one(i, "secret-invalid"),
                ..Default::default()
            },
            Error::InvalidConfig,
        )
        .await;
    }
    rejected(
        &client,
        &listener,
        SearchSandboxesOptions {
            limit: Some(0),
            ..Default::default()
        },
        Default::default(),
        SandboxSearchBounds {
            timestamps: one(0, "secret-invalid"),
            ..Default::default()
        },
        Error::InvalidSearchLimit,
    )
    .await;
    rejected(
        &client,
        &listener,
        Default::default(),
        SandboxSearchSelectors {
            regions: Some(&[]),
            ..Default::default()
        },
        SandboxSearchBounds {
            timestamps: one(0, "secret-invalid"),
            ..Default::default()
        },
        Error::InvalidConfig,
    )
    .await;
    let labels = BTreeMap::new();
    rejected(
        &client,
        &listener,
        Default::default(),
        Default::default(),
        SandboxSearchBounds {
            labels: Some(&labels),
            timestamps: one(0, "secret-invalid"),
            ..Default::default()
        },
        Error::InvalidConfig,
    )
    .await;
    rejected(
        &client,
        &listener,
        Default::default(),
        Default::default(),
        SandboxSearchBounds {
            resources: SandboxSearchResourceBounds {
                min_cores: Some(f64::NAN),
                ..Default::default()
            },
            timestamps: one(0, "secret-invalid"),
            ..Default::default()
        },
        Error::InvalidConfig,
    )
    .await;
    for bounds in [
        SandboxSearchBounds::default(),
        SandboxSearchBounds {
            timestamps: one(0, "secret-invalid"),
            ..Default::default()
        },
    ] {
        assert_eq!(format!("{bounds:?}"), "SandboxSearchBounds([REDACTED])");
    }
}

#[tokio::test]
async fn public_joint_wire_projection_and_legacy_defaults() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, request) = accept(&listener).await;
        let expected = concat!(
            "/prefix/sandboxes/search?q=query+%2B&status=running&class=linux&region_ids=r1&image_ref=img&image_ref_prefix=pre&labels=%7B%22k%22%3A%22v%22%7D&spot=false&forked_from=parent",
            "&min_cores=1e0&max_memory_mib=2",
            "&created_start_at=2024-02-29t12%3A34%3A56.12345678901234567890%2B05%3A30",
            "&created_end_at=0001-01-01T00%3A00%3A00-00%3A00",
            "&updated_start_at=9999-12-31T23%3A59%3A59-23%3A59",
            "&updated_end_at=2000-02-29t00%3A00%3A00z",
            "&last_activity_start_at=2024-01-01T00%3A00%3A00%2B23%3A59",
            "&last_activity_end_at=2024-01-01T00%3A00%3A00Z",
            "&sort=created_at&order=desc&name_prefix=name&id_prefix=id&cursor=cur&limit=7"
        );
        assert!(
            request.starts_with(&format!("GET {expected} HTTP/1.1\r\n")),
            "{request}"
        );
        let lower = request.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{header}\r\n")), "{header}");
        }
        assert!(request.ends_with("\r\n\r\n"));
        assert!(!lower.contains("content-length:"));
        reply(&mut stream, PAGE).await;
        // Both old methods and the additive method must use identical bytes
        // for default bounds, for empty and populated legacy inputs.
        for target in [
            "/prefix/sandboxes/search",
            "/prefix/sandboxes/search",
            "/prefix/sandboxes/search",
            "/prefix/sandboxes/search?q=old+%2B&limit=4",
            "/prefix/sandboxes/search?q=old+%2B&limit=4",
            "/prefix/sandboxes/search?q=old+%2B&status=running&sort=name&limit=4",
            "/prefix/sandboxes/search?q=old+%2B&status=running&sort=name&limit=4",
        ] {
            let (mut stream, request) = accept(&listener).await;
            assert!(
                request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "{request}"
            );
            reply(&mut stream, PAGE).await;
        }
        // Each one-absent combination proves the other five are retained.
        let names = [
            "created_start_at",
            "created_end_at",
            "updated_start_at",
            "updated_end_at",
            "last_activity_start_at",
            "last_activity_end_at",
        ];
        for absent in 0..6 {
            let (mut stream, request) = accept(&listener).await;
            let query = request
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap();
            let expected = names
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != absent)
                .map(|(_, name)| format!("{name}=2024-01-01T00%3A00%3A00Z"))
                .collect::<Vec<_>>()
                .join("&");
            assert_eq!(query, format!("/prefix/sandboxes/search?{expected}"));
            reply(&mut stream, PAGE).await;
        }
    });
    let client = client(&url);
    let labels = BTreeMap::from([("k".to_owned(), "v".to_owned())]);
    let timestamps = SandboxSearchTimestampBounds {
        created_start_at: Some("2024-02-29t12:34:56.12345678901234567890+05:30"),
        created_end_at: Some("0001-01-01T00:00:00-00:00"),
        updated_start_at: Some("9999-12-31T23:59:59-23:59"),
        updated_end_at: Some("2000-02-29t00:00:00z"),
        last_activity_start_at: Some("2024-01-01T00:00:00+23:59"),
        last_activity_end_at: Some("2024-01-01T00:00:00Z"),
    };
    let selectors = SandboxSearchSelectors {
        states: Some(&[SandboxState::Started]),
        sandbox_classes: Some(&[SandboxSearchClass::Linux]),
        regions: Some(&["r1"]),
        sort: Some(SandboxSearchSort::CreatedAt),
        order: Some(SandboxSearchOrder::Desc),
    };
    let options = SearchSandboxesOptions {
        q: Some("query +"),
        image_ref: Some("img"),
        image_ref_prefix: Some("pre"),
        spot: Some(false),
        forked_from: Some("parent"),
        name_prefix: Some("name"),
        id_prefix: Some("id"),
        cursor: Some("cur"),
        limit: Some(7),
    };
    let result = client
        .search_sandboxes_with_bounds(
            options,
            selectors,
            SandboxSearchBounds {
                labels: Some(&labels),
                resources: SandboxSearchResourceBounds {
                    min_cores: Some(1.0),
                    max_memory_mib: Some(2),
                    ..Default::default()
                },
                timestamps,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        result
            .expose_items()
            .iter()
            .map(|item| (item.id.as_str(), item.state))
            .collect::<Vec<_>>(),
        [
            ("first", SandboxState::Started),
            ("second", SandboxState::Unknown)
        ]
    );
    assert_eq!(result.expose_next_cursor(), Some("next"));
    assert_eq!(result.total(), 2);
    client.search_sandboxes(Default::default()).await.unwrap();
    client
        .search_sandboxes_with_selectors(Default::default(), Default::default())
        .await
        .unwrap();
    client
        .search_sandboxes_with_bounds(Default::default(), Default::default(), Default::default())
        .await
        .unwrap();
    let old = SearchSandboxesOptions {
        q: Some("old +"),
        limit: Some(4),
        ..Default::default()
    };
    client.search_sandboxes(old.clone()).await.unwrap();
    client
        .search_sandboxes_with_bounds(old.clone(), Default::default(), Default::default())
        .await
        .unwrap();
    let selectors = SandboxSearchSelectors {
        states: Some(&[SandboxState::Started]),
        sort: Some(SandboxSearchSort::Name),
        ..Default::default()
    };
    client
        .search_sandboxes_with_selectors(old.clone(), selectors.clone())
        .await
        .unwrap();
    client
        .search_sandboxes_with_bounds(old, selectors, Default::default())
        .await
        .unwrap();
    for absent in 0..6 {
        let value = Some("2024-01-01T00:00:00Z");
        let mut bounds = SandboxSearchTimestampBounds {
            created_start_at: value,
            created_end_at: value,
            updated_start_at: value,
            updated_end_at: value,
            last_activity_start_at: value,
            last_activity_end_at: value,
        };
        match absent {
            0 => bounds.created_start_at = None,
            1 => bounds.created_end_at = None,
            2 => bounds.updated_start_at = None,
            3 => bounds.updated_end_at = None,
            4 => bounds.last_activity_start_at = None,
            5 => bounds.last_activity_end_at = None,
            _ => unreachable!(),
        }
        client
            .search_sandboxes_with_bounds(
                Default::default(),
                Default::default(),
                SandboxSearchBounds {
                    timestamps: bounds,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn public_errors_are_status_first_and_redacted() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = accept(&listener).await;
        reply(
            &mut stream,
            r#"{"sandboxes":[{"id":"secret-response"}],"total":1,"total_relation":"eq"}"#,
        )
        .await;
        let (mut stream, _) = accept(&listener).await;
        stream.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 99999\r\nContent-Type: text/plain\r\n\r\nsecret-response").await.unwrap();
        let mut b = [0];
        assert!(matches!(
            timeout(WATCH, stream.read(&mut b)).await.unwrap(),
            Ok(0) | Err(_)
        ));
    });
    let client = client(&url);
    for expected in [Error::InvalidResponse, Error::HttpStatus { status: 503 }] {
        let err = timeout(
            WATCH,
            client.search_sandboxes_with_bounds(
                SearchSandboxesOptions {
                    q: Some("secret-query"),
                    ..Default::default()
                },
                Default::default(),
                SandboxSearchBounds {
                    timestamps: one(0, "2024-01-01T00:00:00Z"),
                    ..Default::default()
                },
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err, expected);
        for text in [format!("{err}"), format!("{err:?}")] {
            for secret in [KEY, &url, "secret-query", "secret-response", "2024-01-01"] {
                assert!(!text.contains(secret));
            }
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}
