use crate::{
    sandbox_placement_region::create_region,
    sandbox_placement_test_support::{assert_idle, capture, idle_client},
    DaytonaClient, DaytonaConfig, Error, LinuxSandboxCreateOptions, LinuxSandboxPlacementOptions,
    LinuxSandboxResources,
};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);

fn placement(region: Option<&str>) -> LinuxSandboxPlacementOptions<'_> {
    LinuxSandboxPlacementOptions {
        region,
        ..Default::default()
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

#[test]
fn region_selector_sentinels_and_original() {
    for value in [
        None,
        Some(""),
        Some(" \t\n\u{2003}\u{1c}\u{1f}"),
        Some("\u{2003}\u{1c}LoCaL\u{1f}\t"),
    ] {
        assert_eq!(create_region(value), Ok(None));
    }
    let oversized_blank = " ".repeat(300);
    let oversized_local = format!("{}LoCaL{}", " ".repeat(150), " ".repeat(150));
    for value in [&oversized_blank, &oversized_local] {
        assert_eq!(create_region(Some(value)), Ok(None));
    }
    for value in ["one two", "a", "LOCAL-ish", "!~"] {
        assert_eq!(create_region(Some(value)), Ok(Some(value)));
    }
    for value in [" r", "r ", "r\t", "\u{1c}r", "ré", "\u{2003}r"] {
        assert_eq!(create_region(Some(value)), Err(Error::InvalidRegion));
    }
}

#[tokio::test]
async fn sentinel_omission_and_exact_region_wire() {
    for region in [
        None,
        Some(""),
        Some("\u{1c}\u{2003}"),
        Some("\u{2003}\u{1c}lOcAl\u{1f}\t"),
    ] {
        let (result, captured) = timeout(
            WATCH,
            capture(None, Default::default(), placement(region), 202),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        assert_eq!(header(&captured.headers, "x-daytona-region"), None);
        let body: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
        assert!(body.get("region_id").is_none());
    }
    let long = format!("{} internal {}", "a".repeat(150), "b".repeat(96));
    assert_eq!(long.len(), 256);
    let longer = format!("{long}x");
    assert_eq!(longer.len(), 257);
    for region in ["region with spaces", long.as_str(), longer.as_str()] {
        let (result, captured) = timeout(
            WATCH,
            capture(None, Default::default(), placement(Some(region)), 202),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        assert!(captured
            .headers
            .starts_with("POST /placement/sandboxes HTTP/1.1\r\n"));
        assert_eq!(header(&captured.headers, "x-daytona-region"), Some(region));
        let body: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
        assert_eq!(body["region_id"], region);
    }
}

#[tokio::test]
async fn rejection_order_and_redaction_never_connect() {
    let (client, listener) = idle_client().await;
    let huge = BTreeMap::from([("large".to_owned(), "x".repeat(70_000))]);
    let invalid = LinuxSandboxCreateOptions {
        name: Some(" \u{1c}"),
        env: Some(&huge),
        resources: LinuxSandboxResources {
            cpu: Some(-1.0),
            ..Default::default()
        },
        ..Default::default()
    };
    let bad_region = " confidential-region ";
    let bad_key = " confidential-key ";
    macro_rules! call {
        ($image:expr, $options:expr, $region:expr, $key:expr) => {
            client.request_linux_sandbox_create_with_placement(
                $image,
                $options,
                placement($region),
                $key,
            )
        };
    }
    assert_eq!(
        timeout(
            WATCH,
            call!(
                Some(" \u{2003}"),
                invalid.clone(),
                Some(bad_region),
                bad_key
            )
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidCreateSource
    );
    assert_eq!(
        timeout(
            WATCH,
            call!(None, invalid.clone(), Some(bad_region), bad_key)
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidConfig
    );
    let competing = LinuxSandboxCreateOptions {
        name: None,
        ..invalid
    };
    for region in [
        bad_region,
        "region ",
        "région",
        "region\n",
        "\u{2003}region",
    ] {
        let error = timeout(WATCH, call!(None, competing.clone(), Some(region), bad_key))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::InvalidRegion);
        let message = format!("{error:?} {error}");
        for secret in [region, bad_key, "placement-mock-token"] {
            assert!(!message.contains(secret));
        }
    }
    assert_eq!(
        timeout(
            WATCH,
            call!(None, competing.clone(), Some(bad_region), "valid key")
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidRegion
    );
    assert_eq!(
        timeout(
            WATCH,
            call!(
                None,
                LinuxSandboxCreateOptions::default(),
                Some(bad_region),
                bad_key
            )
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidRegion
    );
    assert_eq!(
        timeout(WATCH, call!(None, competing, None, bad_key))
            .await
            .unwrap()
            .unwrap_err(),
        Error::InvalidConfig
    );
    let oversized = LinuxSandboxCreateOptions {
        env: Some(&huge),
        ..Default::default()
    };
    assert_eq!(
        timeout(
            WATCH,
            call!(None, oversized.clone(), Some(bad_region), bad_key)
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidRegion
    );
    assert_eq!(
        timeout(WATCH, call!(None, oversized.clone(), None, bad_key))
            .await
            .unwrap()
            .unwrap_err(),
        Error::InvalidIdempotencyKey
    );
    assert_eq!(
        timeout(WATCH, call!(None, oversized, None, "valid key"))
            .await
            .unwrap()
            .unwrap_err(),
        Error::InvalidConfig
    );
    timeout(WATCH, assert_idle(&listener)).await.unwrap();
}

#[tokio::test]
async fn inclusive_compact_cap_includes_region() {
    let (result, captured) = timeout(
        WATCH,
        capture(
            None,
            Default::default(),
            LinuxSandboxPlacementOptions {
                region: Some("test region"),
                user: Some(""),
                ..Default::default()
            },
            202,
        ),
    )
    .await
    .unwrap();
    assert!(result.is_ok());
    let padding = "x".repeat(65_536 - captured.body.len());
    let (result, captured) = timeout(
        WATCH,
        capture(
            None,
            Default::default(),
            LinuxSandboxPlacementOptions {
                region: Some("test region"),
                user: Some(&padding),
                ..Default::default()
            },
            202,
        ),
    )
    .await
    .unwrap();
    assert!(result.is_ok());
    assert_eq!(captured.body.len(), 65_536);
    let too_large = format!("{padding}x");
    let (client, listener) = idle_client().await;
    let options = LinuxSandboxPlacementOptions {
        region: Some("test region"),
        user: Some(&too_large),
        ..Default::default()
    };
    assert_eq!(
        timeout(
            WATCH,
            client.request_linux_sandbox_create_with_placement(
                None,
                Default::default(),
                options.clone(),
                "valid key"
            )
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        timeout(
            WATCH,
            client.request_linux_sandbox_create_with_placement(
                None,
                Default::default(),
                options,
                " invalid "
            )
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidIdempotencyKey
    );
    timeout(WATCH, assert_idle(&listener)).await.unwrap();
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buffer = [0_u8; 4096];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buffer[..n]);
        assert!(data.len() < 100_000);
        if let Some(pos) = data.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(data[..split].to_vec()).unwrap();
    let length: usize = header(&head, "content-length").unwrap().parse().unwrap();
    while data.len() - split < length {
        let n = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buffer[..n]);
        assert!(data.len() < 100_000);
    }
    assert_eq!(data.len() - split, length);
    (head, data[split..].to_vec())
}

fn client(listener: &TcpListener, token: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(token.to_owned()),
            api_url: Some(format!(
                "http://{}/placement",
                listener.local_addr().unwrap()
            )),
        },
        WATCH,
        65_536,
    )
    .unwrap()
}

async fn isolation_client(
    token: &'static str,
    region: &'static str,
    key: &'static str,
    legacy_key: &'static str,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client(&listener, token);
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            requests.push(read_request(&mut stream).await);
            let body = b"{\"id\":\"ack\",\"status\":\"running\"}";
            let response = format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            timeout(WATCH, stream.write_all(response.as_bytes()))
                .await
                .unwrap()
                .unwrap();
            timeout(WATCH, stream.write_all(body))
                .await
                .unwrap()
                .unwrap();
        }
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
        requests
    });
    let accepted = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_placement(
            None,
            Default::default(),
            placement(Some(region)),
            key,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(accepted.id, "ack");
    timeout(
        WATCH,
        client.request_sandbox_create_from_image("image", legacy_key),
    )
    .await
    .unwrap()
    .unwrap();
    let requests = timeout(WATCH, server).await.unwrap().unwrap();
    for (index, (head, body)) in requests.iter().enumerate() {
        assert!(head.starts_with("POST /placement/sandboxes HTTP/1.1\r\n"));
        assert_eq!(
            header(head, "authorization"),
            Some(format!("Bearer {token}").as_str())
        );
        assert_eq!(
            header(head, "idempotency-key"),
            Some(if index == 0 { key } else { legacy_key })
        );
        let parsed: serde_json::Value = serde_json::from_slice(body).unwrap();
        if index == 0 {
            assert_eq!(header(head, "x-daytona-region"), Some(region));
            assert_eq!(parsed["region_id"], region);
        } else {
            assert_eq!(header(head, "x-daytona-region"), None);
            assert!(parsed.get("region_id").is_none());
        }
    }
}

#[tokio::test]
async fn header_is_scoped_to_one_request_and_client() {
    timeout(WATCH, async {
        tokio::join!(
            isolation_client("token-one", "region one", "key one", "legacy one"),
            isolation_client("token-two", "region two", "key two", "legacy two")
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn redirect_is_status_only_and_never_followed() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = destination.local_addr().unwrap();
    let client = client(&origin, "redirect-token");
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, origin.accept()).await.unwrap().unwrap();
        let (head, _) = read_request(&mut stream).await;
        assert_eq!(header(&head, "x-daytona-region"), Some("region one"));
        let response = format!("HTTP/1.1 302 Found\r\nLocation: http://{target}/redirected\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot-json");
        timeout(WATCH, stream.write_all(response.as_bytes()))
            .await
            .unwrap()
            .unwrap();
        timeout(WATCH, assert_idle(&origin)).await.unwrap();
    });
    let error = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_placement(
            None,
            Default::default(),
            placement(Some("region one")),
            "key one",
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 302 });
    timeout(WATCH, assert_idle(&destination)).await.unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}
