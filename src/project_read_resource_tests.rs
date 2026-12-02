//! Loopback-only integration coverage for project-token sandbox and image reads.
//! These fixtures exercise the public client, not the parser in isolation.

use super::{
    Error, ImageSummary, ProjectReadClient, ProjectTokenAuth, SandboxDetail, SandboxState,
};
use serde_json::{json, Value};
use std::{collections::HashMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-jwt-resource";
const PROJECT: &str = "synthetic-project-resource";
const TOKEN: &str = "synthetic-project-access";
const MEDIA: &str = "Content-Type: application/json\r\n";
const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(35);

#[derive(Clone, Copy)]
enum Kind {
    Sandbox,
    Image,
}

enum ReadResult {
    Sandbox(SandboxDetail),
    Image(ImageSummary),
}

impl std::fmt::Debug for ReadResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sandbox(v) => f.debug_tuple("Sandbox").field(v).finish(),
            Self::Image(v) => f.debug_tuple("Image").field(v).finish(),
        }
    }
}

struct Request {
    line: String,
    headers: HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

async fn read_request(stream: &mut TcpStream) -> Request {
    timeout(WATCH, async {
        let mut bytes = Vec::new();
        let end = loop {
            let mut buf = [0; 4096];
            let count = stream.read(&mut buf).await.unwrap();
            assert_ne!(count, 0, "EOF before request headers");
            bytes.extend_from_slice(&buf[..count]);
            assert!(bytes.len() <= 131_072);
            if let Some(index) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                break index + 4;
            }
        };
        let mut lines = std::str::from_utf8(&bytes[..end]).unwrap().split("\r\n");
        let line = lines.next().unwrap().to_owned();
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        for header in lines.filter(|v| !v.is_empty()) {
            let (name, value) = header.split_once(':').unwrap();
            headers
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(value.trim().to_owned());
        }
        let length = headers
            .get("content-length")
            .map_or(0, |v| v[0].parse::<usize>().unwrap());
        while bytes.len() < end + length {
            let mut buf = [0; 4096];
            let count = stream.read(&mut buf).await.unwrap();
            assert_ne!(count, 0, "EOF before request body");
            bytes.extend_from_slice(&buf[..count]);
        }
        assert_eq!(bytes.len(), end + length);
        Request {
            line,
            headers,
            body: bytes[end..].to_vec(),
        }
    })
    .await
    .expect("request watchdog")
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCH, listener.accept())
        .await
        .expect("accept watchdog")
        .unwrap()
        .0
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up request"
    );
}

async fn send(stream: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let _ = stream.write_all(body).await;
}

fn sandbox() -> Value {
    json!({"id":"sb-region-west", "name":"synthetic-name", "status":"running", "class":"small", "region_id":"", "cpu":1.5, "cores_max":2, "memory_mib":2048, "disk_mib":4096, "port_map":[{"host_port":1234,"vm_port":8080,"proto":"tcp","port_extra":"retained"}], "extra":{"nested":[1,true,null]}})
}

fn image() -> Value {
    json!({"id":"image-result", "name":"synthetic-image", "status":"future-state", "region_id":"region", "origin":"future-origin", "class":"future-class", "retention":"idle", "region_ids":["r1","r2"], "created_at":"2024-02-29T12:00:00Z", "updated_at":"2020-01-02T03:04:05Z", "format_version":-3, "anonymous":true, "format_outdated":false, "platform":true, "default":false, "deprecated":true})
}

fn valid(kind: Kind) -> Vec<u8> {
    match kind {
        Kind::Sandbox => sandbox(),
        Kind::Image => image(),
    }
    .to_string()
    .into_bytes()
}

fn check_get(req: &Request, target: &str) {
    assert_eq!(req.line, format!("GET {target} HTTP/1.1"));
    for (name, value) in [
        ("authorization", format!("Bearer {TOKEN}")),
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
    if let Some(length) = req.headers.get("content-length") {
        assert_eq!(length, &["0"]);
    }
    let raw = format!("{} {:?} {:?}", req.line, req.headers, req.body);
    assert!(!raw.contains(JWT));
    assert!(!raw.contains(PROJECT));
    assert!(!req.line.contains('?'));
}

async fn exchange(listener: &TcpListener) {
    let mut stream = accept(listener).await;
    let req = read_request(&mut stream).await;
    assert_eq!(req.line, "POST /proxy/v2/auth/token HTTP/1.1");
    assert_eq!(req.headers["authorization"], [format!("Bearer {JWT}")]);
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(body["project_id"], PROJECT);
    assert_eq!(body["subject_token"], JWT);
    send(
        &mut stream,
        200,
        MEDIA,
        format!("{{\"access_token\":\"{TOKEN}\",\"expires_in\":120}}").as_bytes(),
    )
    .await;
}

async fn perform(client: &ProjectReadClient, kind: Kind, id: &str) -> Result<ReadResult, Error> {
    match kind {
        Kind::Sandbox => client.get_sandbox(id).await.map(ReadResult::Sandbox),
        Kind::Image => client.get_image(id).await.map(ReadResult::Image),
    }
}

// Every case uses a fresh provider so the full POST + GET path is exercised.
// Chunked mode writes an entire valid envelope, not just an incomplete prefix.
async fn run(
    kind: Kind,
    id: &str,
    expected_target: &str,
    headers: &str,
    payload: Vec<u8>,
    chunked: bool,
) -> Result<ReadResult, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/proxy/v2///", listener.local_addr().unwrap());
    let client = ProjectReadClient::new(ProjectTokenAuth::new(&base, JWT, PROJECT).unwrap());
    let target = expected_target.to_owned();
    let headers = headers.to_owned();
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let mut stream = accept(&listener).await;
        let request = read_request(&mut stream).await;
        check_get(&request, &target);
        if chunked {
            let head = format!("HTTP/1.1 200 OK\r\n{headers}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
            stream.write_all(head.as_bytes()).await.unwrap();
            for chunk in payload.chunks(1024) {
                let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
                frame.extend_from_slice(chunk);
                frame.extend_from_slice(b"\r\n");
                if stream.write_all(&frame).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        } else {
            send(&mut stream, 200, &headers, &payload).await;
        }
        quiet(&listener).await;
    });
    let result = timeout(WATCH, perform(&client, kind, id))
        .await
        .expect("client watchdog");
    server.await.unwrap();
    result
}

fn target(kind: Kind) -> &'static str {
    match kind {
        Kind::Sandbox => "/proxy/v2/sandboxes/alias",
        Kind::Image => "/proxy/v2/images/alias",
    }
}

#[tokio::test]
async fn routes_opaque_ids_and_full_typed_projections() {
    for (kind, id, path) in [
        (
            Kind::Sandbox,
            "a /%?#é😀",
            "/proxy/v2/sandboxes/a%20%2F%25%3F%23%C3%A9%F0%9F%98%80",
        ),
        (
            Kind::Image,
            "a /%?#é😀",
            "/proxy/v2/images/a%20%2F%25%3F%23%C3%A9%F0%9F%98%80",
        ),
        (Kind::Sandbox, "alias", "/proxy/v2/sandboxes/alias"),
        (Kind::Image, "Search", "/proxy/v2/images/Search"),
    ] {
        match run(kind, id, path, MEDIA, valid(kind), false)
            .await
            .unwrap()
        {
            ReadResult::Sandbox(v) => {
                assert_eq!(v.id, "sb-region-west");
                assert_eq!(v.name, "synthetic-name");
                assert_eq!(v.state, SandboxState::Started);
                assert_eq!(v.region_id, "region-west");
                assert_eq!(
                    (v.cpu, v.cores_max, v.memory_mib, v.disk_mib),
                    (1.5, 2.0, 2048, 4096)
                );
                assert_eq!(
                    (
                        v.port_map[0].host_port,
                        v.port_map[0].vm_port,
                        v.port_map[0].proto.as_str()
                    ),
                    (1234, 8080, "tcp")
                );
                assert_eq!(v.port_map[0].extra["port_extra"], "retained");
                assert_eq!(v.extra["extra"]["nested"], json!([1, true, null]));
            }
            ReadResult::Image(v) => {
                assert_eq!(v.expose_id(), "image-result");
                assert_eq!(v.expose_name(), Some("synthetic-image"));
                assert_eq!(v.expose_status(), "future-state");
                assert_eq!(v.expose_sandbox_class(), "future-class");
                assert_eq!(v.expose_origin(), "future-origin");
                assert_eq!(v.expose_retention(), "idle");
                assert_eq!(v.expose_region_id(), "region");
                assert_eq!(v.expose_region_ids(), ["r1", "r2"]);
                assert_eq!(v.expose_created_at(), "2024-02-29T12:00:00Z");
                assert_eq!(v.expose_updated_at(), "2020-01-02T03:04:05Z");
                assert_eq!(v.format_version(), -3);
                assert!(v.is_anonymous() && v.is_platform() && v.is_deprecated());
                assert!(!v.is_format_outdated() && !v.is_default());
            }
        }
    }
}

#[tokio::test]
async fn invalid_references_never_acquire_token() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/proxy/v2", listener.local_addr().unwrap());
    let client = ProjectReadClient::new(ProjectTokenAuth::new(&base, JWT, PROJECT).unwrap());
    for id in [
        "",
        " ",
        "\t\n\r",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{a0}\u{2003}",
        ".",
        "..",
    ] {
        assert_eq!(
            client.get_sandbox(id).await.unwrap_err(),
            Error::InvalidSandboxId
        );
        assert_eq!(
            client.get_image(id).await.unwrap_err(),
            Error::InvalidConfig
        );
    }
    assert_eq!(
        client.get_image("search").await.unwrap_err(),
        Error::InvalidConfig
    );
    quiet(&listener).await;
    let debug = format!("{client:?}");
    for secret in [JWT, PROJECT, TOKEN, &base] {
        assert!(!debug.contains(secret));
    }
}

#[tokio::test]
async fn sandbox_state_mapping_and_future_values() {
    for (status, state) in [
        ("queued", SandboxState::Queued),
        ("pending", SandboxState::Creating),
        ("assigned", SandboxState::Creating),
        ("booting", SandboxState::Starting),
        ("running", SandboxState::Started),
        ("pausing", SandboxState::Pausing),
        ("paused", SandboxState::Paused),
        ("stopping", SandboxState::Stopping),
        ("stopped", SandboxState::Stopped),
        ("deleting", SandboxState::Destroying),
        ("deleted", SandboxState::Destroyed),
        ("failed", SandboxState::Error),
        ("lost", SandboxState::Error),
        ("future-state", SandboxState::Unknown),
    ] {
        let mut value = sandbox();
        value["status"] = json!(status);
        let result = run(
            Kind::Sandbox,
            "alias",
            target(Kind::Sandbox),
            MEDIA,
            value.to_string().into_bytes(),
            false,
        )
        .await
        .unwrap();
        let ReadResult::Sandbox(detail) = result else {
            panic!("wrong projection")
        };
        assert_eq!(detail.status, status);
        assert_eq!(detail.state, state);
    }
}

#[tokio::test]
async fn strict_headers_and_whole_json_for_both_projections() {
    for kind in [Kind::Sandbox, Kind::Image] {
        let original = valid(kind);
        for headers in [
            MEDIA,
            "Content-Type: application/problem+json; charset=utf-8\r\n",
            "Content-Type: application/json\r\nContent-Encoding: IdEnTiTy\r\n",
        ] {
            assert!(run(
                kind,
                "alias",
                target(kind),
                headers,
                original.clone(),
                false
            )
            .await
            .is_ok());
        }
        for headers in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
            assert_eq!(run(kind, "alias", target(kind), headers, original.clone(), false).await.unwrap_err(), Error::InvalidResponse, "{headers}");
        }
        let text = String::from_utf8(original).unwrap();
        let prefix = text.strip_suffix('}').unwrap();
        let mut invalid_utf8 = format!("{prefix},\"ignored\":\"").into_bytes();
        invalid_utf8.extend_from_slice(b"\xff\"}");
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend_from_slice(text.as_bytes());
        for bytes in [
            b"{}".to_vec(),
            bom,
            invalid_utf8,
            format!("{prefix},\"ignored\":{{\"nested\":{{\"x\":1,\"x\":2}}}}}}").into_bytes(),
            format!("{text} trailing").into_bytes(),
            format!("{prefix},\"ignored\":[1,]}}").into_bytes(),
        ] {
            assert_eq!(
                run(kind, "alias", target(kind), MEDIA, bytes, false)
                    .await
                    .unwrap_err(),
                Error::InvalidResponse
            );
        }
        let mut malformed = match kind {
            Kind::Sandbox => sandbox(),
            Kind::Image => image(),
        };
        match kind {
            Kind::Sandbox => malformed["port_map"][0]["host_port"] = json!(0),
            Kind::Image => malformed["retention"] = json!("future"),
        }
        assert_eq!(
            run(
                kind,
                "alias",
                target(kind),
                MEDIA,
                malformed.to_string().into_bytes(),
                false
            )
            .await
            .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn full_streaming_envelopes_at_inclusive_limit_and_overflow() {
    for kind in [Kind::Sandbox, Kind::Image] {
        for (size, expected) in [(65_536, None), (65_537, Some(Error::ResponseTooLarge))] {
            let mut body = valid(kind);
            body.resize(size, b' ');
            let result = run(kind, "alias", target(kind), MEDIA, body, true).await;
            match expected {
                None => {
                    result.unwrap();
                }
                Some(error) => assert_eq!(result.unwrap_err(), error),
            }
        }
    }
}

#[tokio::test]
async fn image_literal_signed_i32_mode_on_actual_read() {
    for (number, expected) in [
        ("-0", Some(0)),
        ("0", Some(0)),
        ("-2147483648", Some(i32::MIN)),
        ("2147483647", Some(i32::MAX)),
        ("-2147483649", None),
        ("2147483648", None),
        ("1.0", None),
        ("-0.0", None),
        ("1e0", None),
    ] {
        let raw = image().to_string().replace(
            "\"format_version\":-3",
            &format!("\"format_version\":{number}"),
        );
        let result = run(
            Kind::Image,
            "alias",
            target(Kind::Image),
            MEDIA,
            raw.into_bytes(),
            false,
        )
        .await;
        match expected {
            Some(expected) => {
                let ReadResult::Image(value) = result.unwrap() else {
                    panic!("wrong projection")
                };
                assert_eq!(value.format_version(), expected, "{number}");
            }
            None => assert_eq!(result.unwrap_err(), Error::InvalidResponse, "{number}"),
        }
    }
}

#[tokio::test]
async fn response_urls_are_data_never_followed() {
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/synthetic-target",
        destination.local_addr().unwrap()
    );
    for kind in [Kind::Sandbox, Kind::Image] {
        let mut envelope = match kind {
            Kind::Sandbox => sandbox(),
            Kind::Image => image(),
        };
        envelope["toolbox_url"] = json!(url);
        envelope["download_url"] = json!(url);
        assert!(run(
            kind,
            "alias",
            target(kind),
            MEDIA,
            envelope.to_string().into_bytes(),
            false
        )
        .await
        .is_ok());
    }
    quiet(&destination).await;
}

#[tokio::test]
async fn non_401_status_and_redirect_precede_body_and_never_follow() {
    for status in [302, 403] {
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/proxy/v2", listener.local_addr().unwrap());
        let dest = format!("http://{}/other", destination.local_addr().unwrap());
        let client = ProjectReadClient::new(ProjectTokenAuth::new(&base, JWT, PROJECT).unwrap());
        let server = tokio::spawn(async move {
            exchange(&listener).await;
            let mut stream = accept(&listener).await;
            check_get(&read_request(&mut stream).await, "/proxy/v2/images/alias");
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {dest}\r\nContent-Type: text/plain\r\nContent-Length: 9999\r\n\r\n").as_bytes()).await.unwrap();
            let mut byte = [0; 1];
            match timeout(WATCH, stream.read(&mut byte)).await.unwrap() {
                Ok(0) => (),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                other => panic!("expected response to be dropped: {other:?}"),
            }
            quiet(&listener).await;
        });
        let error = timeout(Duration::from_secs(2), client.get_image("alias"))
            .await
            .expect("status must not read body")
            .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        for text in [format!("{error:?}"), format!("{error}")] {
            for secret in [JWT, PROJECT, TOKEN, &base, "alias"] {
                assert!(!text.contains(secret));
            }
        }
        server.await.unwrap();
        quiet(&destination).await;
    }
}
