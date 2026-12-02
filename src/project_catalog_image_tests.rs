//! Synthetic loopback coverage for project-token image catalog pages.
//! This module is wired into the crate by the integration lane.

use super::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-image-jwt";
const PROJECT: &str = "synthetic-image-project";
const TOKEN: &str = "synthetic-image-token";
const KEY: &str = "synthetic-image-api-key";
const JSON: &str = "Content-Type: application/json\r\n";
const WATCH: Duration = Duration::from_secs(3);

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/proxy/v2", listener.local_addr().unwrap());
    (listener, base)
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCH, listener.accept()).await.unwrap().unwrap().0
}

async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    timeout(WATCH, async {
        let mut data = Vec::new();
        let end = loop {
            let mut chunk = [0; 2048];
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            data.extend_from_slice(&chunk[..n]);
            assert!(data.len() < 131_072);
            if let Some(i) = data.windows(4).position(|v| v == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8(data[..end].to_vec()).unwrap();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        while data.len() < end + length {
            let mut chunk = [0; 2048];
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            data.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(data.len(), end + length);
        (head, data[end..].to_vec())
    })
    .await
    .unwrap()
}

async fn send(stream: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let _ = stream.write_all(body).await;
}

async fn exchange(listener: &TcpListener) {
    let mut stream = accept(listener).await;
    let (head, body) = request(&mut stream).await;
    assert!(head.starts_with("POST /proxy/v2/auth/token HTTP/1.1\r\n"));
    assert!(head
        .to_ascii_lowercase()
        .contains(&format!("\r\nauthorization: bearer {JWT}\r\n")));
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["subject_token"], JWT);
    assert_eq!(body["project_id"], PROJECT);
    send(
        &mut stream,
        200,
        JSON,
        format!("{{\"access_token\":\"{TOKEN}\",\"expires_in\":120}}").as_bytes(),
    )
    .await;
}

async fn get(listener: &TcpListener, target: &str, bearer: &str) -> TcpStream {
    let mut stream = accept(listener).await;
    let (head, body) = request(&mut stream).await;
    assert_eq!(
        head.lines().next().unwrap(),
        format!("GET /proxy/v2{target} HTTP/1.1")
    );
    let lower = head.to_ascii_lowercase();
    for h in [
        format!("authorization: bearer {bearer}"),
        "accept: application/json".to_owned(),
        "accept-encoding: identity".to_owned(),
        "x-daytona-source: sdk-rust".to_owned(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(
            lower.contains(&format!("\r\n{h}\r\n")),
            "missing header {h}"
        );
    }
    assert!(body.is_empty());
    assert!(!lower.contains("\r\ncontent-type:"));
    assert!(!head.contains(JWT));
    assert!(!head.contains(PROJECT));
    stream
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(60), listener.accept())
            .await
            .is_err(),
        "unexpected request"
    );
}

fn client(base: &str) -> ProjectReadClient {
    ProjectReadClient::new(ProjectTokenAuth::new(base, JWT, PROJECT).unwrap())
}

fn item() -> Value {
    json!({"id":"image-id", "name":"image-name", "status":"future", "region_id":"r", "origin":"o", "retention":"idle", "class":"c", "region_ids":["b","a","b"], "created_at":"2024-02-29T12:00:00Z", "updated_at":"2020-01-02T03:04:05Z", "format_version":-7, "anonymous":true, "format_outdated":false, "platform":true, "default":false, "deprecated":true})
}

fn page(count: usize, cursor: Value) -> Vec<u8> {
    json!({"images":vec![item(); count], "next_cursor":cursor})
        .to_string()
        .into_bytes()
}

fn assert_projection(page: &ImageSearchPage, cursor: Option<&str>) {
    assert_eq!(page.expose_next_cursor(), cursor);
    let image = &page.expose_items()[0];
    assert_eq!(image.expose_id(), "image-id");
    assert_eq!(image.expose_name(), Some("image-name"));
    assert_eq!(image.expose_status(), "future");
    assert_eq!(image.expose_sandbox_class(), "c");
    assert_eq!(image.expose_origin(), "o");
    assert_eq!(image.expose_retention(), "idle");
    assert_eq!(image.expose_region_id(), "r");
    assert_eq!(image.expose_region_ids(), ["b", "a", "b"]);
    assert_eq!(image.expose_created_at(), "2024-02-29T12:00:00Z");
    assert_eq!(image.expose_updated_at(), "2020-01-02T03:04:05Z");
    assert_eq!(image.format_version(), -7);
    assert!(image.is_anonymous());
    assert!(!image.is_format_outdated());
    assert!(image.is_platform());
    assert!(!image.is_default());
    assert!(image.is_deprecated());
    assert!(!format!("{page:?} {image:?}").contains("image-id"));
}

#[tokio::test]
async fn query_404_unread_clone_cache_recovery_and_independent_wrapper() {
    let (listener, base) = listener().await;
    let provider = ProjectTokenAuth::new(&base, JWT, PROJECT).unwrap();
    let client = ProjectReadClient::new(provider.clone());
    let independent = ProjectReadClient::new(provider);
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let query = "?cursor=+%2B%2F%C3%A9&limit=7&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA";
        let mut first = get(&listener, &format!("/images/search{query}"), TOKEN).await;
        first
            .write_all(b"HTTP/1.1 404 Missing\r\nContent-Length: 999\r\n\r\n")
            .await
            .unwrap();
        // A stalled 404 body must not delay the alternate route.
        let mut second = get(&listener, &format!("/images{query}"), TOKEN).await;
        send(&mut second, 200, JSON, &page(2, json!("opaque +/雪"))).await;
        drop(first);
        let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, json!(""))).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut s, 410, JSON, br#"{"code":"GONE"}"#).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        quiet(&listener).await;
    });
    let p = client
        .list_images(ListImagesOptions {
            cursor: Some(" +/é"),
            limit: Some(7),
            anonymous: true,
            platform: Some(ImagePlatformFilter::Any),
            sandbox_id: Some("s +/é"),
            name: Some("n +/雪"),
        })
        .await
        .unwrap();
    assert_eq!(p.expose_items().len(), 2);
    assert_projection(&p, Some("opaque +/雪"));
    assert_eq!(
        p.expose_items()[0].expose_id(),
        p.expose_items()[1].expose_id()
    );
    assert_projection(
        &client
            .clone()
            .list_images(Default::default())
            .await
            .unwrap(),
        Some(""),
    );
    assert_projection(
        &independent.list_images(Default::default()).await.unwrap(),
        None,
    );
    assert_projection(&client.list_images(Default::default()).await.unwrap(), None);
    assert_projection(
        &client
            .clone()
            .list_images(Default::default())
            .await
            .unwrap(),
        None,
    );
    server.await.unwrap();
}

#[tokio::test]
async fn exact_501_falls_back_once_and_persists_after_second_route_error() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let mut s = get(
            &listener,
            "/images/search?cursor=&limit=1&anonymous=false&platform=false&sandbox_id=&name=",
            TOKEN,
        )
        .await;
        send(
            &mut s,
            501,
            "Content-Type: application/json; charset=utf-8\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#,
        )
        .await;
        let mut s = get(
            &listener,
            "/images?cursor=&limit=1&anonymous=false&platform=false&sandbox_id=&name=",
            TOKEN,
        )
        .await;
        send(&mut s, 410, JSON, br#"{"code":"GONE"}"#).await;
        let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        quiet(&listener).await;
    });
    let err = client
        .list_images(ListImagesOptions {
            cursor: Some(""),
            limit: Some(1),
            anonymous: false,
            platform: Some(ImagePlatformFilter::ProjectOnly),
            sandbox_id: Some(""),
            name: Some(""),
        })
        .await
        .unwrap_err();
    assert_eq!(err, Error::HttpStatus { status: 410 });
    assert_projection(&client.list_images(Default::default()).await.unwrap(), None);
    server.await.unwrap();
}

#[tokio::test]
async fn nonqualifying_evidence_returns_actual_status_without_fallback() {
    let cases: &[(u16, &str, &[u8])] = &[
        (503, JSON, br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
        (501, JSON, br#"{"code":"wrong"}"#),
        (501, JSON, br#"{}"#),
        (501, JSON, br#"{"nested":{"code":"SEARCH_NOT_CONFIGURED"}}"#),
        (501, JSON, br#"{"code":1}"#),
        (501, JSON, br#"{"code":"SEARCH_NOT_CONFIGURED"} trailing"#),
        (501, JSON, br#"{"code":"SEARCH_NOT_CONFIGURED","code":"SEARCH_NOT_CONFIGURED"}"#),
        (501, "Content-Type: application/problem+json\r\n", br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
        (501, "Content-Type: application/json; charset=utf-8; CHARSET=utf-8\r\n", br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
        (501, "Content-Type: application/json; charset=\"unterminated\r\n", br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
        (501, "Content-Type: application/json\r\nContent-Type: application/json\r\n", br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
        (501, "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
        (501, "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
    ];
    let (listener, base) = listener().await;
    let client = client(&base);
    let cases = cases.to_vec();
    let expected = cases.clone();
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        for (status, headers, body) in cases {
            let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
            send(&mut s, status, headers, body).await;
        }
        quiet(&listener).await;
    });
    for (status, _, _) in expected {
        let error = client.list_images(Default::default()).await.unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        let text = format!("{error:?} {error}");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("SEARCH_NOT_CONFIGURED"));
        assert!(!text.contains(&base));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn entry_cap_lexical_format_and_preflight() {
    let (listener, base) = listener().await;
    let client = client(&base);
    assert_eq!(
        client
            .list_images(ListImagesOptions {
                limit: Some(0),
                ..Default::default()
            })
            .await
            .unwrap_err(),
        Error::InvalidListLimit
    );
    assert_eq!(
        client
            .list_images(ListImagesOptions {
                limit: Some(201),
                ..Default::default()
            })
            .await
            .unwrap_err(),
        Error::InvalidListLimit
    );
    quiet(&listener).await;
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let valid = item().to_string();
        let fractional = valid.replace("\"format_version\":-7", "\"format_version\":1.0");
        assert_ne!(valid, fractional);
        let invalid = format!("{{\"images\":[{fractional}]}}").into_bytes();
        for body in [page(200, json!("")), page(201, Value::Null), invalid] {
            let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
            send(&mut s, 200, JSON, &body).await;
        }
        quiet(&listener).await;
    });
    let p = client.list_images(Default::default()).await.unwrap();
    assert_eq!(p.expose_items().len(), 200);
    assert_projection(&p, Some(""));
    assert_eq!(
        client.list_images(Default::default()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert_eq!(
        client.list_images(Default::default()).await.unwrap_err(),
        Error::InvalidResponse
    );
    server.await.unwrap();
}

#[tokio::test]
async fn project_and_api_key_capabilities_are_independent() {
    let (listener, base) = listener().await;
    let project = client(&base);
    let api = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(base),
    })
    .unwrap();
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 404, "", b"").await;
        let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        let mut s = get(&listener, "/images/search?anonymous=false", KEY).await;
        send(&mut s, 404, "", b"").await;
        let mut s = get(&listener, "/images?anonymous=false", KEY).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut s, 410, JSON, br#"{"code":"GONE"}"#).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        let mut s = get(&listener, "/images?anonymous=false", KEY).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        quiet(&listener).await;
    });
    project.list_images(Default::default()).await.unwrap();
    api.list_images(Default::default()).await.unwrap();
    project.list_images(Default::default()).await.unwrap();
    api.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn remembered_list_requires_exact_410_code_and_does_not_ping_pong() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 404, "", b"").await;
        let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        for body in [
            br#"{"code":"gone"}"#.as_slice(),
            br#"{"nested":{"code":"GONE"}}"#,
            br#"{"code":false}"#,
            br#"{"code":"GONE"}x"#,
        ] {
            let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
            send(&mut s, 410, JSON, body).await;
        }
        let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut s, 410, JSON, br#"{"code":"GONE"}"#).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 404, "", b"").await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        quiet(&listener).await;
    });
    client.list_images(Default::default()).await.unwrap();
    for _ in 0..4 {
        assert_eq!(
            client.list_images(Default::default()).await.unwrap_err(),
            Error::HttpStatus { status: 410 }
        );
    }
    assert_eq!(
        client.list_images(Default::default()).await.unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    client.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn image_success_body_byte_cap_and_code_body_failures() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        for size in [65_536, 65_537] {
            let mut body = page(1, json!(""));
            body.resize(size, b' ');
            let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
            send(&mut s, 200, JSON, &body).await;
        }
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        let mut body = br#"{"code":"SEARCH_NOT_CONFIGURED"}"#.to_vec();
        body.resize(65_537, b' ');
        send(&mut s, 501, JSON, &body).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        s.write_all(b"HTTP/1.1 501 Test\r\nContent-Type: application/json\r\nContent-Length: 999\r\nConnection: close\r\n\r\n{\"code\":").await.unwrap();
        drop(s);
        quiet(&listener).await;
    });
    assert_projection(
        &client.list_images(Default::default()).await.unwrap(),
        Some(""),
    );
    assert_eq!(
        client.list_images(Default::default()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    for _ in 0..2 {
        assert_eq!(
            client.list_images(Default::default()).await.unwrap_err(),
            Error::HttpStatus { status: 501 }
        );
    }
    server.await.unwrap();
}

async fn refresh(listener: &TcpListener, token: &str) {
    let mut stream = accept(listener).await;
    let (head, body) = request(&mut stream).await;
    assert!(head.starts_with("POST /proxy/v2/auth/token HTTP/1.1\r\n"));
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["project_id"], PROJECT);
    send(
        &mut stream,
        200,
        JSON,
        format!("{{\"access_token\":\"{token}\",\"expires_in\":120}}").as_bytes(),
    )
    .await;
}

#[tokio::test]
async fn both_logical_routes_each_refresh_and_replay_once() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let mut s = get(
            &listener,
            "/images/search?cursor=%2B&anonymous=false",
            TOKEN,
        )
        .await;
        send(&mut s, 401, "", b"").await;
        refresh(&listener, "synthetic-token-two").await;
        let mut s = get(
            &listener,
            "/images/search?cursor=%2B&anonymous=false",
            "synthetic-token-two",
        )
        .await;
        send(&mut s, 404, "", b"").await;
        let mut s = get(
            &listener,
            "/images?cursor=%2B&anonymous=false",
            "synthetic-token-two",
        )
        .await;
        send(&mut s, 401, "", b"").await;
        refresh(&listener, "synthetic-token-three").await;
        let mut s = get(
            &listener,
            "/images?cursor=%2B&anonymous=false",
            "synthetic-token-three",
        )
        .await;
        send(&mut s, 200, JSON, &page(1, json!("+"))).await;
        quiet(&listener).await;
    });
    let page = client
        .list_images(ListImagesOptions {
            cursor: Some("+"),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_projection(&page, Some("+"));
    server.await.unwrap();
}

#[tokio::test]
async fn final_401_never_falls_back() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 401, "", b"").await;
        refresh(&listener, "synthetic-token-two").await;
        let mut s = get(
            &listener,
            "/images/search?anonymous=false",
            "synthetic-token-two",
        )
        .await;
        send(&mut s, 401, JSON, br#"{"code":"SEARCH_NOT_CONFIGURED"}"#).await;
        quiet(&listener).await;
    });
    assert_eq!(
        client.list_images(Default::default()).await.unwrap_err(),
        Error::HttpStatus { status: 401 }
    );
    server.await.unwrap();
}

#[tokio::test]
async fn timeout_during_code_body_wins_and_does_not_fallback() {
    let (listener, base) = listener().await;
    let auth = ProjectTokenAuth::new(&base, JWT, PROJECT).unwrap();
    let client = ProjectReadClient::new_with_timeout_for_test(auth, Duration::from_millis(200));
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        s.write_all(
            b"HTTP/1.1 501 Test\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n{",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(s);
        quiet(&listener).await;
    });
    assert_eq!(
        client.list_images(Default::default()).await.unwrap_err(),
        Error::Timeout
    );
    server.await.unwrap();
}

#[tokio::test]
async fn capability_store_survives_cancellation_during_fallback() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let worker = client.clone();
    let (arrived, observed) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
        send(&mut s, 404, "", b"").await;
        let s = get(&listener, "/images?anonymous=false", TOKEN).await;
        arrived.send(()).unwrap();
        wait.await.unwrap();
        drop(s);
        let mut s = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut s, 200, JSON, &page(1, Value::Null)).await;
        quiet(&listener).await;
    });
    let task = tokio::spawn(async move { worker.list_images(Default::default()).await });
    timeout(WATCH, observed).await.unwrap().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();
    assert_projection(&client.list_images(Default::default()).await.unwrap(), None);
    server.await.unwrap();
}

#[tokio::test]
async fn image_success_lexical_and_strict_integration() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        let template = item().to_string();
        for version in [
            "-0",
            "-2147483648",
            "2147483647",
            "2147483648",
            "-2147483649",
            "1e0",
            "1.0",
        ] {
            let image = template.replace(
                "\"format_version\":-7",
                &format!("\"format_version\":{version}"),
            );
            let body = format!("{{\"images\":[{image}]}}");
            let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
            send(&mut s, 200, JSON, body.as_bytes()).await;
        }
        let mut oversized_items = vec![item(); 201];
        oversized_items[0] = json!({});
        let bodies = [
            json!({"images": oversized_items}).to_string(),
            "{\"images\":[],\"images\":[]}".to_string(),
            "{\"images\":[]} trailing".to_string(),
        ];
        for body in bodies {
            let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
            send(&mut s, 200, JSON, body.as_bytes()).await;
        }
        let nested = format!(
            r#"{{"images":[],"extra":{}0{}}}"#,
            "[".repeat(129),
            "]".repeat(129)
        );
        for body in [
            nested.into_bytes(),
            b"{\"images\":[],\"extra\":\"\xff\"}".to_vec(),
        ] {
            let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
            send(&mut s, 200, JSON, &body).await;
        }
        for headers in [
            "Content-Type: text/plain\r\n",
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            "Content-Type: application/json; invalid\r\n",
            "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
        ] {
            let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
            send(&mut s, 200, headers, br#"{"images":[]}"#).await;
        }
        for misleading in [false, true] {
            for size in [65_536, 65_537] {
                let mut s = get(&listener, "/images/search?anonymous=false", TOKEN).await;
                let length = if misleading {
                    "Content-Length: 1\r\n"
                } else {
                    ""
                };
                let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{length}Connection: close\r\n\r\n");
                s.write_all(head.as_bytes()).await.unwrap();
                let mut body = br#"{"images":[]}"#.to_vec();
                body.resize(size, b' ');
                s.write_all(format!("{:x}\r\n", body.len()).as_bytes())
                    .await
                    .unwrap();
                let _ = s.write_all(&body).await;
                let _ = s.write_all(b"\r\n0\r\n\r\n").await;
            }
        }
        quiet(&listener).await;
    });
    for expected in [0, i32::MIN, i32::MAX] {
        let page = client.list_images(Default::default()).await.unwrap();
        assert_eq!(page.expose_items()[0].format_version(), expected);
    }
    for _ in 0..4 {
        assert_eq!(
            client.list_images(Default::default()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    assert_eq!(
        client.list_images(Default::default()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    for _ in 0..9 {
        assert_eq!(
            client.list_images(Default::default()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for _ in 0..2 {
        assert!(client.list_images(Default::default()).await.is_ok());
        assert_eq!(
            client.list_images(Default::default()).await.unwrap_err(),
            Error::ResponseTooLarge
        );
    }
    server.await.unwrap();
}

#[tokio::test]
async fn overlapping_clones_capture_initial_mode_and_last_store_wins() {
    let (listener, base) = listener().await;
    let client = client(&base);
    let (a_arrived, wait_a) = tokio::sync::oneshot::channel();
    let (b_fallback, wait_b) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        // A has captured search before B changes the shared mode.
        let mut a = get(&listener, "/images/search?cursor=a&anonymous=false", TOKEN).await;
        a_arrived.send(()).unwrap();
        let mut b = get(&listener, "/images/search?cursor=b&anonymous=false", TOKEN).await;
        send(&mut b, 404, "", b"").await;
        let mut b_list = get(&listener, "/images?cursor=b&anonymous=false", TOKEN).await;
        // Arrival at the fallback proves B's list-mode store has happened.
        b_fallback.send(()).unwrap();
        let mut c = get(&listener, "/images?cursor=c&anonymous=false", TOKEN).await;
        send(&mut c, 410, JSON, br#"{"code":"GONE"}"#).await;
        let mut c_search = get(&listener, "/images/search?cursor=c&anonymous=false", TOKEN).await;
        // C has now stored search. A must still use its captured search mode,
        // store list last, and request list rather than interpreting 404 as list.
        send(&mut a, 404, "", b"").await;
        let mut a_list = get(&listener, "/images?cursor=a&anonymous=false", TOKEN).await;
        send(&mut a_list, 200, JSON, &page(1, json!("a"))).await;
        send(&mut b_list, 200, JSON, &page(1, json!("b"))).await;
        send(&mut c_search, 200, JSON, &page(1, json!("c"))).await;
        let mut next = get(&listener, "/images?anonymous=false", TOKEN).await;
        send(&mut next, 200, JSON, &page(1, Value::Null)).await;
        quiet(&listener).await;
    });
    let a_client = client.clone();
    let a = tokio::spawn(async move {
        a_client
            .list_images(ListImagesOptions {
                cursor: Some("a"),
                ..Default::default()
            })
            .await
    });
    timeout(WATCH, wait_a).await.unwrap().unwrap();
    let b_client = client.clone();
    let b = tokio::spawn(async move {
        b_client
            .list_images(ListImagesOptions {
                cursor: Some("b"),
                ..Default::default()
            })
            .await
    });
    timeout(WATCH, wait_b).await.unwrap().unwrap();
    let c_client = client.clone();
    let c = tokio::spawn(async move {
        c_client
            .list_images(ListImagesOptions {
                cursor: Some("c"),
                ..Default::default()
            })
            .await
    });
    for (task, expected) in [(a, "a"), (b, "b"), (c, "c")] {
        let result = timeout(WATCH, task).await.unwrap().unwrap().unwrap();
        assert_projection(&result, Some(expected));
    }
    assert_projection(
        &timeout(WATCH, client.list_images(Default::default()))
            .await
            .unwrap()
            .unwrap(),
        None,
    );
    timeout(WATCH, server).await.unwrap().unwrap();
}
