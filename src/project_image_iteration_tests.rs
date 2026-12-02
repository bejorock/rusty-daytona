//! Synthetic loopback coverage for project-token image iteration.
//! The integration lane registers this module after the writers join.

use super::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-image-iteration-jwt";
const PROJECT: &str = "synthetic-image-iteration-project";
const TOKEN: &str = "synthetic-image-iteration-token";
const WATCH: Duration = Duration::from_secs(3);

async fn fixture() -> (TcpListener, ProjectReadClient, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/proxy/v2", listener.local_addr().unwrap());
    let client = ProjectReadClient::new(ProjectTokenAuth::new(&base, JWT, PROJECT).unwrap());
    (listener, client, base)
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(60), listener.accept())
            .await
            .is_err(),
        "unexpected request"
    );
}

async fn request(listener: &TcpListener) -> (TcpStream, String, Vec<u8>) {
    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let (head, body) = timeout(WATCH, async {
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
            assert!(data.len() < 131_072);
        }
        assert_eq!(data.len(), end + length);
        (head, data[end..].to_vec())
    })
    .await
    .unwrap();
    (stream, head, body)
}

async fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WATCH, stream.write_all(wire.as_bytes()))
        .await
        .unwrap()
        .unwrap();
}

async fn exchange(listener: &TcpListener) {
    let (mut stream, head, body) = request(listener).await;
    assert_eq!(
        head.lines().next().unwrap(),
        "POST /proxy/v2/auth/token HTTP/1.1"
    );
    assert!(head
        .to_ascii_lowercase()
        .contains(&format!("\r\nauthorization: bearer {JWT}\r\n")));
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["subject_token"], JWT);
    assert_eq!(body["project_id"], PROJECT);
    respond(
        &mut stream,
        200,
        &format!("{{\"access_token\":\"{TOKEN}\",\"expires_in\":120}}"),
    )
    .await;
}

async fn resource(listener: &TcpListener, path: &str, status: u16, body: &str) {
    let (mut stream, head, body_in) = request(listener).await;
    assert_eq!(
        head.lines().next().unwrap(),
        format!("GET /proxy/v2{path} HTTP/1.1")
    );
    let lower = head.to_ascii_lowercase();
    for header in [
        format!("authorization: bearer {TOKEN}"),
        "accept: application/json".to_owned(),
        "accept-encoding: identity".to_owned(),
        "x-daytona-source: sdk-rust".to_owned(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(
            lower.contains(&format!("\r\n{header}\r\n")),
            "missing {header}"
        );
    }
    assert!(body_in.is_empty());
    assert!(!lower.contains("\r\ncontent-type:"));
    assert!(!head.contains(JWT));
    assert!(!head.contains(PROJECT));
    respond(&mut stream, status, body).await;
}

fn page(ids: &[&str], cursor: Option<&str>) -> String {
    let images: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({
                "id": id, "name": "synthetic-sensitive-item-name", "status": "future-state",
                "class": "future-class", "origin": "origin", "retention": "idle", "region_id": "r",
                "region_ids": ["r", "r"], "created_at": "2024-01-02T03:04:05Z",
                "updated_at": "2024-01-02T03:04:05Z", "format_version": 1,
                "anonymous": true, "format_outdated": false, "platform": true,
                "default": false, "deprecated": false
            })
        })
        .collect();
    json!({"images":images,"next_cursor":cursor}).to_string()
}

async fn next(iter: &mut ProjectImageIterator) -> Result<Option<ImageSummary>, Error> {
    timeout(WATCH, iter.next())
        .await
        .expect("iterator timed out")
}

async fn id(iter: &mut ProjectImageIterator) -> String {
    next(iter).await.unwrap().unwrap().expose_id().to_owned()
}

#[tokio::test]
async fn owned_empty_cursor_lazy_order_no_prefetch_and_static_debug() {
    let (listener, client, base) = fixture().await;
    let mut iter = {
        let cursor = String::new();
        let sandbox = String::from("s +/é");
        let name = String::from("n +/雪");
        client.iter_images(ListImagesOptions {
            cursor: Some(&cursor),
            limit: Some(17),
            anonymous: true,
            platform: Some(ImagePlatformFilter::Any),
            sandbox_id: Some(&sandbox),
            name: Some(&name),
        })
    };
    let empty_debug = format!("{:?}", client.iter_images(Default::default()));
    drop(client);
    let before = format!("{iter:?}");
    assert_eq!(before, empty_debug);
    quiet(&listener).await;
    let server = async {
        exchange(&listener).await;
        resource(&listener, "/images/search?cursor=&limit=17&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA", 200, &page(&["one", "dup", "dup"], Some("next +/雪"))).await;
    };
    let (first, ()) = tokio::join!(next(&mut iter), server);
    let first = first.unwrap().unwrap();
    assert_eq!(first.expose_id(), "one");
    assert_eq!(first.expose_status(), "future-state");
    assert_eq!(format!("{iter:?}"), before);
    quiet(&listener).await;
    assert_eq!(id(&mut iter).await, "dup");
    quiet(&listener).await;
    assert_eq!(id(&mut iter).await, "dup");
    quiet(&listener).await;
    let body = page(&["dup", "tail"], Some(""));
    let server = resource(&listener, "/images/search?cursor=next+%2B%2F%E9%9B%AA&limit=17&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA", 200, &body);
    let (first, ()) = tokio::join!(next(&mut iter), server);
    assert_eq!(first.unwrap().unwrap().expose_id(), "dup");
    assert_eq!(format!("{iter:?}"), before);
    quiet(&listener).await;
    assert_eq!(id(&mut iter).await, "tail");
    assert!(next(&mut iter).await.unwrap().is_none());
    assert!(next(&mut iter).await.unwrap().is_none());
    assert_eq!(format!("{iter:?}"), before);
    for secret in [
        JWT,
        PROJECT,
        TOKEN,
        &base,
        "s +/é",
        "n +/雪",
        "next +/雪",
        "synthetic-sensitive-item-name",
        "17",
        "dup",
    ] {
        assert!(!before.contains(secret));
    }
    quiet(&listener).await;
}

#[tokio::test]
async fn fallback_is_shared_with_original_client_and_retains_filters_on_each_page() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_images(ListImagesOptions {
        cursor: Some("start"),
        limit: Some(8),
        anonymous: true,
        platform: Some(ImagePlatformFilter::ProjectOnly),
        sandbox_id: Some("s/雪"),
        name: Some("n +"),
    });
    quiet(&listener).await;
    let server = async {
        exchange(&listener).await;
        resource(&listener, "/images/search?cursor=start&limit=8&anonymous=true&platform=false&sandbox_id=s%2F%E9%9B%AA&name=n+%2B", 404, "").await;
        resource(&listener, "/images?cursor=start&limit=8&anonymous=true&platform=false&sandbox_id=s%2F%E9%9B%AA&name=n+%2B", 200, &page(&["a", "b"], Some("middle"))).await;
    };
    let (first, ()) = tokio::join!(next(&mut iter), server);
    assert_eq!(first.unwrap().unwrap().expose_id(), "a");
    assert_eq!(id(&mut iter).await, "b");
    quiet(&listener).await;
    // A direct call through the original client observes the iterator clone's fallback.
    let body = page(&["direct"], None);
    let server = resource(&listener, "/images?anonymous=false", 200, &body);
    let (direct, ()) = tokio::join!(
        timeout(WATCH, client.list_images(Default::default())),
        server
    );
    assert_eq!(
        direct.unwrap().unwrap().expose_items()[0].expose_id(),
        "direct"
    );
    let body = page(&["c", "c"], Some(""));
    let server = resource(&listener, "/images?cursor=middle&limit=8&anonymous=true&platform=false&sandbox_id=s%2F%E9%9B%AA&name=n+%2B", 200, &body);
    let (first, ()) = tokio::join!(next(&mut iter), server);
    assert_eq!(first.unwrap().unwrap().expose_id(), "c");
    quiet(&listener).await;
    assert_eq!(id(&mut iter).await, "c");
    assert!(next(&mut iter).await.unwrap().is_none());
    quiet(&listener).await;
}

#[tokio::test]
async fn invalid_limit_is_lazy_once_and_fused_without_exchange() {
    let (listener, client, _) = fixture().await;
    for limit in [0, 201] {
        let mut iter = client.iter_images(ListImagesOptions {
            limit: Some(limit),
            ..Default::default()
        });
        quiet(&listener).await;
        assert_eq!(next(&mut iter).await.unwrap_err(), Error::InvalidListLimit);
        assert!(next(&mut iter).await.unwrap().is_none());
        assert!(next(&mut iter).await.unwrap().is_none());
        quiet(&listener).await;
    }
}
