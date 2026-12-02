//! Snapshot iterator coverage using only synthetic loopback peers.
use crate::{Error, ListImagesOptions, ListSnapshotsOptions, ProjectReadClient, ProjectTokenAuth};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-iteration-jwt";
const PROJECT: &str = "synthetic-iteration-project";
const TOKEN: &str = "synthetic-iteration-token";
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);

async fn setup() -> (TcpListener, ProjectReadClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/proxy/v2///", listener.local_addr().unwrap());
    let client = ProjectReadClient::new(ProjectTokenAuth::new(&base, JWT, PROJECT).unwrap());
    (listener, client)
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}

async fn request(listener: &TcpListener) -> (TcpStream, String, Vec<u8>) {
    timeout(WAIT, async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let end = loop {
            let mut buf = [0; 2048];
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() <= 131_072);
            if let Some(pos) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
        let len = head
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        while bytes.len() < end + len {
            let mut buf = [0; 2048];
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() <= 131_072);
        }
        assert_eq!(bytes.len(), end + len);
        (stream, head, bytes[end..].to_vec())
    })
    .await
    .expect("request watchdog")
}

async fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(wire.as_bytes()).await.unwrap();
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
        &format!(r#"{{"access_token":"{TOKEN}","expires_in":120}}"#),
    )
    .await;
}

async fn get(listener: &TcpListener, target: &str, status: u16, body: &str) {
    let (mut stream, head, payload) = request(listener).await;
    assert_eq!(
        head.lines().next().unwrap(),
        format!("GET /proxy/v2{target} HTTP/1.1")
    );
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains(&format!("\r\nauthorization: bearer {TOKEN}\r\n")));
    assert!(lower.contains("\r\naccept-encoding: identity\r\n"));
    assert!(payload.is_empty());
    respond(&mut stream, status, body).await;
}

fn snapshot(id: &str) -> Value {
    json!({"id":id,"name":"raw name","status":"future-status","region_id":"home",
        "kind":"future-kind","class":"future-class","region_ids":["a","a","雪"],
        "created_at":"2024-02-29T12:13:14+02:30","updated_at":"2020-01-02T03:04:05Z"})
}

fn page(ids: &[&str], cursor: Option<&str>) -> String {
    json!({"snapshots":ids.iter().map(|id| snapshot(id)).collect::<Vec<_>>(), "next_cursor":cursor})
        .to_string()
}

#[tokio::test]
async fn owned_filters_are_lazy_and_empty_intermediate_page_is_skipped() {
    let (listener, client) = setup().await;
    let mut iter = {
        let name = String::from("n +/é");
        let sandbox = String::from("s +/雪");
        let cursor = String::from("");
        client.iter_snapshots(ListSnapshotsOptions {
            name: Some(&name),
            sandbox_id: Some(&sandbox),
            cursor: Some(&cursor),
            limit: Some(2),
        })
    };
    drop(client);
    quiet(&listener).await;
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        get(
            &listener,
            "/snapshots/search?cursor=&limit=2&name=n+%2B%2F%C3%A9&sandbox_id=s+%2B%2F%E9%9B%AA",
            200,
            &page(&["first"], Some("next +/雪")),
        )
        .await;
        get(&listener, "/snapshots/search?cursor=next+%2B%2F%E9%9B%AA&limit=2&name=n+%2B%2F%C3%A9&sandbox_id=s+%2B%2F%E9%9B%AA", 200, &page(&[], Some("last+"))).await;
        get(&listener, "/snapshots/search?cursor=last%2B&limit=2&name=n+%2B%2F%C3%A9&sandbox_id=s+%2B%2F%E9%9B%AA", 200, &page(&["second"], None)).await;
        quiet(&listener).await;
    });
    assert_eq!(
        timeout(WAIT, iter.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .expose_id(),
        "first"
    );
    assert_eq!(
        timeout(WAIT, iter.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .expose_id(),
        "second"
    );
    assert!(timeout(WAIT, iter.next()).await.unwrap().unwrap().is_none());
    timeout(WAIT, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn clone_shares_snapshot_capability_but_not_image_capability() {
    let (listener, client) = setup().await;
    // Construct before the original client discovers the fallback, so sharing is observable.
    let mut iter = client.iter_snapshots(ListSnapshotsOptions::default());
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        get(&listener, "/snapshots/search", 404, "{}").await;
        get(&listener, "/snapshots", 200, &page(&[], None)).await;
        get(
            &listener,
            "/images/search?anonymous=false",
            200,
            r#"{"images":[]}"#,
        )
        .await;
        get(&listener, "/snapshots", 200, &page(&["from-list"], None)).await;
        quiet(&listener).await;
    });
    timeout(WAIT, client.list_snapshots(ListSnapshotsOptions::default()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, client.list_images(ListImagesOptions::default()))
        .await
        .unwrap()
        .unwrap();
    drop(client);
    assert_eq!(
        timeout(WAIT, iter.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .expose_id(),
        "from-list"
    );
    assert!(timeout(WAIT, iter.next()).await.unwrap().unwrap().is_none());
    timeout(WAIT, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn nonadjacent_initial_cursor_cycle_yields_all_items_and_fuses() {
    let (listener, client) = setup().await;
    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("initial"),
        limit: Some(3),
        ..Default::default()
    });
    let server = tokio::spawn(async move {
        exchange(&listener).await;
        get(
            &listener,
            "/snapshots/search?cursor=initial&limit=3",
            200,
            &page(&["one", "dup"], Some("middle")),
        )
        .await;
        get(
            &listener,
            "/snapshots/search?cursor=middle&limit=3",
            200,
            &page(&["dup"], Some("last")),
        )
        .await;
        get(
            &listener,
            "/snapshots/search?cursor=last&limit=3",
            200,
            &page(&["final"], Some("initial")),
        )
        .await;
        quiet(&listener).await;
    });
    for id in ["one", "dup", "dup", "final"] {
        assert_eq!(
            timeout(WAIT, iter.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .expose_id(),
            id
        );
    }
    assert!(matches!(
        timeout(WAIT, iter.next()).await.unwrap(),
        Err(Error::PaginationCycle)
    ));
    for _ in 0..2 {
        assert!(timeout(WAIT, iter.next()).await.unwrap().unwrap().is_none());
    }
    timeout(WAIT, server).await.unwrap().unwrap();
}
