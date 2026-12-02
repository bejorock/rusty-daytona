//! Synthetic builder-context wire composition; tar bytes are inspected, never extracted.
use crate::{DaytonaClient, DaytonaConfig, ImageBuildOptions, ImageBuilder, ImagePullArchitecture};
use std::{fs, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const OUTER: Duration = Duration::from_secs(15);
const QUIET: Duration = Duration::from_millis(150);
const KEY: &str = "synthetic-platform-key";
const TOKEN: &str = "synthetic-storage-token";
const ID: &str = "ctx/a 雪";
const REGION: &str = "server-region";
const PAYLOAD: &[u8] = b"\0\xffarbitrary\nlocal payload\x80";
const DOCKERFILE: &[u8] =
    b"FROM alpine\nRUN echo before\nCOPY [\".daytona-context/1/input.bin\", \"/app/input.bin\"]\n";

fn builder() -> (tempfile::TempDir, ImageBuilder) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.bin");
    fs::write(&path, PAYLOAD).unwrap();
    let builder = ImageBuilder::from_registry("alpine")
        .unwrap()
        .run_commands(&["echo before"])
        .unwrap()
        .add_local_file(&path, "/app/")
        .unwrap();
    (dir, builder)
}

// Inspect the packed archive directly, validating bounds and contents, without extraction.
fn inspect(archive: &[u8]) {
    fn octal(field: &[u8]) -> usize {
        usize::from_str_radix(
            std::str::from_utf8(field)
                .unwrap()
                .trim_matches(['\0', ' ']),
            8,
        )
        .unwrap()
    }
    let mut offset = 0;
    let mut entries = Vec::new();
    loop {
        assert!(offset + 512 <= archive.len());
        let h = &archive[offset..offset + 512];
        if h.iter().all(|b| *b == 0) {
            assert!(archive.len() - offset >= 1024);
            assert!(archive[offset..].iter().all(|b| *b == 0));
            break;
        }
        assert_eq!(&h[257..265], b"ustar\x0000");
        let sum: usize = h
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    *b as usize
                }
            })
            .sum();
        assert_eq!(octal(&h[148..156]), sum);
        let end = h[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&h[..end]).unwrap();
        let size = octal(&h[124..136]);
        let start = offset + 512;
        let next = start + size.div_ceil(512) * 512;
        assert!(next <= archive.len());
        assert!(archive[start + size..next].iter().all(|b| *b == 0));
        entries.push((
            name.to_owned(),
            h[156],
            archive[start..start + size].to_vec(),
        ));
        offset = next;
    }
    assert_eq!(
        entries,
        vec![
            (".daytona-context/".into(), b'5', vec![]),
            (".daytona-context/1/".into(), b'5', vec![]),
            (
                ".daytona-context/1/input.bin".into(),
                b'0',
                PAYLOAD.to_vec()
            ),
            ("Dockerfile".into(), b'0', DOCKERFILE.to_vec()),
        ]
    );
}

fn digest(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
async fn listener() -> (TcpListener, String) {
    let listener = timeout(WATCH, TcpListener::bind("127.0.0.1:0"))
        .await
        .unwrap()
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    (listener, origin)
}
fn client(origin: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(format!("{origin}/prefix")),
        },
        WATCH,
        65_536,
    )
    .unwrap()
}
async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCH, listener.accept()).await.unwrap().unwrap().0
}
async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
        assert!(all.len() <= 70_000);
        if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8(all[..split].to_vec()).unwrap();
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    assert!(len <= 65_536);
    while all.len() - split < len {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(all.len() - split, len);
    (head, all[split..].to_vec())
}
async fn respond(stream: &mut TcpStream, body: &str) {
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WATCH, stream.write_all(wire.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, stream.shutdown()).await.unwrap().unwrap();
}
fn platform(head: &str, path: &str) {
    assert!(head.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
    let h = head.to_ascii_lowercase();
    for expected in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(h.contains(&expected), "missing platform header {expected}");
    }
    assert!(!h.contains("x-daytona-region:"));
    assert!(!head.contains(TOKEN));
}
fn storage(head: &str, path: &str, bytes: &[u8], expected: &[u8]) {
    assert!(head.starts_with(&format!("PUT {path} HTTP/1.1\r\n")));
    assert_eq!(bytes, expected);
    let h = head.to_ascii_lowercase();
    assert!(h.contains(&format!("content-length: {}\r\n", expected.len())));
    for absent in [
        "authorization:",
        "proxy-authorization:",
        "cookie:",
        "x-daytona-",
        "user-agent:",
        "transfer-encoding:",
        "content-type:",
        "content-encoding:",
    ] {
        assert!(!h.contains(absent), "unexpected storage header {absent}");
    }
    assert!(!head.contains(KEY));
}
fn value(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap()
}
fn ready() -> &'static str {
    r#"{"id":"ctx/a 雪","region_id":"server-region","state":"ready","parts":[]}"#
}

#[tokio::test]
async fn split_upload_uses_packed_builder_bytes_and_isolates_credentials() {
    timeout(OUTER, async {
        let (_dir, builder) = builder();
        let packed = builder.pack_local_context().unwrap();
        inspect(&packed);
        let cut = packed.len() / 2 + 13;
        let (platform_listener, platform_origin) = listener().await;
        let (storage_listener, storage_origin) = listener().await;
        let c = client(&platform_origin);
        let destination = storage_origin.clone();
        let size = packed.len();
        let sha = digest(&packed);
        let (put_done, put_wait) = oneshot::channel();
        let (release, held) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut s = accept(&platform_listener).await;
            let (head, body) = request(&mut s).await;
            platform(&head, "/prefix/build-contexts");
            assert_eq!(value(&body), serde_json::json!({"dockerfile":"Dockerfile","bytes":size,"sha256":sha,"region_id":"requested-region"}));
            let plan = serde_json::json!({"id":ID,"region_id":REGION,"state":"uploading","parts":[
                {"part_number":1,"bytes":cut,"url":format!("{destination}/first%2Fpart?token={TOKEN}&n=1")},
                {"part_number":2,"bytes":size-cut,"url":format!("{destination}/second?token={TOKEN}&n=2")}
            ]});
            respond(&mut s, &plan.to_string()).await;
            let mut s = accept(&platform_listener).await;
            let (head, body) = request(&mut s).await;
            timeout(WATCH, put_wait).await.unwrap().unwrap();
            platform(&head, "/prefix/build-contexts/ctx%2Fa%20%E9%9B%AA/complete");
            assert_eq!(value(&body), serde_json::json!({"region_id":REGION}));
            respond(&mut s, ready()).await;
            let mut s = accept(&platform_listener).await;
            let (head, body) = request(&mut s).await;
            platform(&head, "/prefix/images");
            assert_eq!(value(&body), serde_json::json!({"context_upload_id":ID,"region_id":REGION,"idle_expiry_seconds":42,"cpu_arch":"arm64"}));
            respond(&mut s, r#"{"id":"image-ack"}"#).await;
            timeout(WATCH, held).await.unwrap().unwrap();
            no_more(&platform_listener).await;
        });
        let expected = packed.clone();
        let storage_server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for (path, expected_part) in [(format!("/first%2Fpart?token={TOKEN}&n=1"), &expected[..cut]), (format!("/second?token={TOKEN}&n=2"), &expected[cut..])] {
                let mut s = accept(&storage_listener).await;
                let (head, body) = request(&mut s).await;
                storage(&head, &path, &body, expected_part);
                captured.extend_from_slice(&body);
                respond(&mut s, "").await;
            }
            assert_eq!(captured, expected.as_ref());
            inspect(&captured);
            put_done.send(()).unwrap();
            no_more(&storage_listener).await;
        });
        let result = timeout(WATCH, c.request_image_build_from_builder_context(&builder, &storage_origin, ImageBuildOptions { region: Some("requested-region"), idle_expiry_seconds: Some(42), cpu_arch: Some(ImagePullArchitecture::Arm64), ..Default::default() })).await.unwrap().unwrap();
        assert_eq!(result.expose_image_id(), "image-ack");
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
        timeout(WATCH, storage_server).await.unwrap().unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn ready_plan_skips_storage_completion_and_get() {
    timeout(OUTER, async {
        let (_dir, builder) = builder();
        let packed = builder.pack_local_context().unwrap();
        inspect(&packed);
        let size = packed.len();
        let sha = digest(&packed);
        let (platform_listener, platform_origin) = listener().await;
        let (storage_listener, storage_origin) = listener().await;
        let c = client(&platform_origin);
        let (release, held) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut s = accept(&platform_listener).await;
            let (head, body) = request(&mut s).await;
            platform(&head, "/prefix/build-contexts");
            assert_eq!(
                value(&body),
                serde_json::json!({"dockerfile":"Dockerfile","bytes":size,"sha256":sha})
            );
            respond(&mut s, ready()).await;
            let mut s = accept(&platform_listener).await;
            let (head, body) = request(&mut s).await;
            platform(&head, "/prefix/images");
            assert_eq!(
                value(&body),
                serde_json::json!({"context_upload_id":ID,"region_id":REGION,"name":"named-image"})
            );
            respond(&mut s, r#"{"id":"ready-image"}"#).await;
            timeout(WATCH, held).await.unwrap().unwrap();
            no_more(&platform_listener).await;
            no_more(&storage_listener).await;
        });
        let result = timeout(
            WATCH,
            c.request_image_build_from_builder_context(
                &builder,
                &storage_origin,
                ImageBuildOptions {
                    name: Some("named-image"),
                    region: Some(" local "),
                    ..Default::default()
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result.expose_image_id(), "ready-image");
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
