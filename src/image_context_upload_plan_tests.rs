//! Synthetic loopback tests for strict context upload response validation.
use crate::{DaytonaClient, DaytonaConfig, Error, ImageContextBuildOptions};
use bytes::Bytes;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(30);

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
fn origin(listener: &TcpListener) -> String {
    format!("http://{}", listener.local_addr().unwrap())
}
fn client(base: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("synthetic-key".into()),
            api_url: Some(format!("{base}/prefix")),
        },
        WATCH,
        65_536,
    )
    .unwrap()
}
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0; 4096];
    let end = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        all.extend_from_slice(&buf[..n]);
        assert!(all.len() <= 100_000);
        if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8(all[..end].to_vec()).unwrap();
    let len = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while all.len() - end < len {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(all.len() - end, len);
    (head, all[end..].to_vec())
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
fn json(body: &str) -> Vec<u8> {
    response(200, "Content-Type: application/json\r\n", body.as_bytes())
}
async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected additional request"
    );
}

// Keep both listeners alive until after all assertions so an unexpected request
// cannot disappear into an unbound port and pass as a harmless connection error.
async fn rejected_declaration(wire: Vec<u8>, expected_status: Option<u16>) {
    let platform = listener().await;
    let storage = listener().await;
    let c = client(&origin(&platform));
    let storage_origin = origin(&storage);
    let marker = b"http://127.0.0.1:9/";
    let wire = if wire.windows(marker.len()).any(|w| w == marker) {
        let text = String::from_utf8(wire).unwrap();
        let (_, body) = text.split_once("\r\n\r\n").unwrap();
        json(&body.replace("http://127.0.0.1:9/", &format!("{storage_origin}/")))
    } else {
        wire
    };
    let task = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        let (head, _) = request(&mut stream).await;
        assert!(head.starts_with("POST /prefix/build-contexts HTTP/1.1\r\n"));
        stream.write_all(&wire).await.unwrap();
        stream.shutdown().await.unwrap();
        platform
    });
    let err = timeout(
        WATCH,
        c.request_image_build_from_archive(
            Bytes::from_static(b"abcd"),
            &storage_origin,
            ImageContextBuildOptions::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    match expected_status {
        Some(status) => assert!(matches!(err, Error::HttpStatus { status: got } if got == status)),
        None => assert!(matches!(err, Error::InvalidResponse), "{err:?}"),
    }
    let platform = task.await.unwrap();
    quiet(&storage).await;
    quiet(&platform).await;
}

#[tokio::test]
async fn declaration_status_media_and_strict_json_are_checked_before_projection() {
    rejected_declaration(response(403, "", b"not json"), Some(403)).await;
    for wire in [
        response(
            200,
            "",
            br#"{"id":"ok","region_id":"r","state":"ready","parts":[]}"#,
        ),
        response(
            200,
            "Content-Type: text/plain\r\n",
            br#"{"id":"ok","region_id":"r","state":"ready","parts":[]}"#,
        ),
        response(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            b"{}",
        ),
        json(r#"{"id":"ok","region_id":"r","state":"ready","parts":[],"ignored":{"x":1,"x":2}}"#),
        json(r#"{"id":"ok","region_id":"r","state":"ready","parts":[]} {}"#),
        response(
            200,
            "Content-Type: application/json\r\n",
            b"{\"ignored\":\"\xff\"}",
        ),
        json(r#"{"id":"ok","region_id":"r","state":"future","parts":[]}"#),
        json(r#"{"id":"ok","region_id":"r","state":"ready","parts":[{}]}"#),
        json(r#"{"id":"ok","region_id":"r","state":"ready"}"#),
        json(r#"{"id":"","region_id":"r","state":"ready","parts":[]}"#),
        json(r#"{"id":"ok","region_id":" ","state":"ready","parts":[]}"#),
    ] {
        rejected_declaration(wire, None).await;
    }
}

fn upload(parts: &str) -> Vec<u8> {
    json(&format!(
        r#"{{"id":"upload","region_id":"r","state":"uploading","parts":{parts}}}"#
    ))
}
fn part(number: &str, size: &str, url: &str) -> String {
    format!(
        r#"{{"part_number":{number},"bytes":{size},"url":{}}}"#,
        serde_json::to_string(url).unwrap()
    )
}

#[tokio::test]
async fn invalid_part_descriptors_never_start_storage() {
    // The helper substitutes its retained storage listener for this placeholder.
    let url = "http://127.0.0.1:9/part?signature=made-up";
    let good = part("1", "2", url);
    let cases = vec![
        "[]".to_owned(),
        format!("[{}]", part("0", "4", url)),
        format!("[{}]", part("129", "4", url)),
        format!("[{}]", part("1.0", "4", url)),
        format!("[{}]", part("1e0", "4", url)),
        format!("[{}]", part("true", "4", url)),
        format!("[{}]", part("1", "0", url)),
        format!("[{}]", part("1", "4.0", url)),
        format!("[{}]", part("1", "4e0", url)),
        format!("[{}]", part("1", "18446744073709551616", url)),
        format!("[{}]", part("1", "3", url)),
        format!("[{good},{}]", part("1", "2", url)),
        format!("[{good},{}]", part("3", "2", url)),
        format!("[{},{}]", part("2", "2", url), part("1", "2", url)),
        format!("[{good},{{}}]"),
        format!(
            "[{}]",
            (1..=129)
                .map(|n| part(&n.to_string(), "1", url))
                .collect::<Vec<_>>()
                .join(",")
        ),
    ];
    for parts in cases {
        rejected_declaration(upload(&parts), None).await;
    }
}

#[tokio::test]
async fn later_invalid_destination_prevents_even_first_valid_put() {
    let variants = [
        "scheme", "port", "origin", "userinfo", "fragment", "dot", "noquery", "long",
    ];
    for variant in variants {
        let platform = listener().await;
        let storage = listener().await;
        let other = listener().await;
        let trusted = origin(&storage);
        let first = format!("{trusted}/first?signature=made-up");
        let second = match variant {
            "scheme" => format!("https://{}/second?sig=x", storage.local_addr().unwrap()),
            "port" => format!("{}/second?sig=x", origin(&other)),
            "origin" => format!(
                "http://localhost:{}/second?sig=x",
                storage.local_addr().unwrap().port()
            ),
            "userinfo" => format!(
                "http://synthetic@{}/second?sig=x",
                storage.local_addr().unwrap()
            ),
            "fragment" => format!("{trusted}/second?sig=x#frag"),
            "dot" => format!("{trusted}/one/../second?sig=x"),
            "noquery" => format!("{trusted}/second"),
            "long" => format!("{trusted}/second?sig={}", "x".repeat(4097)),
            _ => unreachable!(),
        };
        let wire = upload(&format!(
            "[{},{}]",
            part("1", "2", &first),
            part("2", "2", &second)
        ));
        let c = client(&origin(&platform));
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(&wire).await.unwrap();
            s.shutdown().await.unwrap();
            platform
        });
        let err = timeout(
            WATCH,
            c.request_image_build_from_archive(
                Bytes::from_static(b"abcd"),
                &trusted,
                ImageContextBuildOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, Error::InvalidResponse), "{variant}: {err:?}");
        assert!(!format!("{err:?} {err}").contains("signature=made-up"));
        let platform = server.await.unwrap();
        quiet(&storage).await;
        quiet(&other).await;
        quiet(&platform).await;
    }
}

#[tokio::test]
async fn storage_signed_query_is_opaque_and_completion_response_is_checked() {
    let platform = listener().await;
    let storage = listener().await;
    let platform_origin = origin(&platform);
    let trusted = origin(&storage);
    let url = format!("{trusted}/encoded%2Fpath?sig=a%2Fb%2Bz&x=1&x=2");
    let declaration = upload(&format!("[{}]", part("1", "4", &url)));
    let c = client(&platform_origin);
    let platform_task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&declaration).await.unwrap();
        s.shutdown().await.unwrap();
        let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut s).await;
        assert!(head.starts_with("POST /prefix/build-contexts/upload/complete HTTP/1.1\r\n"));
        assert_eq!(body, br#"{"region_id":"r"}"#);
        // A successful HTTP status with a mismatched state is not an acknowledgement.
        s.write_all(&json(
            r#"{"id":"upload","region_id":"r","state":"uploading","parts":[]}"#,
        ))
        .await
        .unwrap();
        s.shutdown().await.unwrap();
        platform
    });
    let storage_task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, storage.accept()).await.unwrap().unwrap();
        let (head, body) = request(&mut s).await;
        assert!(head.starts_with("PUT /encoded%2Fpath?sig=a%2Fb%2Bz&x=1&x=2 HTTP/1.1\r\n"));
        assert_eq!(body, b"abcd");
        let h = head.to_ascii_lowercase();
        assert!(h.contains("content-length: 4\r\n"));
        for forbidden in ["authorization:", "cookie:", "x-daytona-", "user-agent:"] {
            assert!(
                !h.contains(forbidden),
                "unexpected storage header {forbidden}"
            );
        }
        s.write_all(&response(200, "", b"ignored")).await.unwrap();
        s.shutdown().await.unwrap();
        storage
    });
    let err = timeout(
        WATCH,
        c.request_image_build_from_archive(
            Bytes::from_static(b"abcd"),
            &trusted,
            ImageContextBuildOptions::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(matches!(err, Error::InvalidResponse));
    let platform = platform_task.await.unwrap();
    let storage = storage_task.await.unwrap();
    quiet(&platform).await;
    quiet(&storage).await;
}
