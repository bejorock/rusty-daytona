use super::*;
use crate::PreparedToolbox;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "synthetic-list-bearer";

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "synthetic-expiry".into(),
        },
    }
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|part| part == b"\r\n\r\n") {
            return data;
        }
        assert!(data.len() < 16_384);
    }
}

async fn exchange(body: String) -> Result<ComputerUseRecordingList, Error> {
    assert!(body.len() <= 65_536);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix/%2F/雪", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        let end = request
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert_eq!(request.len(), end, "GET must be bodyless");
        let text = std::str::from_utf8(&request).unwrap();
        assert_eq!(
            text.lines().next(),
            Some("GET /prefix/%2F/%E9%9B%AA/computeruse/recordings HTTP/1.1")
        );
        assert_eq!(
            header(text, "authorization"),
            Some("Bearer synthetic-list-bearer")
        );
        assert_eq!(header(text, "accept"), Some("application/json"));
        assert_eq!(header(text, "accept-encoding"), Some("identity"));
        assert!(header(text, "content-type").is_none());
        assert!(matches!(header(text, "content-length"), None | Some("0")));
        assert!(header(text, "transfer-encoding").is_none());
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        drop(stream);
        assert!(timeout(QUIET, listener.accept()).await.is_err());
    });
    let result = timeout(WATCH, prepared(endpoint).list_recordings())
        .await
        .unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}

fn item(id: &str, name: &str, status: &str) -> String {
    serde_json::json!({
        "id": id,
        "fileName": name,
        "filePath": "/inert/path",
        "startTime": "2024-02-29T12:34:56Z",
        "status": status,
        "endTime": "2024-03-01T00:00:00Z",
        "durationSeconds": -1.5,
        "sizeBytes": -7
    })
    .to_string()
}

fn envelope(items: &[String]) -> String {
    format!("{{\"recordings\":[{}]}}", items.join(","))
}

#[tokio::test]
async fn list_requires_exact_envelope_and_accepts_empty() {
    let empty = exchange(r#"{"recordings":[],"extra":"ignored"}"#.into())
        .await
        .unwrap();
    assert!(empty.expose_recordings().is_empty());
    for body in [
        "[]",
        "{}",
        r#"{"items":[]}"#,
        r#"{"results":[]}"#,
        r#"{"recording":[]}"#,
        r#"{"data":{"recordings":[]}}"#,
        r#"{"recordings":null}"#,
        r#"{"recordings":{}}"#,
    ] {
        assert!(
            matches!(exchange(body.into()).await, Err(Error::InvalidResponse)),
            "{body}"
        );
    }
}

#[tokio::test]
async fn ordered_duplicates_are_retained_and_bad_final_item_fails_whole_list() {
    let first = item("same", "first", "future");
    let second = item("other", "second", "ready");
    let result = exchange(envelope(&[first.clone(), second, first.clone()]))
        .await
        .unwrap();
    let records = result.expose_recordings();
    assert_eq!(records.len(), 3);
    for (record, (id, name, status)) in records.iter().zip([
        ("same", "first", "future"),
        ("other", "second", "ready"),
        ("same", "first", "future"),
    ]) {
        assert_eq!(record.expose_id(), id);
        assert_eq!(record.expose_file_name(), name);
        assert_eq!(record.expose_file_path(), "/inert/path");
        assert_eq!(record.expose_start_time(), "2024-02-29T12:34:56Z");
        assert_eq!(record.expose_status(), status);
        assert_eq!(record.expose_end_time(), Some("2024-03-01T00:00:00Z"));
        assert_eq!(record.duration_seconds(), Some(-1.5));
        assert_eq!(record.size_bytes(), Some(-7));
    }
    let bad =
        r#"{"id":"last","fileName":"bad","filePath":"/inert","startTime":"2024-02-29T12:34:56Z"}"#;
    assert!(matches!(
        exchange(envelope(&[first, bad.into()])).await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn list_cap_is_checked_after_entire_json_before_item_projection() {
    let valid = item("id", "name", "state");
    let entries = vec![valid.clone(); 256];
    let accepted = exchange(envelope(&entries)).await.unwrap();
    assert_eq!(accepted.expose_recordings().len(), 256);
    assert!(accepted
        .expose_recordings()
        .iter()
        .all(|record| record.expose_id() == "id"));

    let mut entries = vec![valid; 257];
    assert!(matches!(
        exchange(envelope(&entries)).await,
        Err(Error::ResponseTooLarge)
    ));
    entries[0] = "null".into();
    assert!(matches!(
        exchange(envelope(&entries)).await,
        Err(Error::ResponseTooLarge)
    ));

    // Strict parsing wins over the count even when an earlier item is malformed.
    let mut malformed = envelope(&entries);
    malformed.pop();
    assert!(matches!(
        exchange(malformed).await,
        Err(Error::InvalidResponse)
    ));
    let duplicate_extra = format!(
        "{{\"recordings\":[{}],\"extra\":{{\"x\":1,\"x\":2}}}}",
        entries.join(",")
    );
    assert!(matches!(
        exchange(duplicate_extra).await,
        Err(Error::InvalidResponse)
    ));
}
