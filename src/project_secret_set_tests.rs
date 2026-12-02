use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-key-secret";
const META: &str = r#"{"name":"returned","allowed_domains":["", "x", "x"],"created_at":"2024-01-01T00:00:00Z","updated_at":"2024-01-02T00:00:00Z","value":"hostile-value"}"#;

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(url.into()),
    }
}
fn opts<'a>(
    domains: &'a [String],
    description: Option<&'a str>,
    if_not_exists: bool,
) -> SetSecretOptions<'a> {
    SetSecretOptions {
        allowed_domains: domains,
        description,
        if_not_exists,
    }
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
fn json_response(body: &str) -> Vec<u8> {
    response(200, "Content-Type: application/json\r\n", body.as_bytes())
}
async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, url)
}
async fn no_more(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
}
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        let count = timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(count > 0);
        buf.extend_from_slice(&chunk[..count]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8(buf[..end].to_vec()).unwrap();
    let length = headers
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while buf.len() - end < length {
        let count = timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(count > 0);
        buf.extend_from_slice(&chunk[..count]);
    }
    (headers, buf[end..].to_vec())
}
async fn sequence(
    replies: Vec<Vec<u8>>,
    name: &str,
    value: &str,
    domains: &[String],
    description: Option<&str>,
    create: bool,
) -> (Result<SecretMetadata, Error>, Vec<(String, Vec<u8>)>) {
    let (listener, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, _) = timeout(Duration::from_secs(3), listener.accept())
                .await
                .expect("expected sequence request was not received")
                .unwrap();
            requests.push(request(&mut stream).await);
            stream.write_all(&reply).await.unwrap();
        }
        wait.await.unwrap();
        no_more(&listener).await;
        requests
    });
    let client = DaytonaClient::new(config(&url)).unwrap();
    let result = client
        .set_secret(name, value, opts(domains, description, create))
        .await;
    done.send(()).unwrap();
    let requests = timeout(Duration::from_secs(5), server)
        .await
        .expect("sequence server did not complete")
        .unwrap();
    (result, requests)
}

#[tokio::test]
async fn explicit_description_wire_and_create_only() {
    let domains = vec!["".into(), "x\n".into(), "x\n".into()];
    for (description, create, expected) in [
        (Some("desc\u{1}"), false, br#"{"value":" \n\u0002","allowed_domains":["","x\n","x\n"],"description":"desc\u0001"}"#.as_slice()),
        (Some(""), false, br#"{"value":" \n\u0002","allowed_domains":["","x\n","x\n"],"description":""}"#.as_slice()),
        (None, true, br#"{"value":" \n\u0002","allowed_domains":["","x\n","x\n"]}"#.as_slice()),
        (Some(""), true, br#"{"value":" \n\u0002","allowed_domains":["","x\n","x\n"],"description":""}"#.as_slice()),
    ] {
        let (result, requests) = sequence(
            vec![json_response(META)],
            " a/%?#雪\u{1} ",
            " \n\u{2}",
            &domains,
            description,
            create,
        )
        .await;
        let metadata = result.unwrap();
        assert_eq!(metadata.expose_name(), "returned");
        assert_eq!(metadata.expose_allowed_domains(), &["", "x", "x"]);
        let (head, body) = &requests[0];
        assert!(
            head.starts_with("PUT /prefix/secrets/%20a%2F%25%3F%23%E9%9B%AA%01%20 HTTP/1.1\r\n")
        );
        let lower = head.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {KEY}"),
            "content-type: application/json".into(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{header}\r\n")));
        }
        assert_eq!(lower.contains("\r\nif-none-match: *\r\n"), create);
        assert!(!lower.contains("idempotency"));
        assert_eq!(body.as_slice(), expected);
    }
}

fn assert_preservation_wire(requests: &[(String, Vec<u8>)], expected_body: &[u8]) {
    assert_eq!(requests.len(), 2);
    for (index, method) in ["GET", "PUT"].into_iter().enumerate() {
        let (head, body) = &requests[index];
        assert!(head.starts_with(&format!("{method} /prefix/secrets/name HTTP/1.1\r\n")));
        let lower = head.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{header}\r\n")));
        }
        assert!(!lower.contains("\r\nif-none-match:"));
        assert!(!lower.contains("\r\nif-match:"));
        assert!(!lower.contains("idempotency"));
        if method == "GET" {
            assert!(body.is_empty());
            assert!(!lower.contains("\r\ncontent-type:"));
        } else {
            assert!(lower.contains("\r\ncontent-type: application/json\r\n"));
            assert_eq!(body.as_slice(), expected_body);
        }
    }
}

#[tokio::test]
async fn preservation_and_error_sequences() {
    let domains = vec!["example.test".into()];
    for (field, expected) in [
        (
            Some("old"),
            br#"{"value":"v","allowed_domains":["example.test"],"description":"old"}"#.as_slice(),
        ),
        (
            Some(""),
            br#"{"value":"v","allowed_domains":["example.test"],"description":""}"#.as_slice(),
        ),
        (
            None,
            br#"{"value":"v","allowed_domains":["example.test"]}"#.as_slice(),
        ),
    ] {
        let mut metadata: serde_json::Value = serde_json::from_str(META).unwrap();
        metadata
            .as_object_mut()
            .unwrap()
            .insert("description".into(), field.into());
        let (result, requests) = sequence(
            vec![json_response(&metadata.to_string()), json_response(META)],
            "name",
            "v",
            &domains,
            None,
            false,
        )
        .await;
        result.unwrap();
        assert_preservation_wire(&requests, expected);
    }
    let (result, requests) = sequence(
        vec![json_response(META), json_response(META)],
        "name",
        "v",
        &domains,
        None,
        false,
    )
    .await;
    result.unwrap();
    assert_preservation_wire(
        &requests,
        br#"{"value":"v","allowed_domains":["example.test"]}"#,
    );
    let (result, requests) = sequence(
        vec![
            response(404, "", br#"{"code":"OTHER"}"#),
            json_response(META),
        ],
        "name",
        "v",
        &domains,
        None,
        false,
    )
    .await;
    result.unwrap();
    assert_preservation_wire(
        &requests,
        br#"{"value":"v","allowed_domains":["example.test"]}"#,
    );
    let (result, requests) = sequence(
        vec![response(400, "", br#"{"code":"NOT_FOUND"}"#)],
        "name",
        "v",
        &domains,
        None,
        false,
    )
    .await;
    assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 400 });
    assert_eq!(requests.len(), 1);
    for bad in ["not-json", "{}"] {
        let (result, requests) =
            sequence(vec![json_response(bad)], "name", "v", &domains, None, false).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        assert_eq!(requests.len(), 1);
    }
}

#[tokio::test]
async fn validation_and_encoded_limits() {
    let (listener, url) = listener().await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    let domains = vec!["x".into()];
    for name in ["", " \t\u{1c}\u{1f}", ".", ".."] {
        assert_eq!(
            client
                .set_secret(name, "", opts(&[], None, false))
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(
            client
                .set_secret(name, &"x".repeat(100_000), opts(&domains, None, false))
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    assert_eq!(
        client
            .set_secret("name", "", opts(&[], None, false))
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        client
            .set_secret("name", "v", opts(&[], None, false))
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    let overhead = encode_capture_json(&SetBody {
        value: "",
        allowed_domains: &domains,
        description: None,
    })
    .unwrap()
    .len();
    let value = "x".repeat(65_537 - overhead);
    assert_eq!(
        client
            .set_secret("name", &value, opts(&domains, None, false))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    no_more(&listener).await;
    let value = "x".repeat(65_536 - overhead);
    let (result, requests) = sequence(
        vec![json_response(META)],
        " . ",
        &value,
        &domains,
        None,
        true,
    )
    .await;
    result.unwrap();
    let expected = format!("{{\"value\":\"{value}\",\"allowed_domains\":[\"x\"]}}");
    assert_eq!(expected.len(), 65_536);
    assert!(requests[0].1 == expected.as_bytes());
    let (result, _) = sequence(
        vec![json_response(META)],
        " . ",
        " \t",
        &domains,
        Some(""),
        false,
    )
    .await;
    result.unwrap();
}

#[tokio::test]
async fn preserved_description_limit_checked_before_put() {
    let domains = vec!["x".into()];
    let prefix = r#"{"value":""#;
    let suffix = [
        r#"","allowed_domains":["x"],"description":"雪\n\"\\"#,
        &"d".repeat(100),
        r#""}"#,
    ]
    .concat();
    for size in [65_536, 65_537] {
        // A modest stored description keeps the GET within its own resource cap.
        let stored = format!("雪\n\"\\{}", "d".repeat(100));
        let get = serde_json::json!({"name":"n", "allowed_domains":[], "description":stored, "created_at":"2024-01-01T00:00:00Z", "updated_at":"2024-01-01T00:00:00Z"});
        let value = "v".repeat(size - prefix.len() - suffix.len());
        let replies = if size == 65_536 {
            vec![json_response(&get.to_string()), json_response(META)]
        } else {
            vec![json_response(&get.to_string())]
        };
        let (result, requests) = sequence(replies, "name", &value, &domains, None, false).await;
        if size == 65_536 {
            result.unwrap();
            let expected = format!("{prefix}{value}{suffix}");
            assert_eq!(expected.len(), size);
            assert!(requests[1].1 == expected.as_bytes());
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            assert_eq!(requests.len(), 1);
        }
    }
}

#[tokio::test]
async fn put_status_and_strict_response() {
    let domains = vec!["x".into()];
    for status in [301, 400, 401, 403, 404, 409, 412, 500] {
        let (result, requests) = sequence(
            vec![response(
                status,
                "Content-Type: broken\r\n",
                b"hostile-body",
            )],
            "name",
            "v",
            &domains,
            Some(""),
            false,
        )
        .await;
        assert_eq!(result.unwrap_err(), Error::HttpStatus { status });
        assert_eq!(requests.len(), 1);
    }
    for (wire, error) in [
        (
            response(204, "Content-Type: application/json\r\n", b""),
            Error::InvalidResponse,
        ),
        (response(200, "", META.as_bytes()), Error::InvalidResponse),
        (
            response(200, "Content-Type: text/plain\r\n", META.as_bytes()),
            Error::InvalidResponse,
        ),
        (
            response(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                META.as_bytes(),
            ),
            Error::InvalidResponse,
        ),
        (json_response("{}"), Error::InvalidResponse),
        (
            json_response(&format!("{META} trailing")),
            Error::InvalidResponse,
        ),
        (
            json_response(r#"{"name":"a","name":"b"}"#),
            Error::InvalidResponse,
        ),
    ] {
        let (result, _) = sequence(vec![wire], "name", "v", &domains, Some(""), false).await;
        assert_eq!(result.unwrap_err(), error);
    }
    for status in [200, 201, 202] {
        let (result, _) = sequence(
            vec![response(
                status,
                "Content-Type: application/json\r\n",
                META.as_bytes(),
            )],
            "name",
            "v",
            &domains,
            Some(""),
            false,
        )
        .await;
        let item = result.unwrap();
        assert_eq!(item.expose_created_at(), "2024-01-01T00:00:00Z");
        assert!(!format!("{item:?}").contains("hostile-value"));
    }
}

#[test]
fn options_debug_is_constant() {
    let domains = vec!["synthetic-domain".into()];
    assert_eq!(
        format!("{:?}", opts(&domains, Some("synthetic-description"), true)),
        format!("{:?}", opts(&[], None, false))
    );
}

async fn peer_closed(stream: &mut TcpStream) {
    let mut byte = [0];
    match stream.read(&mut byte).await {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("unexpected peer result: {other:?}"),
    }
}

#[tokio::test]
async fn in_flight_get_and_put_cancellation_and_deadlines() {
    for get in [true, false] {
        for body in [true, false] {
            for cancel in [true, false] {
                let (listener, url) = listener().await;
                let (sent, received) = tokio::sync::oneshot::channel();
                let mut server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let (head, _) = request(&mut stream).await;
                    assert!(head.starts_with(if get { "GET " } else { "PUT " }));
                    if body {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"partial\":").await.unwrap();
                    }
                    sent.send(()).unwrap();
                    peer_closed(&mut stream).await;
                    no_more(&listener).await;
                });
                let mut client =
                    DaytonaClient::build(config(&url), Duration::from_secs(60), 65_536).unwrap();
                let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel();
                client.test_body_chunk_observer = Some(body_tx);
                let task = tokio::spawn(async move {
                    let domains = vec!["x".into()];
                    client
                        .set_secret(
                            "name",
                            "value",
                            opts(&domains, if get { None } else { Some("") }, false),
                        )
                        .await
                });
                timeout(Duration::from_secs(5), received)
                    .await
                    .unwrap()
                    .unwrap();
                if body {
                    assert!(
                        timeout(Duration::from_secs(5), body_rx.recv())
                            .await
                            .unwrap()
                            .unwrap()
                            > 0
                    );
                }
                if cancel {
                    task.abort();
                    assert!(task.await.unwrap_err().is_cancelled());
                } else {
                    let (done, finished) = std::sync::mpsc::channel::<()>();
                    let client_abort = task.abort_handle();
                    let server_abort = server.abort_handle();
                    let watchdog = std::thread::spawn(move || {
                        if finished.recv_timeout(Duration::from_secs(10)).is_err() {
                            client_abort.abort();
                            server_abort.abort();
                            true
                        } else {
                            false
                        }
                    });
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(61)).await;
                    let boundary = tokio::time::Instant::now();
                    for _ in 0..1024 {
                        if task.is_finished() {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(tokio::time::Instant::now(), boundary);
                    let result = if task.is_finished() {
                        Some(task.await)
                    } else {
                        task.abort();
                        let _ = task.await;
                        None
                    };
                    let _ = done.send(());
                    let expired = watchdog.join().unwrap();
                    tokio::time::resume();
                    if expired {
                        let _ = (&mut server).await;
                        panic!("deadline watchdog expired");
                    }
                    let error = result.expect("deadline not reached").unwrap().unwrap_err();
                    assert_eq!(error, Error::Timeout);
                    let text = format!("{error:?} {error}");
                    for secret in [KEY, &url, "name", "value"] {
                        assert!(!text.contains(secret));
                    }
                }
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn status_is_returned_before_stalled_body_and_redirect_is_not_followed() {
    let (destination, target) = listener().await;
    for status in [301, 400, 401, 403, 404, 409, 412, 500] {
        let (listener, url) = listener().await;
        let location = target.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {location}\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 10000\r\n\r\n").as_bytes()).await.unwrap();
            peer_closed(&mut stream).await;
            no_more(&listener).await;
        });
        let client = DaytonaClient::new(config(&url)).unwrap();
        let domains = vec!["domain-secret".into()];
        let error = timeout(
            Duration::from_secs(3),
            client.set_secret(
                "name-secret",
                "value-secret",
                opts(&domains, Some("description-secret"), false),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        let text = format!("{error:?} {error} {client:?}");
        for secret in [
            KEY,
            "domain-secret",
            "name-secret",
            "value-secret",
            "description-secret",
            &url,
            &target,
        ] {
            assert!(!text.contains(secret));
        }
        server.await.unwrap();
    }
    no_more(&destination).await;
}

#[tokio::test]
async fn response_headers_and_aggregate_bounds() {
    let domains = vec!["x".into()];
    for headers in ["Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: !\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n"] {
        let (result, _) = sequence(vec![response(200, headers, META.as_bytes())], "name", "v", &domains, Some(""), false).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    }
    for size in [65_536, 65_537] {
        let template = format!("{},\"extra\":\"\"}}", &META[..META.len() - 1]);
        let padded = template.replace(
            "\"extra\":\"\"",
            &format!("\"extra\":\"{}\"", "x".repeat(size - template.len())),
        );
        assert_eq!(padded.len(), size);
        let (result, _) = sequence(
            vec![json_response(&padded)],
            "name",
            "v",
            &domains,
            Some(""),
            false,
        )
        .await;
        if size == 65_536 {
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
}

#[tokio::test]
async fn separate_clients_keep_credentials_and_payloads_isolated() {
    let (first, first_url) = listener().await;
    let (second, second_url) = listener().await;
    let (toolbox, _) = listener().await;
    let mut first_config = config(&first_url);
    first_config.api_key = Some("key-one".into());
    let mut second_config = config(&second_url);
    second_config.api_key = Some("key-two".into());
    let client_one = DaytonaClient::new(first_config).unwrap();
    let client_two = DaytonaClient::new(second_config).unwrap();
    let (done, wait) = tokio::sync::oneshot::channel::<()>();
    let first_server = tokio::spawn(async move {
        let (mut stream, _) = first.accept().await.unwrap();
        let data = request(&mut stream).await;
        stream.write_all(&json_response(META)).await.unwrap();
        wait.await.unwrap();
        no_more(&first).await;
        data
    });
    let (done2, wait2) = tokio::sync::oneshot::channel::<()>();
    let second_server = tokio::spawn(async move {
        let (mut stream, _) = second.accept().await.unwrap();
        let data = request(&mut stream).await;
        stream.write_all(&json_response(META)).await.unwrap();
        wait2.await.unwrap();
        no_more(&second).await;
        data
    });
    let domains = vec!["synthetic-domain".into()];
    client_one
        .set_secret("first", "value-one", opts(&domains, Some(""), false))
        .await
        .unwrap();
    client_two
        .set_secret("second", "value-two", opts(&domains, Some(""), false))
        .await
        .unwrap();
    done.send(()).unwrap();
    done2.send(()).unwrap();
    let first_data = first_server.await.unwrap();
    let second_data = second_server.await.unwrap();
    assert!(first_data
        .0
        .to_ascii_lowercase()
        .contains("authorization: bearer key-one"));
    assert!(!first_data.0.contains("key-two"));
    assert!(second_data
        .0
        .to_ascii_lowercase()
        .contains("authorization: bearer key-two"));
    assert!(!second_data.0.contains("key-one"));
    assert!(first_data
        .1
        .windows(b"value-one".len())
        .any(|w| w == b"value-one"));
    assert!(second_data
        .1
        .windows(b"value-two".len())
        .any(|w| w == b"value-two"));
    no_more(&toolbox).await;
}

#[tokio::test]
async fn transport_and_actual_error_debug_are_redacted() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = request(&mut stream).await;
        drop(stream);
        no_more(&listener).await;
    });
    let client = DaytonaClient::new(config(&url)).unwrap();
    let domains = vec!["domain-secret".into()];
    let error = client
        .set_secret(
            "name-secret",
            "value-secret",
            opts(&domains, Some("description-secret"), false),
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    for secret in [
        KEY,
        &url,
        "domain-secret",
        "name-secret",
        "value-secret",
        "description-secret",
    ] {
        assert!(!format!("{error:?} {error} {client:?}").contains(secret));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn get_and_put_have_separate_deadlines() {
    let (listener, url) = listener().await;
    let (get_seen, get_started) = tokio::sync::oneshot::channel();
    let (release_get, finish_get) = tokio::sync::oneshot::channel();
    let (put_seen, put_started) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut get, _) = listener.accept().await.unwrap();
        assert!(request(&mut get).await.0.starts_with("GET "));
        get_seen.send(()).unwrap();
        finish_get.await.unwrap();
        get.write_all(&json_response(META)).await.unwrap();
        let (mut put, _) = listener.accept().await.unwrap();
        assert!(request(&mut put).await.0.starts_with("PUT "));
        put_seen.send(()).unwrap();
        peer_closed(&mut put).await;
        no_more(&listener).await;
    });
    let client = DaytonaClient::new(config(&url)).unwrap();
    let task = tokio::spawn(async move {
        let domains = vec!["x".into()];
        client
            .set_secret("name", "v", opts(&domains, None, false))
            .await
    });
    timeout(Duration::from_secs(5), get_started)
        .await
        .unwrap()
        .unwrap();
    let (watch_done, watch_wait) = std::sync::mpsc::channel::<()>();
    let task_abort = task.abort_handle();
    let server_abort = server.abort_handle();
    let watchdog = std::thread::spawn(move || {
        if watch_wait.recv_timeout(Duration::from_secs(10)).is_err() {
            task_abort.abort();
            server_abort.abort();
            true
        } else {
            false
        }
    });
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(40)).await;
    for _ in 0..512 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished(), "GET timed out before its deadline");
    release_get.send(()).unwrap();
    // Keep the executor runnable until the server observes the PUT; do not let
    // paused time jump to an unrelated timeout while waiting for network I/O.
    let mut put_started = put_started;
    let mut seen = false;
    for _ in 0..10_000 {
        if put_started.try_recv().is_ok() {
            seen = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    if !seen {
        task.abort();
        server.abort();
        let _ = watch_done.send(());
        let _ = watchdog.join();
        tokio::time::resume();
        panic!("PUT not observed while paused");
    }
    tokio::time::advance(Duration::from_secs(21)).await;
    let boundary = tokio::time::Instant::now();
    for _ in 0..512 {
        tokio::task::yield_now().await;
    }
    assert_eq!(tokio::time::Instant::now(), boundary);
    let prematurely_finished = task.is_finished();
    tokio::time::advance(Duration::from_secs(40)).await;
    for _ in 0..1024 {
        if task.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
    }
    let result = if task.is_finished() {
        Some(task.await)
    } else {
        task.abort();
        let _ = task.await;
        None
    };
    let _ = watch_done.send(());
    let expired = watchdog.join().unwrap();
    tokio::time::resume();
    assert!(!expired);
    assert!(!prematurely_finished);
    assert_eq!(
        result
            .expect("PUT deadline not reached")
            .unwrap()
            .unwrap_err(),
        Error::Timeout
    );
    server.await.unwrap();
}

#[tokio::test]
async fn strict_metadata_and_extra_validation() {
    let domains = vec!["x".into()];
    let valid: serde_json::Value = serde_json::from_str(META).unwrap();
    for key in ["name", "allowed_domains", "created_at", "updated_at"] {
        for missing in [true, false] {
            let mut bad = valid.clone();
            if missing {
                bad.as_object_mut().unwrap().remove(key);
            } else {
                bad[key] = serde_json::json!(false);
            }
            let (result, _) = sequence(
                vec![json_response(&bad.to_string())],
                "name",
                "v",
                &domains,
                Some(""),
                false,
            )
            .await;
            assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        }
    }
    let mut invalid_time = valid.clone();
    invalid_time["created_at"] = serde_json::json!("not-a-time");
    for bad in [
        invalid_time.to_string(),
        "null".into(),
        r#"{"name":"n","extra":{"k":1,"k":2}}"#.into(),
        format!("{META} {{}}"),
        format!("{}\"bad\":{{\"x\":}}}}", &META[..META.len() - 1]),
        format!(
            "{}\"deep\":{}0{}}}",
            &META[..META.len() - 1],
            "[".repeat(150),
            "]".repeat(150)
        ),
    ] {
        let (result, _) = sequence(
            vec![json_response(&bad)],
            "name",
            "v",
            &domains,
            Some(""),
            false,
        )
        .await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    }
    let (result, _) = sequence(
        vec![response(200, "Content-Type: application/json\r\n", b"\xff")],
        "name",
        "v",
        &domains,
        Some(""),
        false,
    )
    .await;
    assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    for description in [serde_json::Value::Null, serde_json::json!("")] {
        let mut item = valid.clone();
        item["description"] = description.clone();
        item["nested"] = serde_json::json!({"extra": [true, null, 5]});
        let (result, _) = sequence(
            vec![json_response(&item.to_string())],
            "name",
            "v",
            &domains,
            Some(""),
            false,
        )
        .await;
        assert_eq!(result.unwrap().expose_description(), description.as_str());
    }
}

#[tokio::test]
async fn encoded_escapes_and_client_response_cap() {
    let domains = vec!["雪\n".into(), "".into(), "雪\n".into()];
    let overhead = encode_capture_json(&SetBody {
        value: "雪\n",
        allowed_domains: &domains,
        description: Some(""),
    })
    .unwrap()
    .len();
    for size in [65_536, 65_537] {
        let value = format!("雪\n{}", "x".repeat(size - overhead));
        let (listener, url) = listener().await;
        let client = DaytonaClient::new(config(&url)).unwrap();
        if size == 65_537 {
            assert_eq!(
                client
                    .set_secret("name", &value, opts(&domains, Some(""), false))
                    .await
                    .unwrap_err(),
                Error::ResponseTooLarge
            );
            no_more(&listener).await;
        } else {
            let server = tokio::spawn(async move {
                let (mut stream, _) = timeout(Duration::from_secs(3), listener.accept())
                    .await
                    .expect("expected boundary PUT was not received")
                    .unwrap();
                let (_, body) = request(&mut stream).await;
                stream.write_all(&json_response(META)).await.unwrap();
                no_more(&listener).await;
                body
            });
            client
                .set_secret("name", &value, opts(&domains, Some(""), false))
                .await
                .unwrap();
            let body = timeout(Duration::from_secs(5), server)
                .await
                .expect("boundary server did not complete")
                .unwrap();
            let expected = format!(
                "{{\"value\":\"雪\\n{}\",\"allowed_domains\":[\"雪\\n\",\"\",\"雪\\n\"],\"description\":\"\"}}",
                "x".repeat(size - overhead)
            );
            assert_eq!(expected.len(), size);
            assert!(body == expected.as_bytes());
        }
    }
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = request(&mut stream).await;
        stream.write_all(&json_response(META)).await.unwrap();
        no_more(&listener).await;
    });
    let client =
        DaytonaClient::build(config(&url), Duration::from_secs(2), META.len() - 1).unwrap();
    assert_eq!(
        client
            .set_secret("name", "v", opts(&domains, Some(""), false))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    server.await.unwrap();
}

#[tokio::test]
async fn streamed_response_boundaries_use_actual_bytes() {
    for (limit, size) in [(65_536, 65_536), (65_536, 65_537), (256, 256), (256, 257)] {
        let template = format!("{},\"extra\":\"\"}}", &META[..META.len() - 1]);
        let body = template.replace(
            "\"extra\":\"\"",
            &format!("\"extra\":\"{}\"", "x".repeat(size - template.len())),
        );
        let (listener, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            for chunk in body.as_bytes().chunks(113) {
                let frame = format!("{:X}\r\n", chunk.len());
                if stream.write_all(frame.as_bytes()).await.is_err()
                    || stream.write_all(chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            no_more(&listener).await;
        });
        let client = DaytonaClient::build(config(&url), Duration::from_secs(5), limit).unwrap();
        let domains = vec!["x".into()];
        let result = client
            .set_secret("name", "value", opts(&domains, Some(""), false))
            .await;
        if size == limit {
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn actual_errors_and_result_debug_are_redacted() {
    let domains = vec!["sensitive-domain-unique".into()];
    let (listener, url) = listener().await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    let invalid = client
        .set_secret(
            ".",
            "sensitive-value-unique",
            opts(&domains, Some("sensitive-description-unique"), false),
        )
        .await
        .unwrap_err();
    let too_large = client
        .set_secret(
            "sensitive-name-unique",
            &"x".repeat(100_000),
            opts(&domains, Some("sensitive-description-unique"), false),
        )
        .await
        .unwrap_err();
    no_more(&listener).await;
    let hostile = "{\"name\":\"hostile-response-unique\",\"bad\":}";
    let (bad, _) = sequence(
        vec![json_response(hostile)],
        "sensitive-name-unique",
        "sensitive-value-unique",
        &domains,
        Some("sensitive-description-unique"),
        false,
    )
    .await;
    let (success, _) = sequence(
        vec![json_response(META)],
        "sensitive-name-unique",
        "sensitive-value-unique",
        &domains,
        Some("sensitive-description-unique"),
        false,
    )
    .await;
    assert_eq!(invalid, Error::InvalidConfig);
    assert_eq!(too_large, Error::ResponseTooLarge);
    assert_eq!(bad.as_ref().unwrap_err(), &Error::InvalidResponse);
    let text = format!(
        "{invalid:?} {invalid} {too_large:?} {too_large} {bad:?} {} {success:?} {client:?}",
        bad.as_ref().unwrap_err()
    );
    for secret in [
        KEY,
        &url,
        "sensitive-name-unique",
        "sensitive-value-unique",
        "sensitive-domain-unique",
        "sensitive-description-unique",
        "hostile-response-unique",
        "hostile-value",
    ] {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn compressed_response_and_identity_headers() {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(META.as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();
    let domains = vec!["x".into()];
    let (result, _) = sequence(
        vec![response(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed,
        )],
        "name",
        "value",
        &domains,
        Some(""),
        false,
    )
    .await;
    assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    let (result, _) = sequence(
        vec![response(
            200,
            "Content-Type: application/json\r\nContent-Encoding: identity\r\n",
            META.as_bytes(),
        )],
        "name",
        "value",
        &domains,
        Some(""),
        false,
    )
    .await;
    result.unwrap();
}
