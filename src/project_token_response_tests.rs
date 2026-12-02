use super::*;
use std::{io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-jwt-secret";
const PROJECT: &str = "synthetic-project-secret";
const TOKEN: &str = "synthetic-access-secret";
const JSON: &str = "Content-Type: application/json\r\n";
const WAIT: Duration = Duration::from_secs(3);

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    let (head_end, length) = loop {
        let n = timeout(WAIT, stream.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            break (end, length);
        }
    };
    while bytes.len() < head_end + length {
        let n = timeout(WAIT, stream.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    bytes
}

fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

async fn fixture(wire: Vec<u8>) -> (ProjectTokenAuth, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/proxy/prefix///", listener.local_addr().unwrap());
    let auth = ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        // An early rejection may close the socket before all fixture bytes are written.
        let _ = stream.write_all(&wire).await;
        request
    });
    (auth, server)
}

async fn exchange(wire: Vec<u8>) -> Result<ProjectAccessToken, Error> {
    let (auth, server) = fixture(wire).await;
    let result = timeout(WAIT, auth.get_token()).await.unwrap();
    server.await.unwrap();
    result
}

fn valid_body() -> Vec<u8> {
    format!(r#"{{"access_token":"{TOKEN}","expires_in":60}}"#).into_bytes()
}

#[tokio::test]
async fn wire_request_is_one_prefixed_jwt_exchange_and_cache_is_redacted() {
    let (auth, server) = fixture(response(200, JSON, &valid_body())).await;
    let first = auth.get_token().await.unwrap();
    let second = timeout(WAIT, auth.get_token()).await.unwrap().unwrap();
    assert_eq!(first.expose_access_token(), TOKEN);
    assert_eq!(second.expose_access_token(), TOKEN);
    let request = server.await.unwrap();
    let split = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let headers = std::str::from_utf8(&request[..split])
        .unwrap()
        .to_ascii_lowercase();
    assert!(headers.starts_with("post /proxy/prefix/auth/token http/1.1\r\n"));
    for expected in [
        format!("authorization: bearer {}\r\n", JWT.to_ascii_lowercase()),
        "content-type: application/json\r\n".into(),
        "accept: application/json\r\n".into(),
        "accept-encoding: identity\r\n".into(),
        "x-daytona-source: sdk-rust\r\n".into(),
        format!("x-daytona-sdk-version: {}\r\n", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}\r\n", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(headers.contains(&expected), "missing {expected}");
    }
    assert!(!headers.contains("x-api-key:"));
    let body: serde_json::Value = serde_json::from_slice(&request[split..]).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "grant_type":"urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": JWT,
            "subject_token_type":"urn:ietf:params:oauth:token-type:jwt",
            "project_id": PROJECT
        })
    );
    for debug in [
        format!("{auth:?}"),
        format!("{first:?}"),
        format!("{second:?}"),
    ] {
        for secret in [JWT, PROJECT, TOKEN, "127.0.0.1", "proxy/prefix"] {
            assert!(!debug.contains(secret));
        }
    }
}

#[tokio::test]
async fn success_media_type_and_content_encoding_are_strict() {
    for headers in [
        JSON,
        "Content-Type: APPLICATION/JSON; charset=utf-8\r\n",
        "Content-Type: application/json; p=\"a\\\"b\"; empty=\"\"\r\nContent-Encoding:  IdEnTiTy \r\n",
    ] {
        assert!(exchange(response(200, headers, &valid_body())).await.is_ok(), "{headers:?}");
    }
    for headers in [
        "",
        "Content-Type: application/problem+json\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json; charset=\r\n",
        "Content-Type: application/json; charset=\"unterminated\r\n",
        "Content-Type: application/json, application/json\r\n",
        "Content-Type: text/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
    ] {
        assert_eq!(exchange(response(200, headers, &valid_body())).await.unwrap_err(), Error::InvalidResponse, "{headers:?}");
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&valid_body()).unwrap();
    let compressed = gzip.finish().unwrap();
    assert_eq!(
        exchange(response(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed
        ))
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
    let mut non_utf8 = valid_body();
    non_utf8.insert(1, 0xff);
    assert_eq!(
        exchange(response(
            200,
            "Content-Type: application/json; charset=iso-8859-1\r\n",
            &non_utf8
        ))
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn strict_json_and_access_token_projection() {
    let valid = [
        r#"{"access_token":"!~","expires_in":60,"token_type":null,"issued_token_type":{"future":[true,null]}}"#,
        r#"{"access_token":"A","expires_in":60,"unknown":{"nested":[1,2,3]}}"#,
    ];
    for body in valid {
        assert!(
            exchange(response(200, JSON, body.as_bytes())).await.is_ok(),
            "{body}"
        );
    }
    let mut cases: Vec<Vec<u8>> = [
        "",
        "null",
        "[]",
        "true",
        "{}",
        "{",
        "{} trailing",
        r#"{"access_token":"a","expires_in":60} true"#,
        r#"{"access_token":"a","access_token":"b","expires_in":60}"#,
        r#"{"access_token":"a","expires_in":60,"ignored":{"x":1,"x":2}}"#,
        r#"{"access_token":"","expires_in":60}"#,
        r#"{"access_token":null,"expires_in":60}"#,
        r#"{"access_token":true,"expires_in":60}"#,
        r#"{"access_token":1,"expires_in":60}"#,
        r#"{"access_token":"a b","expires_in":60}"#,
        r#"{"access_token":"\u001f","expires_in":60}"#,
        r#"{"access_token":"\u007f","expires_in":60}"#,
        r#"{"access_token":"é","expires_in":60}"#,
    ]
    .into_iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend(valid_body());
    cases.push(bom);
    let mut bad_utf8 = valid_body();
    bad_utf8[2] = 0xff;
    cases.push(bad_utf8);
    cases.push(
        format!(
            "{{\"access_token\":\"a\",\"expires_in\":60,\"ignored\":{}0{}}}",
            "[".repeat(300),
            "]".repeat(300)
        )
        .into_bytes(),
    );
    for body in cases {
        assert_eq!(
            exchange(response(200, JSON, &body)).await.unwrap_err(),
            Error::InvalidResponse,
            "case: {:?}",
            String::from_utf8_lossy(&body)
        );
    }
}

#[tokio::test]
async fn expiry_numeric_lexemes_and_limits() {
    for number in ["60", "60.0", "6e1", "9007199254740991", "1e0", "1.000"] {
        let body = format!(r#"{{"access_token":"{TOKEN}","expires_in":{number}}}"#);
        assert_eq!(
            exchange(response(200, JSON, body.as_bytes()))
                .await
                .unwrap()
                .expose_access_token(),
            TOKEN,
            "{number}"
        );
    }
    for number in [
        "9007199254740992",
        "9007199254740993",
        "1.5",
        "null",
        "true",
        "false",
        "\"60\"",
        "0",
        "-1",
        "-0",
        "1e9999",
        "01",
        "NaN",
    ] {
        let body = format!(r#"{{"access_token":"{TOKEN}","expires_in":{number}}}"#);
        assert_eq!(
            exchange(response(200, JSON, body.as_bytes()))
                .await
                .unwrap_err(),
            Error::InvalidResponse,
            "{number}"
        );
    }
    assert_eq!(
        exchange(response(200, JSON, br#"{"access_token":"a"}"#))
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
}

fn padded(size: usize) -> Vec<u8> {
    let prefix = format!(r#"{{"access_token":"{TOKEN}","expires_in":60,"ignored":""#);
    let suffix = "\"}";
    assert!(prefix.len() + suffix.len() <= size);
    format!(
        "{prefix}{}{suffix}",
        "x".repeat(size - prefix.len() - suffix.len())
    )
    .into_bytes()
}

fn chunked(body: &[u8]) -> Vec<u8> {
    let mut out =
        format!("HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            .into_bytes();
    for part in body.chunks(4093) {
        out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

#[tokio::test]
async fn actual_streamed_size_limit_inclusive_and_http_framing() {
    for size in [65_536, 65_537] {
        let body = padded(size);
        let mut close_framed =
            format!("HTTP/1.1 200 OK\r\n{JSON}Connection: close\r\n\r\n").into_bytes();
        close_framed.extend_from_slice(&body);
        for wire in [chunked(&body), close_framed, response(200, JSON, &body)] {
            let result = exchange(wire).await;
            if size == 65_536 {
                assert_eq!(result.unwrap().expose_access_token(), TOKEN);
            } else {
                assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            }
        }
    }
    // A larger declared length followed by EOF is transport framing failure,
    // not an aggregate decoder overflow.
    let mut wire =
        format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length: 99999\r\nConnection: close\r\n\r\n")
            .into_bytes();
    wire.extend(valid_body());
    assert_eq!(exchange(wire).await.unwrap_err(), Error::Transport);
}

#[tokio::test]
async fn status_precedes_bad_headers_and_does_not_wait_for_body() {
    for status in [301, 401, 403, 500] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth = ProjectTokenAuth::new(
            &format!("http://{}", listener.local_addr().unwrap()),
            JWT,
            PROJECT,
        )
        .unwrap();
        let alternate = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alternate_url = format!("http://{}/redirect-secret", alternate.local_addr().unwrap());
        let (done, wait_done) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: wrong\r\nContent-Encoding: gzip\r\nContent-Length: 9999\r\nLocation: {alternate_url}\r\n\r\n").as_bytes()).await.unwrap();
            timeout(WAIT, wait_done).await.unwrap().unwrap();
            assert!(timeout(Duration::from_millis(40), listener.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(40), alternate.accept())
                .await
                .is_err());
        });
        let err = timeout(Duration::from_secs(1), auth.get_token())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        done.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn stalled_success_body_times_out_and_errors_are_redacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/url-secret", listener.local_addr().unwrap());
    let auth =
        ProjectTokenAuth::new_with_timeout_for_test(&url, JWT, PROJECT, Duration::from_millis(100))
            .unwrap();
    let (done, wait_done) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        stream.write_all(format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length: 1000\r\n\r\n{{\"access_token\":\"{TOKEN}").as_bytes()).await.unwrap();
        timeout(WAIT, wait_done).await.unwrap().unwrap();
    });
    let err = timeout(WAIT, auth.get_token()).await.unwrap().unwrap_err();
    assert_eq!(err, Error::Timeout);
    for text in [format!("{err:?}"), err.to_string(), format!("{auth:?}")] {
        for secret in [JWT, PROJECT, TOKEN, "url-secret", "127.0.0.1"] {
            assert!(!text.contains(secret));
        }
    }
    done.send(()).unwrap();
    server.await.unwrap();
    let body = format!(r#"{{"access_token":"{TOKEN}","expires_in":false,"s":"body-secret"}}"#);
    let error = exchange(response(200, JSON, body.as_bytes()))
        .await
        .unwrap_err();
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [JWT, PROJECT, TOKEN, "body-secret"] {
            assert!(!text.contains(secret));
        }
    }
}

#[tokio::test]
async fn failed_decode_does_not_cache_partial_token() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth = ProjectTokenAuth::new(
        &format!("http://{}", listener.local_addr().unwrap()),
        JWT,
        PROJECT,
    )
    .unwrap();
    let server = tokio::spawn(async move {
        for body in [
            br#"{"access_token":"partial-secret","expires_in":60,"bad":{"x":1,"x":2}}"#.to_vec(),
            valid_body(),
        ] {
            let (mut stream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
            read_request(&mut stream).await;
            stream.write_all(&response(200, JSON, &body)).await.unwrap();
        }
    });
    assert_eq!(auth.get_token().await.unwrap_err(), Error::InvalidResponse);
    assert_eq!(auth.get_token().await.unwrap().expose_access_token(), TOKEN);
    server.await.unwrap();
}
