use super::*;
use crate::filesystem::parse_file_metadata;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

fn fixture() -> serde_json::Value {
    serde_json::json!({"name":"secret-name","path":"secret-path","size":1,"isDir":false,"mode":"secret-mode","permissions":"secret-permissions","owner":"secret-owner","group":"secret-group","modifiedAt":"2024-02-29t23:59:59.123456789+23:59","modTime":"secret-time"})
}
fn parse(v: &serde_json::Value) -> Result<FileMetadata, Error> {
    parse_file_metadata(v.to_string().as_bytes())
}
fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "fs-secret".into(),
        expires_at: "expiry".into(),
    }
}
async fn server(reply: Vec<u8>) -> (PreparedFilesystem, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        let mut buf = [0; 2048];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            if data.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        s.write_all(&reply).await.unwrap();
        assert!(timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err());
        String::from_utf8(data).unwrap()
    });
    (fs(endpoint), task)
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}
#[test]
fn projection_and_required_fields() {
    let f = parse(&fixture()).unwrap();
    assert_eq!(f.expose_name(), "secret-name");
    assert_eq!(f.expose_path(), "secret-path");
    assert_eq!(f.expose_mode(), "secret-mode");
    assert_eq!(f.expose_permissions(), "secret-permissions");
    assert_eq!(f.expose_owner(), "secret-owner");
    assert_eq!(f.expose_group(), "secret-group");
    assert_eq!(f.expose_mod_time(), "secret-time");
    assert_eq!(
        f.expose_modified_at(),
        "2024-02-29t23:59:59.123456789+23:59"
    );
    assert_eq!(f.size(), 1);
    assert!(!f.is_dir());
    assert!(!format!("{f:?}").contains("secret"));
    for key in [
        "name",
        "path",
        "size",
        "isDir",
        "mode",
        "permissions",
        "owner",
        "group",
        "modifiedAt",
        "modTime",
    ] {
        for value in [
            None,
            Some(serde_json::Value::Null),
            Some(if key == "size" || key == "isDir" {
                serde_json::json!("wrong")
            } else {
                serde_json::json!(42)
            }),
        ] {
            let mut v = fixture();
            if let Some(value) = value {
                v[key] = value
            } else {
                v.as_object_mut().unwrap().remove(key);
            }
            assert!(parse(&v).is_err(), "{key}");
        }
    }
    let mut v = fixture();
    for k in [
        "name",
        "path",
        "mode",
        "permissions",
        "owner",
        "group",
        "modTime",
    ] {
        v[k] = serde_json::json!("");
    }
    v["isDir"] = serde_json::json!(true);
    v["state"] = serde_json::json!({"future":[1,true,null]});
    assert!(parse(&v).unwrap().is_dir());
}
#[test]
fn size_and_strict_json() {
    let base = fixture().to_string();
    for (value, valid) in [
        ("0", true),
        ("-0", true),
        ("1", true),
        ("9223372036854775807", true),
        ("-1", false),
        ("9223372036854775808", false),
        ("18446744073709551615", false),
        ("999999999999999999999999999999", false),
        ("1.0", false),
        ("1e0", false),
        ("true", false),
        ("\"1\"", false),
    ] {
        let s = base.replace("\"size\":1", &format!("\"size\":{value}"));
        assert_eq!(parse_file_metadata(s.as_bytes()).is_ok(), valid, "{value}");
    }
    for (value, expected) in [
        ("0", 0),
        ("-0", 0),
        ("1", 1),
        ("9223372036854775807", i64::MAX as u64),
    ] {
        let s = base.replace("\"size\":1", &format!("\"size\":{value}"));
        assert_eq!(
            parse_file_metadata(s.as_bytes()).unwrap().size(),
            expected,
            "{value}"
        );
    }
    for extra in [
        ",\"name\":\"duplicate\"",
        ",\"extra\":{\"x\":1,\"x\":2}",
        ",\"extra\":1e9999",
    ] {
        let s = format!("{}{extra}}}", &base[..base.len() - 1]);
        assert!(parse_file_metadata(s.as_bytes()).is_err(), "{s}");
    }
    assert!(parse_file_metadata(format!("{base} true").as_bytes()).is_err());
    let mut invalid = base.into_bytes();
    invalid.insert(2, 255);
    assert!(parse_file_metadata(&invalid).is_err());
}
#[test]
fn timestamp_validation() {
    for (s, valid) in [
        ("2000-02-29T00:00:00Z", true),
        ("1900-02-29T00:00:00Z", false),
        ("0000-01-01T00:00:00Z", false),
        ("2024-02-30T00:00:00Z", false),
        ("2024-01-01T24:00:00Z", false),
        ("2024-01-01T00:60:00Z", false),
        ("2024-01-01T00:00:60Z", false),
        ("2024-01-01T00:00:00+24:00", false),
        ("2024-01-01T00:00:00+00:60", false),
        ("2024-01-01t00:00:00z", true),
        ("2024-01-01T00:00:00.Z", false),
        ("2024-01-01T00:00:00", false),
    ] {
        let mut v = fixture();
        v["modifiedAt"] = serde_json::json!(s);
        assert_eq!(parse(&v).is_ok(), valid, "{s}");
    }
}
#[tokio::test]
async fn wire_and_media() {
    let body = fixture().to_string();
    let (f, t) = server(reply(
        200,
        "Content-Type: Application/Problem+JSON; charset=utf-8\r\nContent-Encoding: identity\r\n",
        body.as_bytes(),
    ))
    .await;
    f.stat("//a/../ +%?#雪\0\r\n").await.unwrap();
    let r = t.await.unwrap();
    assert!(r.starts_with("GET /prefix/files/info?path=%2F%2Fa%2F..%2F%20%2B%25%3F%23%E9%9B%AA%00%0D%0A HTTP/1.1\r\n"),"{r}");
    let lower = r.to_lowercase();
    for h in [
        "authorization: bearer fs-secret",
        "accept: application/json",
        "accept-encoding: identity",
        "x-daytona-source: sdk-rust",
        "x-daytona-sdk-version:",
        "user-agent: sdk-rust/",
    ] {
        assert!(lower.contains(h), "{r}");
    }
    assert!(r.ends_with("\r\n\r\n"));
    for headers in [
        "",
        "Content-Type: text/json\r\n",
        "Content-Type: application/json; broken\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n",
    ] {
        let (f, t) = server(reply(200, headers, body.as_bytes())).await;
        assert!(
            matches!(f.stat("/").await, Err(Error::InvalidResponse)),
            "{headers}"
        );
        t.await.unwrap();
    }
}
#[tokio::test]
async fn status_timeout_and_limit() {
    for status in [301, 400, 401, 403, 404, 500] {
        let (f, t) = server(reply(
            status,
            "Location: http://127.0.0.1:1/\r\n",
            b"secret-body",
        ))
        .await;
        assert!(matches!(f.stat("/").await,Err(Error::HttpStatus {status:s}) if s==status));
        t.await.unwrap();
    }
    for size in [65536, 65537] {
        let mut v = fixture();
        let n = size - v.to_string().len() - 11;
        v["extra"] = serde_json::json!("x".repeat(n));
        let body = v.to_string();
        assert_eq!(body.len(), size);
        let (f, t) = server(reply(
            200,
            "Content-Type: application/json\r\n",
            body.as_bytes(),
        ))
        .await;
        let result = f.stat("/").await;
        assert_eq!(result.is_ok(), size == 65536);
        t.await.unwrap();
    }
    let f = fs("http://127.0.0.1:1".into());
    assert!(matches!(
        f.stat("relative").await,
        Err(Error::InvalidConfig)
    ));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", l.local_addr().unwrap()));
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0; 2048];
        assert!(s.read(&mut b).await.unwrap() > 0);
        tokio::time::sleep(Duration::from_millis(100)).await;
    });
    assert!(matches!(
        f.stat_inner("/", Duration::from_millis(20)).await,
        Err(Error::Timeout)
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn observed_cancellation_and_body_timeout() {
    for cancel in [true, false] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f = fs(format!("http://{}", l.local_addr().unwrap()));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0; 2048];
            assert!(s.read(&mut b).await.unwrap() > 0);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
            tx.send(()).unwrap();
            assert!(timeout(Duration::from_millis(200), l.accept())
                .await
                .is_err());
        });
        let job =
            tokio::spawn(async move { f.stat_inner("/secret", Duration::from_millis(60)).await });
        rx.await.unwrap();
        if cancel {
            job.abort();
            assert!(job.await.unwrap_err().is_cancelled());
        } else {
            assert!(matches!(job.await.unwrap(), Err(Error::Timeout)));
        }
        server.await.unwrap();
    }
}
#[tokio::test]
async fn stalled_error_body_is_immediate() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", l.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0; 2048];
        assert!(s.read(&mut b).await.unwrap() > 0);
        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 999999\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    });
    assert!(matches!(
        timeout(Duration::from_millis(70), f.stat("/secret"))
            .await
            .unwrap(),
        Err(Error::HttpStatus { status: 404 })
    ));
    server.await.unwrap();
}
#[tokio::test]
async fn chunked_aggregate_and_disconnect() {
    for size in [65536, 65537] {
        let mut v = fixture();
        let n = size - v.to_string().len() - 11;
        v["extra"] = serde_json::json!("x".repeat(n));
        let body = v.to_string().into_bytes();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f = fs(format!("http://{}", l.local_addr().unwrap()));
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0; 2048];
            assert!(s.read(&mut b).await.unwrap() > 0);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
            for c in body.chunks(10000) {
                s.write_all(format!("{:x}\r\n", c.len()).as_bytes())
                    .await
                    .unwrap();
                s.write_all(c).await.unwrap();
                s.write_all(b"\r\n").await.unwrap();
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        });
        let r = f.stat("/").await;
        assert_eq!(r.is_ok(), size == 65536);
        if size > 65536 {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
        task.await.unwrap();
    }
    let (f,t)=server(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n{}".to_vec()).await;
    assert!(matches!(f.stat("/").await, Err(Error::Transport)));
    t.await.unwrap();
}
#[test]
fn strict_depth_and_unknown_values() {
    let base = fixture().to_string();
    for (depth, valid) in [(127, true), (128, false)] {
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        let body = format!("{},\"extra\":{nested}}}", &base[..base.len() - 1]);
        assert_eq!(parse_file_metadata(body.as_bytes()).is_ok(), valid);
    }
    for state in [
        serde_json::json!(null),
        serde_json::json!(true),
        serde_json::json!("future"),
        serde_json::json!([1, 2]),
    ] {
        let mut v = fixture();
        v["state"] = state;
        assert!(parse(&v).is_ok());
    }
}
#[tokio::test]
async fn isolated_endpoints_and_redacted_errors() {
    let body = fixture().to_string();
    let (mut a, ta) = server(reply(
        200,
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    ))
    .await;
    let (mut b, tb) = server(reply(
        200,
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    ))
    .await;
    a.token = "first-secret".into();
    b.token = "second-secret".into();
    let (ra, rb) = tokio::join!(a.stat("/first"), b.stat("/second"));
    assert!(ra.is_ok() && rb.is_ok());
    let ar = ta.await.unwrap();
    let br = tb.await.unwrap();
    assert!(ar.contains("first-secret") && !ar.contains("second-secret"));
    assert!(br.contains("second-secret") && !br.contains("first-secret"));
    let (f, t) = server(reply(
        200,
        "Content-Type: application/json\r\n",
        b"secret-response",
    ))
    .await;
    let e = f.stat("/secret-path").await.unwrap_err();
    let text = format!("{e:?} {e}");
    for secret in ["secret-response", "secret-path", "fs-secret", &f.endpoint] {
        assert!(!text.contains(secret));
    }
    t.await.unwrap();
}
#[tokio::test]
async fn compression_and_multiple_identity_headers() {
    let body = fixture().to_string();
    let (f,t)=server(reply(200,"Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",body.as_bytes())).await;
    assert!(f.stat("/").await.is_ok());
    t.await.unwrap();
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(body.as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();
    let (f, t) = server(reply(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &compressed,
    ))
    .await;
    assert!(matches!(f.stat("/").await, Err(Error::InvalidResponse)));
    t.await.unwrap();
}
#[tokio::test]
async fn invalid_path_no_io_and_redirect_target_untouched() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    assert!(matches!(f.stat("").await, Err(Error::InvalidConfig)));
    assert!(matches!(
        f.stat("relative").await,
        Err(Error::InvalidConfig)
    ));
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!(
        "Location: http://{}/destination\r\n",
        target.local_addr().unwrap()
    );
    let (f, t) = server(reply(302, &location, b"")).await;
    assert!(matches!(
        f.stat("/").await,
        Err(Error::HttpStatus { status: 302 })
    ));
    t.await.unwrap();
    assert!(timeout(Duration::from_millis(50), target.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn stat_content_type_parameter_grammar() {
    let body = fixture().to_string();
    for (media, valid) in [
        (r#"application/json; charset="""#, true),
        (r#"application/json; charset="a\"b""#, true),
        (
            r#"application/json; charset="semi;colon"; other=token"#,
            true,
        ),
        ("application/json; charset=", false),
        ("application/json; charset=;foo=bar", false),
        (r#"application/json; charset="unterminated"#, false),
        (r#"application/json; charset="trailing\"#, false),
        ("application/json; charset=foo bar", false),
        ("application/+json", false),
    ] {
        let (f, task) = server(reply(
            200,
            &format!("Content-Type: {media}\r\n"),
            body.as_bytes(),
        ))
        .await;
        let result = f.stat("/").await;
        assert_eq!(result.is_ok(), valid, "{media}");
        if !valid {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        }
        task.await.unwrap();
    }
}
