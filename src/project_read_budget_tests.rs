use super::*;
use serde_json::{json, Value};
use std::{collections::HashMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-budget-jwt";
const TOKEN: &str = "synthetic-budget-project-token";
const KEY: &str = "synthetic-budget-legacy-key";
const BASE: &str =
    r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null}"#;
const MEDIA: &str = "Content-Type: application/json\r\n";
const WATCH: Duration = Duration::from_secs(5);

struct Request {
    start: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn receive(l: &TcpListener) -> (TcpStream, Request) {
    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
    let request = timeout(WATCH, async {
        let mut bytes = Vec::new();
        let end = loop {
            let mut buf = [0; 2048];
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() < 131_072);
            if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let text = std::str::from_utf8(&bytes[..end]).unwrap();
        let mut lines = text.split("\r\n");
        let start = lines.next().unwrap().to_owned();
        let headers: HashMap<String, String> = lines
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (k, v) = line.split_once(':').unwrap();
                (k.to_ascii_lowercase(), v.trim().to_owned())
            })
            .collect();
        let len = headers
            .get("content-length")
            .map_or(0, |v| v.parse().unwrap());
        while bytes.len() < end + len {
            let mut buf = [0; 2048];
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(bytes.len(), end + len);
        Request {
            start,
            headers,
            body: bytes[end..].to_vec(),
        }
    })
    .await
    .unwrap();
    (s, request)
}
async fn reply(s: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
    let wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(wire.as_bytes()).await.unwrap();
    let _ = s.write_all(body).await;
}
async fn exchange(l: &TcpListener, prefix: &str, jwt: &str, token: &str) {
    let (mut s, req) = receive(l).await;
    assert_eq!(req.start, format!("POST {prefix}/auth/token HTTP/1.1"));
    assert_eq!(
        req.headers.get("authorization").unwrap(),
        &format!("Bearer {jwt}")
    );
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(body["subject_token"], jwt);
    let result = json!({"access_token":token,"expires_in":120}).to_string();
    reply(&mut s, 200, MEDIA, result.as_bytes()).await;
}
fn check_get(req: &Request, prefix: &str, bearer: &str) {
    assert_eq!(req.start, format!("GET {prefix}/usage/budget HTTP/1.1"));
    for (key, expected) in [
        ("authorization", format!("Bearer {bearer}")),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
        (
            "user-agent",
            format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(req.headers.get(key), Some(&expected), "{key}");
    }
    assert!(!req.headers.contains_key("content-type"));
    assert!(!req.headers.contains_key("transfer-encoding"));
    assert!(req.body.is_empty());
}
fn client(url: &str) -> ProjectReadClient {
    ProjectReadClient::new(
        ProjectTokenAuth::new(&format!("{url}/prefix"), JWT, "synthetic-project").unwrap(),
    )
}
fn legacy(url: &str) -> DaytonaClient {
    DaytonaClient::new(DaytonaConfig {
        api_url: Some(format!("{url}/prefix")),
        api_key: Some(KEY.into()),
    })
    .unwrap()
}
async fn run(raw: Vec<u8>, headers: &'static str) -> Result<ProjectBudget, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        exchange(&l, "/prefix", JWT, TOKEN).await;
        let (mut s, req) = receive(&l).await;
        check_get(&req, "/prefix", TOKEN);
        reply(&mut s, 200, headers, &raw).await;
    });
    let result = client(&url).get_project_budget().await;
    server.await.unwrap();
    result
}
async fn compare(raw: String) -> (Result<ProjectBudget, Error>, Result<ProjectBudget, Error>) {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        exchange(&l, "/prefix", JWT, TOKEN).await;
        let (mut s, req) = receive(&l).await;
        check_get(&req, "/prefix", TOKEN);
        reply(&mut s, 200, MEDIA, raw.as_bytes()).await;
        let (mut s, req) = receive(&l).await;
        check_get(&req, "/prefix", KEY);
        reply(&mut s, 200, MEDIA, raw.as_bytes()).await;
    });
    let new = client(&url).get_project_budget().await;
    let old = legacy(&url).get_project_budget().await;
    server.await.unwrap();
    (new, old)
}
fn values(b: &ProjectBudget) -> Vec<Option<String>> {
    vec![
        b.expose_period_start_date().map(str::to_owned),
        b.monthly_limit_cents().map(|x| x.to_string()),
        b.spent_cents().map(|x| x.to_string()),
        b.expose_created_at().map(str::to_owned),
        b.expose_updated_at().map(str::to_owned),
        b.expose_evaluated_at().map(str::to_owned),
        b.expose_exceeded_at().map(str::to_owned),
        b.expose_stop_at().map(str::to_owned),
    ]
}
fn full() -> Value {
    json!({"period_start_date":"2024-02-29", "monthly_limit_cents":-13, "spent_cents":42, "created_at":"2024-02-29t23:59:59.123+23:59", "updated_at":"2020-01-02T03:04:05z", "evaluated_at":"2022-03-04T05:06:07.12Z", "exceeded_at":"2000-02-29T00:00:00-10:30", "stop_at":"0001-01-01T00:00:00Z"})
}
const FIELDS: [&str; 8] = [
    "period_start_date",
    "monthly_limit_cents",
    "spent_cents",
    "created_at",
    "updated_at",
    "evaluated_at",
    "exceeded_at",
    "stop_at",
];

#[tokio::test]
async fn budget_presence_projection_and_strict_extras() {
    let empty = run(BASE.as_bytes().to_vec(), MEDIA).await.unwrap();
    assert_eq!(values(&empty), vec![None; 8]);
    let complete = run(full().to_string().into_bytes(), MEDIA).await.unwrap();
    assert_eq!(
        values(&complete),
        vec![
            Some("2024-02-29".into()),
            Some("-13".into()),
            Some("42".into()),
            Some("2024-02-29t23:59:59.123+23:59".into()),
            Some("2020-01-02T03:04:05z".into()),
            Some("2022-03-04T05:06:07.12Z".into()),
            Some("2000-02-29T00:00:00-10:30".into()),
            Some("0001-01-01T00:00:00Z".into())
        ]
    );
    assert_eq!(format!("{empty:?}"), format!("{complete:?}"));
    for (i, field) in FIELDS.iter().enumerate() {
        for null in [false, true] {
            let mut item = full();
            if null {
                item[*field] = Value::Null;
            } else {
                item.as_object_mut().unwrap().remove(*field);
            }
            let result = run(item.to_string().into_bytes(), MEDIA).await;
            if !null
                && [
                    "created_at",
                    "updated_at",
                    "monthly_limit_cents",
                    "period_start_date",
                ]
                .contains(field)
            {
                assert!(matches!(result, Err(Error::InvalidResponse)), "{field}");
            } else {
                let mut expected = values(&complete);
                expected[i] = None;
                assert_eq!(values(&result.unwrap()), expected, "{field}");
            }
        }
    }
    let mut extra = full();
    extra["budget"] = json!({"sensitive-extra": [1,2]});
    extra["unknown"] = json!({"monthly_limit_cents": -0.0, "spent_cents":1.5});
    assert_eq!(
        values(&run(extra.to_string().into_bytes(), MEDIA).await.unwrap()),
        values(&complete)
    );
    for raw in [
        "[]",
        "null",
        r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null,"budget":{"x":1,"x":2}}"#,
        r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null,"budget":[1,]}"#,
        &format!("{BASE} trailing"),
    ] {
        assert!(matches!(
            run(raw.as_bytes().to_vec(), MEDIA).await,
            Err(Error::InvalidResponse)
        ));
    }
}

#[tokio::test]
async fn budget_numeric_and_dates_match_legacy() {
    for field in ["monthly_limit_cents", "spent_cents"] {
        for (token, expected) in [
            ("-9223372036854775808", Some(i64::MIN)),
            ("9223372036854775807", Some(i64::MAX)),
            ("-23", Some(-23)),
            ("17", Some(17)),
            ("-0", Some(0)),
            ("9223372036854775808", None),
            ("-9223372036854775809", None),
            ("1.0", None),
            ("1e0", None),
            ("-0.0", None),
            ("\"1\"", None),
            ("true", None),
        ] {
            let mut item = full();
            item.as_object_mut().unwrap().remove(field);
            let mut raw = item.to_string();
            raw.pop();
            raw.push_str(&format!(",\"{field}\":{token}}}"));
            let (new, old) = compare(raw).await;
            match expected {
                Some(n) => {
                    let (new, old) = (new.unwrap(), old.unwrap());
                    assert_eq!(values(&new), values(&old));
                    assert_eq!(
                        if field == "spent_cents" {
                            new.spent_cents()
                        } else {
                            new.monthly_limit_cents()
                        },
                        Some(n)
                    );
                }
                None => {
                    assert!(
                        matches!(new, Err(Error::InvalidResponse)),
                        "{field} {token}"
                    );
                    assert!(
                        matches!(old, Err(Error::InvalidResponse)),
                        "{field} {token}"
                    );
                }
            }
        }
    }
    for (date, valid) in [
        ("2000-02-29", true),
        ("1900-02-29", false),
        ("2024-02-29", true),
        ("2023-02-29", false),
        ("0001-01-01", true),
        ("0000-01-01", false),
        ("2024-04-31", false),
    ] {
        let mut item = full();
        item["period_start_date"] = json!(date);
        let (new, old) = compare(item.to_string()).await;
        if valid {
            let (new, old) = (new.unwrap(), old.unwrap());
            assert_eq!(values(&new), values(&old));
            assert_eq!(new.expose_period_start_date(), Some(date));
        } else {
            assert!(matches!(new, Err(Error::InvalidResponse)));
            assert!(matches!(old, Err(Error::InvalidResponse)));
        }
    }
    for field in &FIELDS[3..] {
        for (timestamp, valid) in [
            ("2024-02-29t23:59:59.123+23:59", true),
            ("0001-01-01T00:00:00z", true),
            ("2023-02-29T00:00:00Z", false),
            ("2024-01-01T24:00:00Z", false),
            ("2024-01-01T00:00:00", false),
            ("2024-01-01T00:00:00.Z", false),
        ] {
            let mut item = full();
            item[*field] = json!(timestamp);
            let (new, old) = compare(item.to_string()).await;
            if valid {
                assert_eq!(values(&new.unwrap()), values(&old.unwrap()));
            } else {
                assert!(
                    matches!(new, Err(Error::InvalidResponse)),
                    "{field} {timestamp}"
                );
                assert!(matches!(old, Err(Error::InvalidResponse)));
            }
        }
    }
}

#[tokio::test]
async fn independent_providers_clone_cache_and_legacy_401_isolation() {
    const JWT2: &str = "synthetic-second-jwt";
    const TOKEN2: &str = "synthetic-second-token";
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        exchange(&l, "/first", JWT, TOKEN).await;
        for _ in 0..2 {
            let (mut s, req) = receive(&l).await;
            check_get(&req, "/first", TOKEN);
            assert!(!String::from_utf8_lossy(&req.body).contains(JWT));
            reply(&mut s, 200, MEDIA, BASE.as_bytes()).await;
        }
        exchange(&l, "/second", JWT2, TOKEN2).await;
        let (mut s, req) = receive(&l).await;
        check_get(&req, "/second", TOKEN2);
        reply(&mut s, 200, MEDIA, BASE.as_bytes()).await;
        let (mut s, req) = receive(&l).await;
        check_get(&req, "/first", KEY);
        reply(
            &mut s,
            401,
            "Content-Type: text/plain\r\n",
            b"sensitive-body",
        )
        .await;
        // Listener stays alive until all expected responses have been observed.
        assert!(timeout(Duration::from_millis(150), l.accept())
            .await
            .is_err());
    });
    let first = ProjectReadClient::new(
        ProjectTokenAuth::new(&format!("{url}/first"), JWT, "synthetic-first").unwrap(),
    );
    let cloned = first.clone();
    let second = ProjectReadClient::new(
        ProjectTokenAuth::new(&format!("{url}/second"), JWT2, "synthetic-second").unwrap(),
    );
    let old = DaytonaClient::new(DaytonaConfig {
        api_url: Some(format!("{url}/first")),
        api_key: Some(KEY.into()),
    })
    .unwrap();
    for rendered in [
        format!("{first:?}"),
        format!("{cloned:?}"),
        format!("{second:?}"),
    ] {
        for secret in [
            url.as_str(),
            JWT,
            TOKEN,
            JWT2,
            TOKEN2,
            KEY,
            "synthetic-first",
        ] {
            assert!(!rendered.contains(secret));
        }
    }
    first.get_project_budget().await.unwrap();
    cloned.get_project_budget().await.unwrap();
    second.get_project_budget().await.unwrap();
    assert_eq!(
        old.get_project_budget().await.unwrap_err(),
        Error::HttpStatus { status: 401 }
    );
    server.await.unwrap();
}

#[tokio::test]
async fn budget_media_limits_and_status_before_body() {
    for headers in [
        MEDIA,
        "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: IdEnTiTy\r\n",
    ] {
        assert!(run(BASE.as_bytes().to_vec(), headers).await.is_ok());
    }
    for headers in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert!(matches!(run(BASE.as_bytes().to_vec(), headers).await,Err(Error::InvalidResponse)), "{headers:?}");
    }
    for size in [65_536, 65_537] {
        let prefix = r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null,"padding":""#;
        let suffix = "\"}";
        let payload = format!(
            "{prefix}{}{suffix}",
            "x".repeat(size - prefix.len() - suffix.len())
        );
        assert_eq!(payload.len(), size);
        let result = run(payload.into_bytes(), MEDIA).await;
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    let (l, url) = listener().await;
    let (done, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        exchange(&l, "/prefix", JWT, TOKEN).await;
        let (mut s, req) = receive(&l).await;
        check_get(&req, "/prefix", TOKEN);
        s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 1000\r\n\r\n").await.unwrap();
        wait.await.unwrap();
        assert!(timeout(Duration::from_millis(150), l.accept())
            .await
            .is_err());
    });
    let error = timeout(WATCH, client(&url).get_project_budget())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 403 });
    done.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn streamed_actual_budget_limit() {
    for size in [65_536, 65_537] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            exchange(&l, "/prefix", JWT, TOKEN).await;
            let (mut s, req) = receive(&l).await;
            check_get(&req, "/prefix", TOKEN);
            // Chunked framing defines actual bytes even with a misleading length.
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n").await.unwrap();
            let prefix = r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null,"padding":""#;
            let suffix = "\"}";
            let payload = format!(
                "{prefix}{}{suffix}",
                "x".repeat(size - prefix.len() - suffix.len())
            );
            for chunk in payload.as_bytes().chunks(1024) {
                if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if s.write_all(chunk).await.is_err() {
                    break;
                }
                if s.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        });
        let result = client(&url).get_project_budget().await;
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn actual_errors_redact_endpoint_credentials_and_payload() {
    let (closed, url) = listener().await;
    drop(closed);
    let error = client(&url).get_project_budget().await.unwrap_err();
    assert!(matches!(error, Error::Transport));
    let malformed = format!(
        r#"{{"created_at":null,"updated_at":null,"monthly_limit_cents":"payload-sentinel-{TOKEN}","period_start_date":null}}"#
    );
    let error2 = run(malformed.into_bytes(), MEDIA).await.unwrap_err();
    assert_eq!(error2, Error::InvalidResponse);
    for err in [error, error2] {
        let text = format!("{err} {err:?}");
        for secret in [
            url.as_str(),
            "127.0.0.1",
            JWT,
            TOKEN,
            KEY,
            "payload-sentinel",
            "monthly_limit_cents",
        ] {
            assert!(!text.contains(secret));
        }
    }
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        exchange(&l, "/prefix", JWT, TOKEN).await;
        let (mut s, req) = receive(&l).await;
        check_get(&req, "/prefix", TOKEN);
        reply(&mut s, 401, MEDIA, b"secret-401-body").await;
        exchange(&l, "/prefix", JWT, TOKEN).await;
    });
    let error = client(&url).get_project_budget().await.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 401 });
    let text = format!("{error} {error:?}");
    for secret in [url.as_str(), JWT, TOKEN, KEY, "secret-401-body"] {
        assert!(!text.contains(secret));
    }
    server.await.unwrap();
}
