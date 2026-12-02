use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-limits-key";
const ID: &str = "synthetic-org-sentinel";
const MEDIA: &str = "Content-Type: application/json\r\n";
const USAGES: [&str; 10] = [
    "/sandboxes/concurrent",
    "/sandboxes/total",
    "/image_builds/concurrent",
    "/storage/volumes",
    "/storage/images",
    "/storage/snapshots",
    "/secrets_per_project",
    "/api_keys_per_project",
    "/api_keys_per_organization",
    "/mac_reservations",
];
fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn full() -> Value {
    json!({"sandboxes":{"concurrent":{"limit":-1,"usage":11},"total":{"limit":-2,"usage":12}},
    "image_builds":{"concurrent":{"limit":-3,"usage":13}},
    "storage":{"volumes":{"limit":-4,"usage":14},"images":{"limit":-5,"usage":15},"snapshots":{"limit":-6,"usage":16}},
    "secrets_per_project":{"limit":-7,"usage":17},"api_keys_per_project":{"limit":-8,"usage":18},"api_keys_per_organization":{"limit":-9,"usage":19},
    "sandbox_timeout":{"ceiling_seconds":-51,"max_seconds":52}, "mac_reservations":{"limit":-10,"usage":20},
    "sandbox_resources":{"max_cores":-2.5,"max_memory_mib":-21},"members":{"limit":-22,"usage":23,"pending_invitations":-24}})
}
fn pointers() -> Vec<String> {
    let mut paths: Vec<_> = USAGES
        .iter()
        .flat_map(|p| [format!("{p}/limit"), format!("{p}/usage")])
        .collect();
    paths.extend(
        [
            "/sandbox_timeout/ceiling_seconds",
            "/sandbox_timeout/max_seconds",
            "/sandbox_resources/max_memory_mib",
            "/members/limit",
            "/members/usage",
            "/members/pending_invitations",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    paths
}
fn remove(v: &mut Value, path: &str) {
    let (parent, key) = path.rsplit_once('/').unwrap();
    v.pointer_mut(parent)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove(key);
}
fn encoded_token(path: &str, token: &str) -> Vec<u8> {
    let mut v = full();
    *v.pointer_mut(path).unwrap() = json!("synthetic-raw-token");
    v.to_string()
        .replace("\"synthetic-raw-token\"", token)
        .into_bytes()
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(20), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(data).unwrap()
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}
async fn run(wire: Vec<u8>, cap: usize) -> Result<OrganizationLimits, Error> {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        let _ = s.write_all(&wire).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(20), cap).unwrap();
    let result = c.get_organization_limits(ID).await;
    task.await.unwrap();
    result
}
async fn body(raw: &[u8]) -> Result<OrganizationLimits, Error> {
    run(response(200, MEDIA, raw), 100_000).await
}
fn all_usage(v: &OrganizationLimits) -> [&UsageLimit; 10] {
    [
        v.sandboxes().concurrent(),
        v.sandboxes().total(),
        v.image_builds().concurrent(),
        v.storage().volumes(),
        v.storage().images(),
        v.storage().snapshots(),
        v.secrets_per_project(),
        v.api_keys_per_project(),
        v.api_keys_per_organization(),
        v.mac_reservations().unwrap(),
    ]
}

#[tokio::test]
async fn route_headers_identity_and_invalid_ids() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix"), KEY)).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "synthetic-second-key")).unwrap();
    async fn serve(l: TcpListener) -> String {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&response(200, MEDIA, full().to_string().as_bytes()))
            .await
            .unwrap();
        assert!(timeout(Duration::from_millis(300), l.accept())
            .await
            .is_err());
        req
    }
    let s1 = tokio::spawn(serve(l1));
    let s2 = tokio::spawn(serve(l2));
    c1.get_organization_limits(" x/%雪?#-._~ ").await.unwrap();
    c2.get_organization_limits("a..b").await.unwrap();
    for (req, path, key, other) in [
        (
            s1.await.unwrap(),
            "/prefix/orgs/%20x%2F%25%E9%9B%AA%3F%23-._~%20/limits",
            KEY,
            "synthetic-second-key",
        ),
        (
            s2.await.unwrap(),
            "/other/orgs/a..b/limits",
            "synthetic-second-key",
            KEY,
        ),
    ] {
        assert!(req.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        assert!(req.ends_with("\r\n\r\n"));
        let low = req.to_ascii_lowercase();
        for h in [
            format!("authorization: bearer {key}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(low.contains(&format!("\r\n{h}\r\n")));
        }
        assert!(!low.contains(other));
        assert!(!low.contains("transfer-encoding:"));
        for line in low.lines() {
            if let Some(n) = line.strip_prefix("content-length:") {
                assert_eq!(n.trim(), "0");
            }
        }
    }
    let (l, u) = listener().await;
    let c = DaytonaClient::new(config(&u, KEY)).unwrap();
    for id in ["", " \t\n", "\u{0085}\u{001c}\u{3000}", ".", ".."] {
        assert!(matches!(
            c.get_organization_limits(id).await,
            Err(Error::InvalidConfig)
        ));
    }
    assert!(timeout(Duration::from_millis(300), l.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn projections_required_optional_and_redaction() {
    let report = body(full().to_string().as_bytes()).await.unwrap();
    for (i, u) in all_usage(&report).iter().enumerate() {
        assert_eq!(u.limit(), Some(-((i as i64) + 1)));
        assert_eq!(u.usage(), 11 + i as i64);
    }
    let r = report.sandbox_resources().unwrap();
    assert_eq!(r.max_cores(), -2.5);
    assert_eq!(r.max_memory_mib(), -21);
    let m = report.members().unwrap();
    assert_eq!(
        (m.limit(), m.usage(), m.pending_invitations()),
        (Some(-22), 23, -24)
    );
    for path in [
        "/sandboxes",
        "/image_builds",
        "/storage",
        "/secrets_per_project",
        "/api_keys_per_project",
        "/api_keys_per_organization",
        "/sandbox_timeout",
        "/sandboxes/concurrent",
        "/sandboxes/total",
        "/image_builds/concurrent",
        "/storage/volumes",
        "/storage/images",
        "/storage/snapshots",
    ]
    .into_iter()
    .chain(pointers().iter().map(String::as_str))
    .chain(["/sandbox_resources/max_cores"])
    {
        let mut v = full();
        remove(&mut v, path);
        assert!(
            matches!(
                body(v.to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "missing {path}"
        );
        if !path.ends_with("/limit") {
            let mut v = full();
            *v.pointer_mut(path).unwrap() = Value::Null;
            assert!(
                matches!(
                    body(v.to_string().as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "null {path}"
            );
        }
    }
    for path in [
        "/sandboxes",
        "/image_builds",
        "/storage",
        "/sandbox_timeout",
        "/sandboxes/concurrent",
        "/sandboxes/total",
        "/image_builds/concurrent",
        "/storage/volumes",
        "/storage/images",
        "/storage/snapshots",
        "/secrets_per_project",
        "/api_keys_per_project",
        "/api_keys_per_organization",
    ] {
        for bad in [json!(true), json!("wrong"), json!([]), json!(5)] {
            let mut v = full();
            *v.pointer_mut(path).unwrap() = bad;
            assert!(
                matches!(
                    body(v.to_string().as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "wrong object {path}"
            );
        }
    }
    for path in USAGES
        .into_iter()
        .map(|p| format!("{p}/limit"))
        .chain(["/members/limit".to_owned()])
    {
        for val in [Value::Null, json!(0)] {
            let mut v = full();
            *v.pointer_mut(&path).unwrap() = val.clone();
            let x = body(v.to_string().as_bytes()).await.unwrap();
            let actual = if path == "/members/limit" {
                x.members().unwrap().limit()
            } else {
                let i = USAGES
                    .iter()
                    .position(|p| format!("{p}/limit") == path)
                    .unwrap();
                all_usage(&x)[i].limit()
            };
            assert_eq!(actual, if val.is_null() { None } else { Some(0) });
        }
    }
    for name in ["mac_reservations", "sandbox_resources", "members"] {
        for null in [false, true] {
            let mut v = full();
            if null {
                v[name] = Value::Null;
            } else {
                v.as_object_mut().unwrap().remove(name);
            }
            let x = body(v.to_string().as_bytes()).await.unwrap();
            assert!(match name {
                "mac_reservations" => x.mac_reservations().is_none(),
                "sandbox_resources" => x.sandbox_resources().is_none(),
                _ => x.members().is_none(),
            });
            assert_eq!(format!("{x:?}"), format!("{report:?}"));
        }
        for bad in [json!(1), json!([]), json!({})] {
            let mut v = full();
            v[name] = bad;
            assert!(matches!(
                body(v.to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ));
        }
    }
    for raw in ["{}", "[]", "null", "123"] {
        assert!(matches!(
            body(raw.as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
    let mut changed = full();
    changed["sandbox_timeout"] = json!({"ceiling_seconds":123,"max_seconds":-999});
    changed["id"] = json!("secret-id");
    changed["sandboxes"]["unknown"] = json!({"id":"secret-nested"});
    let x = body(changed.to_string().as_bytes()).await.unwrap();
    assert_eq!(format!("{x:?}"), format!("{report:?}"));
    for (a, b) in all_usage(&x).iter().zip(all_usage(&report)) {
        assert_eq!((a.limit(), a.usage()), (b.limit(), b.usage()));
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
    }
    let mut changed = full();
    for path in pointers() {
        *changed.pointer_mut(&path).unwrap() = json!(0);
    }
    changed["sandbox_resources"]["max_cores"] = json!(0);
    let x = body(changed.to_string().as_bytes()).await.unwrap();
    for (zero, distinct) in all_usage(&x).iter().zip(all_usage(&report)) {
        assert_ne!(
            (zero.limit(), zero.usage()),
            (distinct.limit(), distinct.usage())
        );
        assert_eq!(format!("{zero:?}"), "UsageLimit([REDACTED])");
        assert_eq!(format!("{zero:?}"), format!("{distinct:?}"));
    }
    let mut null_limits = changed.clone();
    for path in USAGES {
        null_limits.pointer_mut(path).unwrap()["limit"] = Value::Null;
    }
    let nulls = body(null_limits.to_string().as_bytes()).await.unwrap();
    for (null, zero) in all_usage(&nulls).iter().zip(all_usage(&x)) {
        assert_eq!((null.limit(), null.usage()), (None, 0));
        assert_eq!((zero.limit(), zero.usage()), (Some(0), 0));
        assert_eq!(format!("{null:?}"), "UsageLimit([REDACTED])");
        assert_eq!(format!("{null:?}"), format!("{zero:?}"));
    }
    assert_eq!(
        format!("{:?}", x.sandboxes()),
        format!("{:?}", report.sandboxes())
    );
    assert_eq!(
        format!("{:?}", x.image_builds()),
        format!("{:?}", report.image_builds())
    );
    assert_eq!(
        format!("{:?}", x.storage()),
        format!("{:?}", report.storage())
    );
    assert_eq!(
        format!("{:?}", x.sandbox_resources().unwrap()),
        format!("{:?}", report.sandbox_resources().unwrap())
    );
    assert_eq!(
        format!("{:?}", x.members().unwrap()),
        format!("{:?}", report.members().unwrap())
    );
}
#[tokio::test]
async fn integer_tokens_at_every_path() {
    for path in pointers() {
        for (token, valid) in [
            ("-9223372036854775808", true),
            ("9223372036854775807", true),
            ("42", true),
            ("-42", true),
            ("-0", true),
            ("9223372036854775808", false),
            ("-9223372036854775809", false),
            ("1.0", false),
            ("1e0", false),
            ("-0.0", false),
            ("-0e0", false),
            ("\"1\"", false),
            ("true", false),
            ("{}", false),
            ("[]", false),
        ] {
            let result = body(&encoded_token(&path, token)).await;
            assert_eq!(result.is_ok(), valid, "{path} {token}");
            if valid {
                let expected = token.parse::<i64>().unwrap();
                let v = result.unwrap();
                let got = if path == "/members/limit" {
                    v.members().unwrap().limit()
                } else if path == "/members/usage" {
                    Some(v.members().unwrap().usage())
                } else if path == "/members/pending_invitations" {
                    Some(v.members().unwrap().pending_invitations())
                } else if path == "/sandbox_resources/max_memory_mib" {
                    Some(v.sandbox_resources().unwrap().max_memory_mib())
                } else if path.starts_with("/sandbox_timeout/") {
                    Some(expected)
                } else {
                    let i = USAGES
                        .iter()
                        .position(|p| path.starts_with(&format!("{p}/")))
                        .unwrap();
                    if path.ends_with("/limit") {
                        all_usage(&v)[i].limit()
                    } else {
                        Some(all_usage(&v)[i].usage())
                    }
                };
                assert_eq!(got, Some(expected), "{path} {token}");
            }
        }
    }
    for (token, expected) in [
        ("1", Some(1.0)),
        ("-3", Some(-3.0)),
        ("2.25", Some(2.25)),
        ("1e2", Some(100.0)),
        ("-0", Some(-0.0)),
        ("true", None),
        ("null", None),
        ("\"1\"", None),
        ("[]", None),
        ("{}", None),
        ("1e9999", None),
    ] {
        let result = body(&encoded_token("/sandbox_resources/max_cores", token)).await;
        match expected {
            Some(n) => {
                let got = result.unwrap().sandbox_resources().unwrap().max_cores();
                assert_eq!(got, n);
                if token == "-0" {
                    assert!(got.is_sign_negative());
                }
            }
            None => assert!(matches!(result, Err(Error::InvalidResponse)), "{token}"),
        }
    }
}

#[tokio::test]
async fn strict_discarded_fields_and_numeric_path_isolation() {
    let mut base = full().to_string();
    base.pop();
    for suffix in [
        r#",\"duplicate\":1,\"duplicate\":2}"#,
        r#",\"unknown\":{\"x\":1,\"x\":2}}"#,
        r#",\"unknown\":[1,]}"#,
        r#",\"unknown\":1} trailing"#,
    ] {
        // Suffixes below are raw JSON fragments (without Rust escape markers).
        let suffix = suffix.replace("\\\"", "\"");
        let raw = format!("{base}{suffix}");
        assert!(matches!(
            body(raw.as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
    let original = full().to_string();
    let duplicate = original.replacen(
        "\"ceiling_seconds\":-51",
        "\"ceiling_seconds\":-51,\"ceiling_seconds\":0",
        1,
    );
    assert_ne!(original, duplicate);
    assert!(matches!(
        body(duplicate.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    let mut invalid = base.as_bytes().to_vec();
    invalid.extend_from_slice(b",\"unknown\":\"\xff\"}");
    assert!(matches!(body(&invalid).await, Err(Error::InvalidResponse)));
    let deep = format!(
        "{base},\"unknown\":{}0{}}}",
        "[".repeat(200),
        "]".repeat(200)
    );
    assert!(matches!(
        body(deep.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    let huge = format!("{base},\"unknown\":1e9999}}");
    assert!(matches!(
        body(huge.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    let raw=format!("{base},\"unknown\":{{\"sandboxes\":{{\"concurrent\":{{\"limit\":-0}}}},\"limit\":-0,\"items\":[{{\"usage\":-0}}]}}}}");
    let (l, url) = listener().await;
    let raw_copy = raw.clone();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(&response(200, MEDIA, raw_copy.as_bytes()))
            .await
            .unwrap();
    });
    let client = DaytonaClient::new(config(&url, KEY)).unwrap();
    let specialized = client
        .read_organization_limits_json(format!("{url}/orgs/x/limits"))
        .await
        .unwrap();
    let ordinary = JsonParser::parse(raw.as_bytes()).unwrap();
    assert_eq!(specialized["unknown"], ordinary["unknown"]);
    for path in [
        "/unknown/limit",
        "/unknown/sandboxes/concurrent/limit",
        "/unknown/items/0/usage",
    ] {
        let actual = specialized.pointer(path).unwrap().as_number().unwrap();
        let old = ordinary.pointer(path).unwrap().as_number().unwrap();
        assert_eq!(actual.as_i64(), old.as_i64());
        assert_eq!(
            actual.as_f64().unwrap().is_sign_negative(),
            old.as_f64().unwrap().is_sign_negative()
        );
    }
    assert_eq!(JsonParser::parse(raw.as_bytes()).unwrap(), ordinary);
    server.await.unwrap();
    for path in [
        "/sandboxes",
        "/sandboxes/concurrent",
        "/storage",
        "/mac_reservations",
        "/members",
    ] {
        let mut v = full();
        *v.pointer_mut(path).unwrap() = json!([{"limit":0,"usage":0}]);
        assert!(matches!(
            body(v.to_string().as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
    let raw = encoded_token("/secrets_per_project/usage", "\"payload-sentinel\"");
    let e = body(&raw).await.unwrap_err();
    for forbidden in [
        KEY,
        ID,
        "payload-sentinel",
        "127.0.0.1",
        "secrets_per_project",
    ] {
        assert!(!format!("{e} {e:?}").contains(forbidden));
    }
}

#[tokio::test]
async fn transport_media_status_caps_and_redirect() {
    let full = full().to_string();
    for h in [
        MEDIA,
        "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: IdEnTiTy\r\n",
    ] {
        assert!(run(response(200, h, full.as_bytes()), 65536).await.is_ok());
    }
    for h in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] { assert!(matches!(run(response(200,h,full.as_bytes()),65536).await,Err(Error::InvalidResponse))); }
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(full.as_bytes()).unwrap();
    assert!(matches!(
        run(
            response(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &gzip.finish().unwrap()
            ),
            65536
        )
        .await,
        Err(Error::InvalidResponse)
    ));
    for status in [401, 403, 404, 500] {
        assert_eq!(
            run(
                response(status, "Content-Type: text/plain\r\n", b"secret-trace"),
                65536
            )
            .await
            .unwrap_err(),
            Error::HttpStatus { status }
        );
    }
    for (size, cap, ok) in [
        (65536, 100_000, true),
        (65537, 100_000, false),
        (2048, 2048, true),
        (2049, 2048, false),
    ] {
        let mut prefix = full.clone();
        prefix.pop();
        prefix.push_str(",\"padding\":\"");
        let payload = format!("{prefix}{}\"}}", "x".repeat(size - prefix.len() - 2));
        assert_eq!(payload.len(), size);
        let result = run(response(200, MEDIA, payload.as_bytes()), cap).await;
        if ok {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    let (dest, du) = listener().await;
    let (source, su) = listener().await;
    let (release, wait) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = source.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {du}/trap\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n").as_bytes()).await.unwrap();
        wait.await.unwrap();
        assert!(timeout(Duration::from_millis(300), dest.accept())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(300), source.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::build(config(&su, KEY), Duration::from_secs(20), 65536).unwrap();
    assert_eq!(
        timeout(Duration::from_secs(10), c.get_organization_limits(ID))
            .await
            .unwrap()
            .unwrap_err(),
        Error::HttpStatus { status: 302 }
    );
    release.send(()).unwrap();
    server.await.unwrap();
    for status in [403, 404] {
        let (l, url) = listener().await;
        let (release, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: text/plain\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
            wait.await.unwrap();
            assert!(timeout(Duration::from_millis(300), l.accept())
                .await
                .is_err());
        });
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(20), 65536).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(10), c.get_organization_limits(ID))
                .await
                .unwrap()
                .unwrap_err(),
            Error::HttpStatus { status }
        );
        release.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn chunked_actual_bytes_are_bounded() {
    for (size, cap, ok) in [
        (65536, 100_000, true),
        (65537, 100_000, false),
        (2049, 2048, false),
    ] {
        let (l, url) = listener().await;
        let (done, observed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut p = full().to_string();
            p.pop();
            p.push_str(",\"padding\":\"");
            let payload = format!("{p}{}\"}}", "x".repeat(size - p.len() - 2));
            for chunk in payload.as_bytes().chunks(1024) {
                if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .is_err()
                    || s.write_all(chunk).await.is_err()
                    || s.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
            observed.await.unwrap();
            assert!(timeout(Duration::from_millis(300), l.accept())
                .await
                .is_err());
        });
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(20), cap).unwrap();
        let result = c.get_organization_limits(ID).await;
        if ok {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        done.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn transport_failure_timeouts_and_actual_cancellation() {
    let (closed, url) = listener().await;
    drop(closed);
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(10), 65536).unwrap();
    assert!(matches!(
        c.get_organization_limits(ID).await,
        Err(Error::Transport)
    ));
    for body_phase in [false, true] {
        let (l, url) = listener().await;
        let (arrived, seen) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if body_phase {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            arrived.send(()).unwrap();
            released.await.unwrap();
            let mut b = [0];
            let r = timeout(Duration::from_secs(20), s.read(&mut b))
                .await
                .unwrap();
            assert!(
                matches!(r, Ok(0))
                    || matches!(r,Err(ref e) if e.kind()==std::io::ErrorKind::ConnectionReset)
            );
            assert!(timeout(Duration::from_millis(300), l.accept())
                .await
                .is_err());
        });
        let chunk = if body_phase {
            let (tx, rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|o| assert!(o.borrow_mut().replace(tx).is_none()));
            Some(rx)
        } else {
            None
        };
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(300), 65536).unwrap();
        let mut call = tokio::spawn(async move { c.get_organization_limits(ID).await });
        tokio::select! { r=&mut call=>panic!("finished early: {r:?}"), r=timeout(Duration::from_secs(20),seen)=>r.unwrap().unwrap() };
        if let Some(chunk) = chunk {
            tokio::select! {r=&mut call=>panic!("finished early: {r:?}"),r=timeout(Duration::from_secs(20),chunk)=>r.unwrap().unwrap()};
        }
        assert!(!call.is_finished());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(301)).await;
        assert!(matches!(call.await.unwrap(), Err(Error::Timeout)));
        tokio::time::resume();
        release.send(()).unwrap();
        server.await.unwrap();
    }
    let (l, url) = listener().await;
    let (arrived, seen) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        arrived.send(()).unwrap();
        let mut b = [0];
        let r = timeout(Duration::from_secs(20), s.read(&mut b))
            .await
            .unwrap();
        assert!(
            matches!(r, Ok(0))
                || matches!(r,Err(ref e) if e.kind()==std::io::ErrorKind::ConnectionReset)
        );
        assert!(timeout(Duration::from_millis(300), l.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(300), 65536).unwrap();
    let mut call = tokio::spawn(async move { c.get_organization_limits(ID).await });
    tokio::select! {r=&mut call=>panic!("finished early: {r:?}"),r=timeout(Duration::from_secs(20),seen)=>r.unwrap().unwrap()};
    assert!(!call.is_finished());
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}

#[tokio::test]
async fn oversized_stream_with_misleading_length_is_counted() {
    let (listener, url) = listener().await;
    let (done, observed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut prefix = full().to_string();
        prefix.pop();
        prefix.push_str(",\"padding\":\"");
        let body = format!("{prefix}{}\"}}", "x".repeat(65537 - prefix.len() - 2));
        for chunk in body.as_bytes().chunks(1024) {
            if stream.write_all(chunk).await.is_err() {
                break;
            }
        }
        observed.await.unwrap();
        assert!(timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(20), 100_000).unwrap();
    assert!(matches!(
        client.get_organization_limits(ID).await,
        Err(Error::ResponseTooLarge)
    ));
    done.send(()).unwrap();
    server.await.unwrap();
}
