use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-catalog-key";
fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn model() -> Value {
    json!({"id":"model-secret","name":"雪", "cores":1,"memory_mib":2,"disk_mib":3,
        "sandbox_disk_mib":4,"max_sandboxes":5,"default_size":{"cores":6,"memory_mib":7,"disk_mib":8}})
}
fn entry() -> Value {
    json!({"model": model(), "available":-2, "price":{"currency":"currency-secret", "cents_per_hour":1.25,"period_cents":-4,"period_seconds":0}})
}
fn region(entries: Vec<Value>) -> Value {
    json!({"id":"region-secret", "default_model":"other", "models":entries})
}
fn catalog(entries: Vec<Value>) -> Value {
    json!({"regions":[region(entries)]})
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
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    while !bytes.windows(4).any(|v| v == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(bytes).unwrap()
}
async fn one(wire: Vec<u8>, cap: usize) -> Result<MacCatalog, Error> {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("GET /mac-catalog HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), cap).unwrap();
    let result = client.get_mac_catalog(None).await;
    task.await.unwrap();
    result
}
async fn body(data: &[u8]) -> Result<MacCatalog, Error> {
    one(
        response(200, "Content-Type: application/json\r\n", data),
        100_000,
    )
    .await
}
async fn value(v: Value) -> Result<MacCatalog, Error> {
    body(v.to_string().as_bytes()).await
}

#[tokio::test]
async fn request_query_headers_and_isolation() {
    for (input, query) in [
        (None, ""),
        (Some(""), "?region_ids="),
        (Some("a,b"), "?region_ids=a%2Cb"),
        (Some("a b"), "?region_ids=a+b"),
        (Some("/?&=%+~"), "?region_ids=%2F%3F%26%3D%25%2B~"),
        (Some("\0\n"), "?region_ids=%00%0A"),
        (Some("雪"), "?region_ids=%E9%9B%AA"),
    ] {
        let (l, url) = listener().await;
        let expected = format!("GET /prefix/mac-catalog{query} HTTP/1.1\r\n");
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let req = request(&mut s).await;
            assert!(req.starts_with(&expected), "{req}");
            let lower = req.to_ascii_lowercase();
            for h in [
                "authorization: bearer synthetic-catalog-key\r\n",
                "accept: application/json\r\n",
                "accept-encoding: identity\r\n",
                "x-daytona-source: sdk-rust\r\n",
            ] {
                assert!(lower.contains(h), "{h}");
            }
            assert!(lower.contains(&format!(
                "x-daytona-sdk-version: {}\r\n",
                env!("CARGO_PKG_VERSION")
            )));
            assert!(lower.contains(&format!(
                "user-agent: sdk-rust/{}\r\n",
                env!("CARGO_PKG_VERSION")
            )));
            assert!(req.ends_with("\r\n\r\n"));
            s.write_all(&response(
                200,
                "Content-Type: application/json\r\n",
                br#"{"regions":[]}"#,
            ))
            .await
            .unwrap();
            assert!(timeout(Duration::from_millis(50), l.accept())
                .await
                .is_err());
        });
        let client = DaytonaClient::build(
            config(&format!("{url}/prefix/"), KEY),
            Duration::from_secs(3),
            65536,
        )
        .unwrap();
        assert!(client
            .get_mac_catalog(input)
            .await
            .unwrap()
            .regions()
            .is_empty());
        task.await.unwrap();
    }
    let (a, ua) = listener().await;
    let (b, ub) = listener().await;
    let ta = tokio::spawn(async move {
        let (mut s, _) = a.accept().await.unwrap();
        let req = request(&mut s).await.to_ascii_lowercase();
        assert!(req.starts_with("get /a/mac-catalog "));
        assert!(req.contains("authorization: bearer first-key\r\n"));
        s.write_all(&response(404, "", b"payload-secret"))
            .await
            .unwrap();
        assert!(timeout(Duration::from_millis(100), a.accept())
            .await
            .is_err());
    });
    let tb = tokio::spawn(async move {
        let (mut s, _) = b.accept().await.unwrap();
        let req = request(&mut s).await.to_ascii_lowercase();
        assert!(req.starts_with("get /b/mac-catalog "));
        assert!(req.contains("authorization: bearer second-key\r\n"));
        s.write_all(&response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"regions":[]}"#,
        ))
        .await
        .unwrap();
        assert!(timeout(Duration::from_millis(100), b.accept())
            .await
            .is_err());
    });
    let ca = DaytonaClient::build(
        config(&format!("{ua}/a"), "first-key"),
        Duration::from_secs(3),
        65536,
    )
    .unwrap();
    let cb = DaytonaClient::build(
        config(&format!("{ub}/b"), "second-key"),
        Duration::from_secs(3),
        65536,
    )
    .unwrap();
    assert_eq!(
        ca.get_mac_catalog(None).await.unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    assert!(cb.get_mac_catalog(None).await.unwrap().regions().is_empty());
    ta.await.unwrap();
    tb.await.unwrap();
}

#[tokio::test]
async fn ordered_projection_and_redacted_debug() {
    let first = entry();
    let mut second = entry();
    second["model"]["id"] = json!("second-model");
    second["model"]["name"] = json!("second-name");
    for (field, number) in [
        ("cores", 11),
        ("memory_mib", 12),
        ("disk_mib", 13),
        ("sandbox_disk_mib", 14),
        ("max_sandboxes", 15),
    ] {
        second["model"][field] = json!(number);
    }
    second["model"]["default_size"] = json!({"cores":16,"memory_mib":17,"disk_mib":18});
    second["available"] = json!(22);
    second["price"] = json!({"currency":"other-currency", "cents_per_hour":2.5, "period_cents":24,"period_seconds":25});
    let mut no_price = second.clone();
    no_price["price"] = Value::Null;
    let mut other_region = region(vec![second.clone(), first.clone(), second.clone()]);
    other_region["id"] = json!("second-region");
    other_region["default_model"] = json!("second-default");
    let result = value(json!({"regions":[region(vec![first.clone(), no_price, first.clone()]), other_region], "unknown":{"ok":[1,true]}})).await.unwrap();
    assert_eq!(format!("{result:?}"), "MacCatalog([REDACTED])");
    assert_eq!(result.regions().len(), 2);
    for (r, id, default, ids, available, prices) in [
        (
            &result.regions()[0],
            "region-secret",
            "other",
            ["model-secret", "second-model", "model-secret"],
            [-2, 22, -2],
            [true, false, true],
        ),
        (
            &result.regions()[1],
            "second-region",
            "second-default",
            ["second-model", "model-secret", "second-model"],
            [22, -2, 22],
            [true, true, true],
        ),
    ] {
        assert_eq!((r.expose_id(), r.expose_default_model()), (id, default));
        assert_eq!(format!("{r:?}"), "MacCatalogRegion([REDACTED])");
        assert_eq!(r.models().len(), 3);
        for (i, e) in r.models().iter().enumerate() {
            assert_eq!(format!("{e:?}"), "MacCatalogModel([REDACTED])");
            assert_eq!(e.available(), available[i]);
            let m = e.model();
            let second = ids[i] == "second-model";
            assert_eq!(
                (m.expose_id(), m.expose_name()),
                (ids[i], if second { "second-name" } else { "雪" })
            );
            let offset = if second { 10 } else { 0 };
            assert_eq!(
                (
                    m.cores(),
                    m.memory_mib(),
                    m.disk_mib(),
                    m.sandbox_disk_mib(),
                    m.max_sandboxes()
                ),
                (1 + offset, 2 + offset, 3 + offset, 4 + offset, 5 + offset)
            );
            let size = m.default_size().unwrap();
            assert_eq!(
                (size.cores(), size.memory_mib(), size.disk_mib()),
                (6 + offset, 7 + offset, 8 + offset)
            );
            assert_eq!(e.price().is_some(), prices[i]);
            if let Some(p) = e.price() {
                assert_eq!(format!("{p:?}"), "MacPrice([REDACTED])");
                assert_eq!(
                    (
                        p.expose_currency(),
                        p.cents_per_hour(),
                        p.period_cents(),
                        p.period_seconds()
                    ),
                    if second {
                        ("other-currency", 2.5, 24, 25)
                    } else {
                        ("currency-secret", 1.25, -4, 0)
                    }
                );
            }
        }
    }
}

#[tokio::test]
async fn required_fields_and_types() {
    let paths: &[&[&str]] = &[
        &["regions"],
        &["regions", "0", "id"],
        &["regions", "0", "default_model"],
        &["regions", "0", "models"],
        &["regions", "0", "models", "0", "model"],
        &["regions", "0", "models", "0", "available"],
        &["regions", "0", "models", "0", "price"],
        &["regions", "0", "models", "0", "price", "currency"],
        &["regions", "0", "models", "0", "price", "cents_per_hour"],
        &["regions", "0", "models", "0", "price", "period_cents"],
        &["regions", "0", "models", "0", "price", "period_seconds"],
        &["regions", "0", "models", "0", "model", "id"],
        &["regions", "0", "models", "0", "model", "name"],
        &["regions", "0", "models", "0", "model", "cores"],
        &["regions", "0", "models", "0", "model", "memory_mib"],
        &["regions", "0", "models", "0", "model", "disk_mib"],
        &["regions", "0", "models", "0", "model", "sandbox_disk_mib"],
        &["regions", "0", "models", "0", "model", "max_sandboxes"],
        &["regions", "0", "models", "0", "model", "default_size"],
        &[
            "regions",
            "0",
            "models",
            "0",
            "model",
            "default_size",
            "cores",
        ],
        &[
            "regions",
            "0",
            "models",
            "0",
            "model",
            "default_size",
            "memory_mib",
        ],
        &[
            "regions",
            "0",
            "models",
            "0",
            "model",
            "default_size",
            "disk_mib",
        ],
    ];
    for path in paths {
        let pointer = format!("/{}", path.join("/"));
        let mut x = catalog(vec![entry()]);
        let (key, parent) = path.split_last().unwrap();
        let parent_value = if parent.is_empty() {
            &mut x
        } else {
            x.pointer_mut(&format!("/{}", parent.join("/"))).unwrap()
        };
        parent_value.as_object_mut().unwrap().remove(*key);
        assert_eq!(
            value(x).await.unwrap_err(),
            Error::InvalidResponse,
            "missing {pointer}"
        );
        let nullable = *key == "price" || *key == "default_size";
        for bad in [Value::Null, json!(false)] {
            if nullable && bad.is_null() {
                continue;
            }
            let mut x = catalog(vec![entry()]);
            *x.pointer_mut(&pointer).unwrap() = bad;
            assert_eq!(
                value(x).await.unwrap_err(),
                Error::InvalidResponse,
                "wrong {pointer}"
            );
        }
    }
    let mut x = catalog(vec![entry()]);
    x["regions"][0]["models"][0]["model"]["default_size"] = Value::Null;
    assert!(value(x).await.unwrap().regions()[0].models()[0]
        .model()
        .default_size()
        .is_none());
}

#[tokio::test]
async fn integer_paths_and_raw_lexemes() {
    let paths = [
        "available",
        "price/period_cents",
        "price/period_seconds",
        "model/cores",
        "model/memory_mib",
        "model/disk_mib",
        "model/sandbox_disk_mib",
        "model/max_sandboxes",
        "model/default_size/cores",
        "model/default_size/memory_mib",
        "model/default_size/disk_mib",
    ];
    for path in paths {
        for (raw, valid) in [
            ("-9223372036854775808", true),
            ("9223372036854775807", true),
            ("-9223372036854775809", false),
            ("9223372036854775808", false),
            ("-1", true),
            ("0", true),
            ("-0", true),
            ("1.0", false),
            ("1e0", false),
            ("-0.0", false),
            ("null", false),
            ("\"1\"", false),
            ("true", false),
        ] {
            let mut x = catalog(vec![entry()]);
            let ptr = format!("/regions/0/models/0/{path}");
            *x.pointer_mut(&ptr).unwrap() = json!("LEXICAL_SENTINEL");
            let wire = x.to_string().replace("\"LEXICAL_SENTINEL\"", raw);
            let got = body(wire.as_bytes()).await;
            if valid {
                let catalog = got.unwrap();
                let e = &catalog.regions()[0].models()[0];
                let m = e.model();
                let n = match path {
                    "available" => e.available(),
                    "price/period_cents" => e.price().unwrap().period_cents(),
                    "price/period_seconds" => e.price().unwrap().period_seconds(),
                    "model/cores" => m.cores(),
                    "model/memory_mib" => m.memory_mib(),
                    "model/disk_mib" => m.disk_mib(),
                    "model/sandbox_disk_mib" => m.sandbox_disk_mib(),
                    "model/max_sandboxes" => m.max_sandboxes(),
                    "model/default_size/cores" => m.default_size().unwrap().cores(),
                    "model/default_size/memory_mib" => m.default_size().unwrap().memory_mib(),
                    "model/default_size/disk_mib" => m.default_size().unwrap().disk_mib(),
                    _ => unreachable!(),
                };
                assert_eq!(n, raw.parse::<i64>().unwrap(), "{path}: {raw}");
            } else {
                assert_eq!(got.unwrap_err(), Error::InvalidResponse, "{path}: {raw}");
            }
        }
    }
    for (raw, expected) in [("3", 3.0_f64), ("1.25", 1.25), ("1e2", 100.0), ("-0", -0.0)] {
        let mut x = catalog(vec![entry()]);
        x["regions"][0]["models"][0]["price"]["cents_per_hour"] = json!("LEXICAL_SENTINEL");
        let wire = x.to_string().replace("\"LEXICAL_SENTINEL\"", raw);
        let got = body(wire.as_bytes()).await.unwrap().regions()[0].models()[0]
            .price()
            .unwrap()
            .cents_per_hour();
        assert_eq!(got.to_bits(), expected.to_bits(), "{raw}");
    }
}

#[tokio::test]
async fn count_and_shape_precedence() {
    for n in [200, 201] {
        let x = json!({"regions": (0..n).map(|_| region(vec![])).collect::<Vec<_>>()});
        let got = value(x).await;
        if n == 200 {
            assert_eq!(got.unwrap().regions().len(), 200);
        } else {
            assert_eq!(got.unwrap_err(), Error::ResponseTooLarge);
        }
        let x = json!({"regions":[region(vec![entry(); n/2]),region(vec![entry(); n-n/2])]});
        let got = value(x).await;
        if n == 200 {
            assert_eq!(
                got.unwrap()
                    .regions()
                    .iter()
                    .map(|r| r.models().len())
                    .sum::<usize>(),
                200
            );
        } else {
            assert_eq!(got.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    for raw in ["1.0", "9223372036854775808"] {
        let mut x = catalog(vec![entry(); 201]);
        x["regions"][0]["models"][0]["available"] = json!("LEXICAL_SENTINEL");
        let wire = x.to_string().replace("\"LEXICAL_SENTINEL\"", raw);
        assert_eq!(
            body(wire.as_bytes()).await.unwrap_err(),
            Error::ResponseTooLarge,
            "{raw}"
        );
    }
    let mut x = catalog(vec![entry(); 201]);
    x["regions"][0]["models"][0] = Value::Null;
    assert_eq!(value(x.clone()).await.unwrap_err(), Error::ResponseTooLarge);
    x["regions"].as_array_mut().unwrap().push(json!({"id":"x"}));
    assert_eq!(value(x).await.unwrap_err(), Error::InvalidResponse);
}

#[tokio::test]
async fn strict_transport_and_boundaries() {
    for headers in ["Content-Type: application/json; charset=\"unterminated\r\n", "", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(response(200, headers, br#"{"regions":[]}"#),65536).await.unwrap_err(), Error::InvalidResponse);
    }
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(br#"{"regions":[]}"#).unwrap();
    assert_eq!(
        one(
            response(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &gzip.finish().unwrap()
            ),
            65536
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
    for (size, cap, ok) in [
        (65536, 100000, true),
        (65537, 100000, false),
        (100, 100, true),
        (101, 100, false),
    ] {
        let mut data = br#"{"regions":[]}"#.to_vec();
        data.resize(size, b' ');
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in data.chunks(1024) {
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let result = one(wire, cap).await;
        if ok {
            assert!(result.unwrap().regions().is_empty());
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    for bad in [
        &b"{\"regions\":[],\"ignored\":{\"a\":1,\"a\":2}}"[..],
        &b"{\"regions\":[]} trailing"[..],
        &b"\xff"[..],
    ] {
        assert_eq!(body(bad).await.unwrap_err(), Error::InvalidResponse);
    }
    assert!(one(
        response(
            200,
            "Content-Type: application/problem+json\r\nContent-Encoding: IDENTITY\r\n",
            br#"{"regions":[]}"#
        ),
        65536
    )
    .await
    .is_ok());
    for (size, cap, ok) in [
        (65536, 100000, true),
        (65537, 100000, false),
        (101, 100, false),
        (100, 100, true),
    ] {
        let mut data = br#"{"regions":[]}"#.to_vec();
        data.resize(size, b' ');
        let result = one(
            response(200, "Content-Type: application/json\r\n", &data),
            cap,
        )
        .await;
        if ok {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
}

#[tokio::test]
async fn redirect_is_status_only_and_target_is_not_contacted() {
    let (target, target_url) = listener().await;
    let (server, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = server.accept().await.unwrap();
        let _ = request(&mut s).await;
        let headers = format!("Location: {target_url}/stolen\r\n");
        s.write_all(&response(302, &headers, b"server-secret"))
            .await
            .unwrap();
        assert!(timeout(Duration::from_millis(200), server.accept())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(200), target.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65536).unwrap();
    let err = c.get_mac_catalog(Some("query-secret")).await.unwrap_err();
    assert_eq!(err, Error::HttpStatus { status: 302 });
    for s in [format!("{err:?}"), format!("{err}")] {
        assert!(!s.contains(KEY));
        assert!(!s.contains(&url));
        assert!(!s.contains("secret"));
    }
    task.await.unwrap();
}

#[tokio::test]
async fn cancellation_after_observed_request_closes_connection() {
    let (l, url) = listener().await;
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = request(&mut s).await;
        seen_tx.send(()).unwrap();
        let mut b = [0; 1];
        match timeout(Duration::from_secs(3), s.read(&mut b))
            .await
            .unwrap()
        {
            Ok(0) => (),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
            other => panic!("expected closure, got {other:?}"),
        }
        assert!(timeout(Duration::from_millis(100), l.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65536).unwrap();
    {
        let future = c.get_mac_catalog(None);
        tokio::pin!(future);
        tokio::select! {
            _ = seen_rx => (),
            result = &mut future => panic!("request completed early: {result:?}"),
        }
    }
    task.await.unwrap();
}

#[tokio::test]
async fn status_first_and_short_body_deadline() {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = request(&mut s).await;
        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 100\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    let result = timeout(Duration::from_millis(250), c.get_mac_catalog(None))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 404 });
    task.await.unwrap();

    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_millis(100), 65536).unwrap();
    assert_eq!(c.get_mac_catalog(None).await.unwrap_err(), Error::Timeout);
    task.await.unwrap();
}

#[tokio::test]
async fn invalid_unknown_and_cap_competition() {
    let over = catalog(vec![entry(); 201]).to_string();
    let duplicate = over.replacen("{\"regions\":", "{\"regions\":[],\"regions\":", 1);
    assert_eq!(
        body(duplicate.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let malformed = over.replacen("{\"regions\":", "{\"ignored\": [1,],\"regions\":", 1);
    assert_eq!(
        body(malformed.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let mut deep = String::from("{\"regions\":[],\"ignored\":");
    deep.push_str(&"[".repeat(130));
    deep.push('0');
    deep.push_str(&"]".repeat(130));
    deep.push('}');
    assert_eq!(
        body(deep.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let mut x = catalog(vec![entry()]);
    x["regions"][0]["models"][0]["price"]["cents_per_hour"] = json!("FLOAT_SENTINEL");
    for raw in ["1e400", "\"12\"", "true", "null"] {
        let wire = x.to_string().replace("\"FLOAT_SENTINEL\"", raw);
        assert_eq!(
            body(wire.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
}
