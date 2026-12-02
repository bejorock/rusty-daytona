use super::*;
use crate::{DaytonaClient, DaytonaConfig};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
const TOKEN: &str = "bearer-secret";
const BASE: &str = r#"{"diskUsageBytes":45,"timestamp":"2024-02-29t01:02:03.123456789-23:59","cpuUtilization":0.625,"memoryTotalBytes":23,"diskTotalBytes":56,"cpuCount":11,"memoryUsageBytes":34,"extra":{"cpuCount":1.5}}"#;
const FIELDS: [&str; 5] = [
    "cpuCount",
    "memoryUsageBytes",
    "memoryTotalBytes",
    "diskUsageBytes",
    "diskTotalBytes",
];

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: TOKEN.into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..i]).unwrap();
            let len = header(h, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
            if data.len() >= i + 4 + len {
                assert_eq!(data.len(), i + 4 + len);
                return (h.to_owned(), data[i + 4..].to_vec());
            }
        }
    }
}
fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|s| s.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
async fn quiet(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
fn private(e: &Error, url: &str) {
    for text in [format!("{e:?}"), e.to_string()] {
        for secret in [TOKEN, "platform-secret", "response-secret", url] {
            assert!(!text.contains(secret));
        }
    }
}
async fn exchange(wire: Vec<u8>) -> Result<SystemMetrics, Error> {
    let (l, url) = listener().await;
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&wire).await.unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
    });
    let result = timeout(WATCH, prepared(url.clone()).metrics())
        .await
        .unwrap();
    if let Err(e) = &result {
        private(e, &url);
    }
    release.send(()).unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}
async fn json(body: &[u8]) -> Result<SystemMetrics, Error> {
    exchange(reply(200, "Content-Type: application/json\r\n", body)).await
}
fn replace(field: &str, value: &str) -> String {
    let mut o: serde_json::Map<String, serde_json::Value> = serde_json::from_str(BASE).unwrap();
    o.remove(field);
    let mut s = serde_json::to_string(&o).unwrap();
    s.pop();
    format!("{s},\"{field}\":{value}}}")
}
fn invalid(r: Result<SystemMetrics, Error>) {
    assert!(
        matches!(r, Err(Error::InvalidResponse)),
        "unexpected result: {r:?}"
    );
}

#[tokio::test]
async fn projection_aliases_fields_and_integer_lexemes() {
    let m = json(BASE.as_bytes()).await.unwrap();
    assert_eq!(
        (
            m.cpu_count(),
            m.cpu_utilization(),
            m.memory_usage_bytes(),
            m.memory_total_bytes(),
            m.disk_usage_bytes(),
            m.disk_total_bytes()
        ),
        (11, 0.625, 34, 23, 45, 56)
    );
    assert_eq!(m.timestamp(), "2024-02-29t01:02:03.123456789-23:59");
    let debug = format!("{m:?}");
    for s in [
        "11",
        "0.625",
        "34",
        "23",
        "45",
        "56",
        m.timestamp(),
        &m.timestamp().len().to_string(),
    ] {
        assert!(!debug.contains(s));
    }
    let all = [
        "cpuCount",
        "cpuUtilization",
        "memoryUsageBytes",
        "memoryTotalBytes",
        "diskUsageBytes",
        "diskTotalBytes",
        "timestamp",
    ];
    for field in all {
        let mut o: serde_json::Map<String, serde_json::Value> = serde_json::from_str(BASE).unwrap();
        o.remove(field);
        invalid(json(serde_json::to_string(&o).unwrap().as_bytes()).await);
        for wrong in ["null", "[]", "{}"] {
            invalid(json(replace(field, wrong).as_bytes()).await);
        }
    }
    for body in ["[]", "null", "\"x\"", "{}", r#"{"cpu_count":1}"#] {
        invalid(json(body.as_bytes()).await);
    }
    for field in FIELDS {
        for valid in [
            "0",
            "-0",
            "18446744073709551615",
            "9223372036854775808",
            "2147483648",
        ] {
            let m = json(replace(field, valid).as_bytes()).await.unwrap();
            let got = match field {
                "cpuCount" => m.cpu_count(),
                "memoryUsageBytes" => m.memory_usage_bytes(),
                "memoryTotalBytes" => m.memory_total_bytes(),
                "diskUsageBytes" => m.disk_usage_bytes(),
                _ => m.disk_total_bytes(),
            };
            let expected = if valid == "-0" {
                0
            } else {
                valid.parse().unwrap()
            };
            assert_eq!(got, expected);
        }
        for bad in ["18446744073709551616", "-1", "0.0", "1e0", "\"1\"", "true"] {
            invalid(json(replace(field, bad).as_bytes()).await);
        }
    }
    let zero = json(br#"{"timestamp":"2000-01-01T00:00:00Z","cpuCount":0,"cpuUtilization":0,"memoryUsageBytes":0,"memoryTotalBytes":0,"diskUsageBytes":0,"diskTotalBytes":0}"#).await.unwrap();
    assert!(!format!("{zero:?}").contains('0'));
}

#[tokio::test]
async fn utilization_and_timestamp_rules() {
    for (input, expected) in [
        ("0", 0.0),
        ("1", 1.0),
        ("0.125", 0.125),
        ("5e-1", 0.5),
        ("-0", -0.0),
        ("1.00000000000000001", 1.0),
        ("1e-400", 0.0),
    ] {
        assert_eq!(
            json(replace("cpuUtilization", input).as_bytes())
                .await
                .unwrap()
                .cpu_utilization(),
            expected
        );
    }
    for bad in ["-0.1", "1.01", "true", "\"0.5\"", "null", "NaN", "1e9999"] {
        invalid(json(replace("cpuUtilization", bad).as_bytes()).await);
    }
    for t in [
        "2000-02-29T23:59:59Z",
        "2024-02-29t00:00:00z",
        "0001-01-01T00:00:00+23:59",
        "9999-12-31T23:59:59.12345678901234567890-23:59",
    ] {
        let body = replace("timestamp", &serde_json::to_string(t).unwrap());
        assert_eq!(json(body.as_bytes()).await.unwrap().timestamp(), t);
    }
    for t in [
        "0000-01-01T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2024-02-30T00:00:00Z",
        "2024-01-01T00:00:00",
        "2024-01-01T00:00:00+24:00",
        "2024-01-01T00:00:00+00:60",
        "2024-01-01T00:00:00.Z",
        "2024-01-01T00:00:60Z",
        "２０２４-01-01T00:00:00Z",
    ] {
        invalid(json(replace("timestamp", &serde_json::to_string(t).unwrap()).as_bytes()).await);
    }
    for t in ["1", "true", "null"] {
        invalid(json(replace("timestamp", t).as_bytes()).await);
    }
}

#[tokio::test]
async fn headers_and_strict_json() {
    for headers in ["Content-Type: application/json\r\n", "Content-Type:  APPLICATION/vnd.test+JSON ; a=token; q=\"a\\\"b\"  \r\nContent-Encoding: Identity\r\n"] {
        assert!(exchange(reply(200, headers, BASE.as_bytes())).await.is_ok());
    }
    for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: text/plain\r\n", "Content-Type: application/+json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json; x=\"bad\r\n", "Content-Type: application/json junk\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n"] {
        invalid(exchange(reply(200, headers, BASE.as_bytes())).await);
    }
    let mut compressed = Vec::new();
    {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::default());
        gz.write_all(BASE.as_bytes()).unwrap();
        gz.finish().unwrap();
    }
    invalid(
        exchange(reply(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed,
        ))
        .await,
    );
    // The root object counts as one container. Both cases retain every required
    // field so only the whole-body nesting limit determines the outcome.
    let at_limit = format!("{}0{}", "[".repeat(127), "]".repeat(127));
    let over_limit = format!("{}0{}", "[".repeat(128), "]".repeat(128));
    assert!(json(replace("extra", &at_limit).as_bytes()).await.is_ok());
    for body in [
        "".to_owned(),
        "{".into(),
        format!("{BASE} true"),
        BASE.replace("\"cpuCount\":11", "\"cpuCount\":11,\"cpuCount\":1"),
        BASE.replace("\"cpuCount\":11", "\"cpuCount\":11,\"cpu\\u0043ount\":1"),
        BASE.replace(
            "\"extra\":{\"cpuCount\":1.5}",
            "\"extra\":{\"a\":1,\"a\":2}",
        ),
        replace("extra", &over_limit),
        BASE.replace("1.5", "1e9999"),
        BASE.replace("1.5", "01"),
    ] {
        invalid(json(body.as_bytes()).await);
    }
    invalid(json(&[0xff, b'{', b'}']).await);
}

#[tokio::test]
async fn actual_preparations_isolate_credentials_and_wire() {
    let (pa, pa_url) = listener().await;
    let (pb, pb_url) = listener().await;
    let (ta, ta_url) = listener().await;
    let (tb, tb_url) = listener().await;
    let platform = |l: TcpListener, endpoint: String, key: &'static str, token: &'static str| {
        tokio::spawn(async move {
            let detail = serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint});
            let mint = serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]});
            for (i, value) in [detail, mint].into_iter().enumerate() {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                let (h, b) = request(&mut s).await;
                assert_eq!(
                    header(&h, "authorization"),
                    Some(format!("Bearer {key}").as_str())
                );
                if i == 0 {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "GET /prefix/sandboxes/id HTTP/1.1"
                    );
                    assert!(b.is_empty());
                } else {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "POST /prefix/sandboxes/id/access-token HTTP/1.1"
                    );
                    assert_eq!(b, br#"{"operations":["toolbox:exec"],"ports":[]}"#);
                }
                s.write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    value.to_string().as_bytes(),
                ))
                .await
                .unwrap();
            }
            l
        })
    };
    let p1 = platform(pa, ta_url, "platform-key-a", "bearer-a");
    let p2 = platform(pb, tb_url, "platform-key-b", "bearer-b");
    let a = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-key-a".into()),
        api_url: Some(pa_url),
    })
    .unwrap()
    .prepare_toolbox("id")
    .await
    .unwrap();
    let b = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-key-b".into()),
        api_url: Some(pb_url),
    })
    .unwrap()
    .prepare_toolbox("id")
    .await
    .unwrap();
    let pa = timeout(WATCH, p1).await.unwrap().unwrap();
    let pb = timeout(WATCH, p2).await.unwrap().unwrap();
    let tool = |l: TcpListener, token: &'static str, status| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let (h, body) = request(&mut s).await;
            assert_eq!(
                h.lines().next().unwrap(),
                "GET /prefix/id/system/metrics HTTP/1.1"
            );
            assert!(body.is_empty());
            for (name, value) in [
                ("authorization", format!("Bearer {token}")),
                ("accept", "application/json".into()),
                ("accept-encoding", "identity".into()),
                ("x-daytona-source", "sdk-rust".into()),
                ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
                (
                    "user-agent",
                    concat!("sdk-rust/", env!("CARGO_PKG_VERSION")).into(),
                ),
            ] {
                assert_eq!(header(&h, name), Some(value.as_str()));
            }
            assert!(!h.contains("platform-key"));
            assert!(!h.contains(if token == "bearer-a" {
                "bearer-b"
            } else {
                "bearer-a"
            }));
            s.write_all(&reply(
                status,
                "Content-Type: application/json\r\n",
                BASE.as_bytes(),
            ))
            .await
            .unwrap();
            l
        })
    };
    let t1 = tool(ta, "bearer-a", 200);
    let t2 = tool(tb, "bearer-b", 401);
    assert!(timeout(WATCH, a.metrics()).await.unwrap().is_ok());
    assert!(matches!(
        timeout(WATCH, b.metrics()).await.unwrap(),
        Err(Error::HttpStatus { status: 401 })
    ));
    let ta = timeout(WATCH, t1).await.unwrap().unwrap();
    let tb = timeout(WATCH, t2).await.unwrap().unwrap();
    tokio::join!(quiet(&pa), quiet(&pb), quiet(&ta), quiet(&tb));
}

#[tokio::test]
async fn status_and_headers_precede_held_body_and_redirect() {
    for status in [301, 401, 403, 404, 418, 500, 200] {
        let (l, url) = listener().await;
        let (redirect, redirect_url) = listener().await;
        let (release, held) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            let headers = format!("HTTP/1.1 {status} X\r\nLocation: {redirect_url}/target\r\nContent-Type: text/plain\r\nContent-Length: 999\r\n\r\nresponse-secret");
            s.write_all(headers.as_bytes()).await.unwrap();
            timeout(WATCH, held).await.unwrap().unwrap();
            tokio::join!(quiet(&l), quiet(&redirect));
        });
        let result = timeout(WATCH, prepared(url.clone()).metrics())
            .await
            .unwrap();
        let e = result.unwrap_err();
        if status == 200 {
            assert_eq!(e, Error::InvalidResponse);
        } else {
            assert_eq!(e, Error::HttpStatus { status });
        }
        private(&e, &url);
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn actual_stream_limits_chunked_close_and_disconnect() {
    for (size, chunked) in [
        (65_536, true),
        (65_537, true),
        (65_536, false),
        (65_537, false),
    ] {
        let (l, url) = listener().await;
        let (release, held) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            let mut body = BASE.as_bytes().to_vec();
            body.resize(size, b' ');
            if chunked {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
                for chunk in body.chunks(8191) {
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
            } else {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n").await.unwrap();
                for chunk in body.chunks(8191) {
                    if s.write_all(chunk).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            }
            timeout(WATCH, held).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let result = timeout(WATCH, prepared(url).metrics()).await.unwrap();
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
    // Length larger than delivered is valid framing followed by a premature disconnect.
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n{}",
        )
        .await
        .unwrap();
        s.shutdown().await.unwrap();
        l
    });
    assert!(matches!(
        timeout(WATCH, prepared(url).metrics()).await.unwrap(),
        Err(Error::Transport)
    ));
    quiet(&timeout(WATCH, server).await.unwrap().unwrap()).await;
}

async fn peer_closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(120), s.read(&mut b))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected peer close: {other:?}"),
    }
}

#[tokio::test]
async fn deadline_and_cancellation_are_local_and_observed_at_both_phases() {
    for body_phase in [false, true] {
        for cancel in [false, true] {
            let (l, url) = listener().await;
            let (seen, seen_rx) = tokio::sync::oneshot::channel();
            let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                if body_phase {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n").await.unwrap();
                }
                seen.send(()).unwrap();
                peer_closed(&mut s).await;
                quiet(&l).await;
            });
            let p = prepared(url.clone());
            let task = tokio::spawn(async move {
                let mut sender = Some(chunk_tx);
                p.metrics_inner(Duration::from_secs(60), move || {
                    if let Some(tx) = sender.take() {
                        let _ = tx.send(());
                    }
                })
                .await
            });
            timeout(WATCH, seen_rx).await.unwrap().unwrap();
            if body_phase {
                timeout(WATCH, chunk_rx).await.unwrap().unwrap();
            }
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                // Advance only after the server and, for body phase, the reader have
                // observed the intended phase. The peer watchdog remains longer.
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(61)).await;
                tokio::time::resume();
                let error = timeout(WATCH, task).await.unwrap().unwrap().unwrap_err();
                assert_eq!(error, Error::Timeout);
                private(&error, &url);
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test]
async fn observed_chunk_then_cap_crossing_ignores_advertised_size() {
    let (l, url) = listener().await;
    let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let (done, done_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        // A long declared body is not by itself a size violation. Observe a
        // delivered chunk before the rest crosses the actual-byte bound.
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\n\r\n",
        )
        .await
        .unwrap();
        s.write_all(BASE.as_bytes()).await.unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        let remaining = vec![b' '; BODY_LIMIT + 1 - BASE.len()];
        let _ = s.write_all(&remaining).await;
        timeout(WATCH, done_rx).await.unwrap().unwrap();
        quiet(&l).await;
    });
    let task = tokio::spawn(async move {
        let mut sender = Some(chunk_tx);
        prepared(url)
            .metrics_inner(WATCH, move || {
                if let Some(tx) = sender.take() {
                    let _ = tx.send(());
                }
            })
            .await
    });
    timeout(WATCH, chunk_rx).await.unwrap().unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        timeout(WATCH, task).await.unwrap().unwrap(),
        Err(Error::ResponseTooLarge)
    ));
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn scoped_lexical_rules_do_not_affect_other_modes() {
    // Escaped exact keys are recognized; similarly named nested members are not
    // subject to the metrics-only integer rules.
    let body = BASE.replace("\"cpuCount\":11", "\"cpu\\u0043ount\":-0");
    assert_eq!(json(body.as_bytes()).await.unwrap().cpu_count(), 0);
    let other = JsonParser::parse(br#"{"cpuCount":1.5,"memoryUsageBytes":-0}"#).unwrap();
    assert_eq!(other["cpuCount"].as_f64(), Some(1.5));
    assert!(other["memoryUsageBytes"].is_number());
    let valid_snake = BASE.replace("\"cpuCount\":11", "\"cpu_count\":11");
    invalid(json(valid_snake.as_bytes()).await);
    let zero = BASE.replace(
        "\"extra\":{\"cpuCount\":1.5}",
        "\"extra\":{\"cpuCount\":1e0,\"memoryUsageBytes\":-1}",
    );
    assert!(json(zero.as_bytes()).await.is_ok());
}
