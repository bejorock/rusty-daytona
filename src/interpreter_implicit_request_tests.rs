//! Offline wire and preflight coverage for context-free interpreter requests.
use crate::{
    DaytonaClient, DaytonaConfig, Error, ExecuteProcessOptions, ImplicitInterpreterOptions,
    PreparedToolbox, ProcessExecutionError, ProcessExecutionPhase,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);

async fn request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + length {
                return bytes;
            }
        }
    }
}
fn split(bytes: &[u8]) -> (&str, &str) {
    std::str::from_utf8(bytes)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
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
fn json_response(value: &Value) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        value.to_string().as_bytes(),
    )
}
fn dto(id: &str, state: &str) -> Value {
    json!({"id":id,"kind":"code","cwd":"server-cwd","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn logs() -> Value {
    json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})
}
fn replies(id: &str) -> Vec<Vec<u8>> {
    vec![
        json_response(&dto(id, "terminal")),
        json_response(&dto(id, "terminal")),
        json_response(&logs()),
    ]
}
async fn serve(listener: TcpListener, replies: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut requests = Vec::new();
    for reply in replies {
        let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        requests.push(request(&mut socket).await);
        timeout(WATCHDOG, socket.write_all(&reply))
            .await
            .unwrap()
            .unwrap();
    }
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
    requests
}
fn local_toolbox(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!("http://{}/endpoint-secret", listener.local_addr().unwrap()),
        token: "bearer-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}

// Exercise discovery and mint on an inert platform fixture, never an external endpoint.
async fn prepare(
    listener: &TcpListener,
    name: &'static str,
    token: &'static str,
) -> (PreparedToolbox, TcpListener) {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let endpoint = format!("http://{}/endpoint-secret", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        for mint in [false, true] {
            let (mut socket, _) = timeout(WATCHDOG, platform.accept()).await.unwrap().unwrap();
            let bytes = request(&mut socket).await;
            let (head, body) = split(&bytes);
            assert!(head
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer platform-secret")));
            let expected = if mint {
                format!("POST /sandboxes/{name}/access-token HTTP/1.1")
            } else {
                format!("GET /sandboxes/{name} HTTP/1.1")
            };
            assert_eq!(head.lines().next().unwrap(), expected);
            let value = if mint {
                assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
            } else {
                json!({"id":name,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
            };
            timeout(WATCHDOG, socket.write_all(&json_response(&value)))
                .await
                .unwrap()
                .unwrap();
        }
        platform
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let prepared = timeout(WATCHDOG, client.prepare_toolbox(name))
        .await
        .unwrap()
        .unwrap();
    (prepared, timeout(WATCHDOG, task).await.unwrap().unwrap())
}
fn expected_body(
    code: &str,
    language: &str,
    cwd: Option<&str>,
    env: Option<&BTreeMap<String, String>>,
) -> String {
    let q = |v: &str| serde_json::to_string(v).unwrap();
    let cwd = cwd
        .map(|s| format!(",\"cwd\":{}", q(s)))
        .unwrap_or_default();
    let env = env
        .map(|m| format!(",\"env\":{}", serde_json::to_string(m).unwrap()))
        .unwrap_or_default();
    format!("{{\"kind\":\"code\",\"code\":{},\"language\":{}{cwd}{env},\"stdin\":\"closed\",\"keepLogs\":\"on_exit_ttl\"}}", q(code), q(language))
}
fn check_post(bytes: &[u8], path: &str, token: &str, expected: &str) {
    let (head, body) = split(bytes);
    assert_eq!(
        head.lines().next().unwrap(),
        format!("POST {path} HTTP/1.1")
    );
    let lower = head.to_ascii_lowercase();
    for header in [
        format!("authorization: bearer {token}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.lines().any(|l| l == header), "missing {header}");
    }
    assert!(!head.contains("platform-secret"));
    assert_eq!(body, expected);
}
fn safe(text: &str) {
    for sensitive in [
        "code-secret",
        "language-secret",
        "cwd-secret",
        "env-secret",
        "endpoint-secret",
        "bearer-secret",
        "platform-secret",
        "response-secret",
        "id-secret",
    ] {
        assert!(
            !text.contains(sensitive),
            "sensitive sentinel in formatted value"
        );
    }
}
fn assert_error(error: &ProcessExecutionError, phase: ProcessExecutionPhase, expected: Error) {
    assert_eq!(error.phase(), phase);
    assert_eq!(error.error(), &expected);
    assert!(error.process_id().is_none());
    assert!(error.status().is_none());
    safe(&format!(
        "{error:?} {error} {:?}",
        std::error::Error::source(error)
    ));
}

#[tokio::test]
async fn real_preparation_default_equals_explicit_python_and_routes_are_exact() {
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (pa, platform_a) = prepare(&a, "alpha", "bearer-secret-a").await;
    let (pb, platform_b) = prepare(&b, "beta", "bearer-secret-b").await;
    let sa = tokio::spawn(serve(a, replies("id-secret/a ?")));
    let sb = tokio::spawn(serve(b, replies("id-secret-b")));
    let ia = pa.implicit_interpreter();
    let ib = pb.implicit_interpreter();
    let (ra, rb) = timeout(WATCHDOG, async {
        tokio::join!(
            ia.run("code-secret", Default::default()),
            ib.run(
                "code-secret",
                ImplicitInterpreterOptions {
                    language: Some("python"),
                    ..Default::default()
                }
            )
        )
    })
    .await
    .unwrap();
    assert_eq!(ra.unwrap().status().process_id(), "id-secret/a ?");
    assert_eq!(rb.unwrap().status().process_id(), "id-secret-b");
    for (task, name, token, route) in [
        (sa, "alpha", "bearer-secret-a", "id-secret%2Fa%20%3F"),
        (sb, "beta", "bearer-secret-b", "id-secret-b"),
    ] {
        let reqs = timeout(WATCHDOG, task).await.unwrap().unwrap();
        let prefix = format!("/endpoint-secret/{name}");
        check_post(
            &reqs[0],
            &format!("{prefix}/processes"),
            token,
            &expected_body("code-secret", "python", None, None),
        );
        assert_eq!(
            split(&reqs[1]).0.lines().next().unwrap(),
            format!("GET {prefix}/processes/{route} HTTP/1.1")
        );
        assert!(split(&reqs[2])
            .0
            .lines()
            .next()
            .unwrap()
            .starts_with(&format!("GET {prefix}/processes/{route}/logs?")));
        for req in reqs {
            assert!(!String::from_utf8_lossy(&req).contains("platform-secret"));
        }
    }
    assert!(timeout(QUIET, platform_a.accept()).await.is_err());
    assert!(timeout(QUIET, platform_b.accept()).await.is_err());
}

#[tokio::test]
async fn literals_empty_options_and_unknown_languages_are_forwarded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = local_toolbox(&listener);
    let mut all = Vec::new();
    for _ in 0..5 {
        all.extend(replies("child"));
    }
    let task = tokio::spawn(serve(listener, all));
    let interpreter = p.implicit_interpreter();
    let mut env = BTreeMap::new();
    env.insert(
        "env-secret\n雪\"\\\u{1}".to_string(),
        "\u{0}value雪\"\\".to_string(),
    );
    env.insert("".to_string(), "".to_string());
    let empty = BTreeMap::new();
    let code = "code-secret\n雪\"\\\u{1}";
    let cwd = "cwd-secret\n雪\"\\\u{0}";
    let cases = [
        ("language-secret\n雪\"\\\u{1}", Some(cwd), Some(&env)),
        ("python", Some(""), Some(&empty)),
        (" ", None, None),
        ("Shell", None, None),
        (" PYTHON ", None, None),
    ];
    for (language, cwd, env) in cases {
        timeout(
            WATCHDOG,
            interpreter.run(
                code,
                ImplicitInterpreterOptions {
                    language: Some(language),
                    cwd,
                    env,
                    ..Default::default()
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
    }
    let requests = timeout(WATCHDOG, task).await.unwrap().unwrap();
    for (i, (language, cwd, env)) in cases.into_iter().enumerate() {
        let expected = expected_body(code, language, cwd, env);
        check_post(
            &requests[i * 3],
            "/endpoint-secret/processes",
            "bearer-secret",
            &expected,
        );
        let parsed: Value = serde_json::from_str(split(&requests[i * 3]).1).unwrap();
        assert_eq!(parsed["code"], code);
        assert_eq!(parsed["language"], language);
        assert_eq!(parsed.get("cwd").and_then(Value::as_str), cwd);
        assert_eq!(
            parsed.get("env"),
            env.map(|m| serde_json::to_value(m).unwrap()).as_ref()
        );
    }
}

#[tokio::test]
async fn cap_precedence_redaction_and_no_io() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = local_toolbox(&listener);
    let interpreter = p.implicit_interpreter();
    let env = BTreeMap::from([("env-secret".to_string(), "platform-secret".to_string())]);
    let opts = ImplicitInterpreterOptions {
        language: Some("language-secret"),
        cwd: Some("cwd-secret"),
        env: Some(&env),
        ..Default::default()
    };
    safe(&format!("{interpreter:?} {opts:?}"));
    let base = expected_body("", "python", None, None).len();
    let make = |size: usize| {
        // Three UTF-8 bytes plus two bytes of JSON escaping, then ASCII padding.
        let remaining = size - base - "雪".len() - 2;
        format!("雪\n{}", "x".repeat(remaining))
    };
    let at = make(65_536);
    let over = make(65_537);
    assert_eq!(expected_body(&at, "python", None, None).len(), 65_536);
    assert_eq!(expected_body(&over, "python", None, None).len(), 65_537);
    for language in ["", "shell"] {
        let mut execution = ExecuteProcessOptions::default();
        execution.wait.timeout = Duration::ZERO;
        let e = timeout(
            WATCHDOG,
            interpreter.run(
                &over,
                ImplicitInterpreterOptions {
                    language: Some(language),
                    execution,
                    ..Default::default()
                },
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_error(&e, ProcessExecutionPhase::Preflight, Error::InvalidConfig);
    }
    for case in 0..4 {
        let mut execution = ExecuteProcessOptions::default();
        match case {
            0 => {
                execution.wait.timeout = Duration::ZERO;
                execution.logs.cursor = Some(String::new());
                execution.timeout = Duration::ZERO;
            }
            1 => {
                execution.logs.cursor = Some(String::new());
                execution.timeout = Duration::ZERO;
            }
            2 => {
                execution.timeout = Duration::ZERO;
            }
            _ => {}
        }
        let e = timeout(
            WATCHDOG,
            interpreter.run(
                &over,
                ImplicitInterpreterOptions {
                    execution,
                    ..Default::default()
                },
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        let expected = match case {
            0 | 2 => Error::InvalidWaitOptions,
            1 => Error::InvalidLogCollectOptions,
            _ => Error::InvalidConfig,
        };
        assert_error(&e, ProcessExecutionPhase::Preflight, expected);
    }
    let sensitive = format!(
        "code-secret cwd-secret env-secret platform-secret {}",
        "x".repeat(65_536)
    );
    let e = timeout(WATCHDOG, interpreter.run(&sensitive, opts))
        .await
        .unwrap()
        .unwrap_err();
    assert_error(&e, ProcessExecutionPhase::Preflight, Error::InvalidConfig);
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    let task = tokio::spawn(serve(listener, replies("child")));
    timeout(WATCHDOG, interpreter.run(&at, Default::default()))
        .await
        .unwrap()
        .unwrap();
    let requests = timeout(WATCHDOG, task).await.unwrap().unwrap();
    check_post(
        &requests[0],
        "/endpoint-secret/processes",
        "bearer-secret",
        &expected_body(&at, "python", None, None),
    );
}

#[tokio::test]
async fn bad_ack_is_sanitized_and_never_retried_or_cleaned_up() {
    let mut cases = vec![
        (
            response(
                403,
                "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
                b"response-secret {",
            ),
            Error::HttpStatus { status: 403 },
        ),
        (
            response(
                200,
                "Content-Type: application/json\r\n",
                b"{\"response-secret\":",
            ),
            Error::InvalidResponse,
        ),
    ];
    let mut wrong = dto("id-secret", "terminal");
    wrong["kind"] = json!("exec");
    cases.push((json_response(&wrong), Error::InvalidResponse));
    for id in ["", " ", ".", ".."] {
        cases.push((json_response(&dto(id, "terminal")), Error::InvalidResponse));
    }
    for (reply, expected) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = local_toolbox(&listener);
        let task = tokio::spawn(serve(listener, vec![reply]));
        let interpreter = p.implicit_interpreter();
        let env = BTreeMap::from([("env-secret".to_owned(), "platform-secret".to_owned())]);
        let e = timeout(
            WATCHDOG,
            interpreter.run(
                "code-secret",
                ImplicitInterpreterOptions {
                    language: Some("language-secret"),
                    cwd: Some("cwd-secret"),
                    env: Some(&env),
                    ..Default::default()
                },
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_error(&e, ProcessExecutionPhase::Start, expected);
        let reqs = timeout(WATCHDOG, task).await.unwrap().unwrap();
        assert_eq!(reqs.len(), 1);
        check_post(
            &reqs[0],
            "/endpoint-secret/processes",
            "bearer-secret",
            &expected_body(
                "code-secret",
                "language-secret",
                Some("cwd-secret"),
                Some(&env),
            ),
        );
    }
}
