//! Synthetic setup/preflight coverage for the isolated interpreter API.
use crate::{
    interpreter_isolated::IsolatedInterpreterOptions, DaytonaClient, DaytonaConfig, Error,
    ExecuteProcessOptions, PreparedToolbox, ProcessExecutionPhase,
};
use serde_json::json;
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);

fn toolbox(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/prefix/endpoint-secret",
            listener.local_addr().unwrap()
        ),
        token: "bearer-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, socket.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert!(n != 0);
        bytes.extend_from_slice(&buffer[..n]);
        if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
            let len = headers
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + len {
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
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
fn json_response(status: u16, body: &str) -> Vec<u8> {
    response(
        status,
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    )
}
async fn serve(listener: TcpListener, replies: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut requests = Vec::new();
    for reply in replies {
        let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        requests.push(request(&mut socket).await);
        socket.write_all(&reply).await.unwrap();
    }
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
    requests
}
fn headers(head: &str, token: &str) {
    let lower = head.to_ascii_lowercase();
    for expected in [
        format!("authorization: bearer {token}"),
        "accept: application/json".to_string(),
        "accept-encoding: identity".to_string(),
        "content-type: application/json".to_string(),
        "x-daytona-source: sdk-rust".to_string(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(
            lower.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }
    assert!(!lower.contains("platform-secret"));
}
fn safe(text: &str) {
    for secret in [
        "code-secret",
        "cwd-secret",
        "env-key-secret",
        "env-value-secret",
        "id-secret",
        "endpoint-secret",
        "bearer-secret",
        "platform-secret",
        "response-secret",
    ] {
        assert!(!text.contains(secret), "leaked {secret}");
    }
}
fn code_body(code: &str, language: &str, id: &str, cwd: Option<&str>) -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap();
    let cwd = cwd
        .map(|s| format!(",\"cwd\":{}", q(s)))
        .unwrap_or_default();
    format!("{{\"kind\":\"code\",\"code\":{},\"language\":{},\"sessionId\":{}{cwd},\"stdin\":\"closed\",\"keepLogs\":\"on_exit_ttl\"}}", q(code), q(language), q(id))
}

#[tokio::test]
async fn literal_setup_and_acknowledged_identity_are_used_only_on_the_prepared_bearer() {
    for case in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = toolbox(&listener);
        let language = if case == 2 { "λ\"\\\n" } else { "python" };
        let id = "id-secret/雪 x";
        let create = json!({"id":id,"kernel":language,"ignored":"response-secret"}).to_string();
        let server = tokio::spawn(serve(
            listener,
            vec![
                json_response(201, &create),
                json_response(503, "response-secret"),
                response(204, "", b""),
            ],
        ));
        let empty = BTreeMap::new();
        let env = BTreeMap::from([
            ("".to_owned(), "".to_owned()),
            (
                "env-key-secret\n".to_owned(),
                "env-value-secret☃\"\\".to_owned(),
            ),
        ]);
        let cwd = match case {
            0 => None,
            1 => Some(""),
            _ => Some("cwd-secret\n☃\"\\\u{1}"),
        };
        let env_option = match case {
            0 => None,
            1 => Some(&empty),
            _ => Some(&env),
        };
        let options = IsolatedInterpreterOptions {
            cwd,
            env: env_option,
            execution: ExecuteProcessOptions::default(),
        };
        safe(&format!("{options:?}"));
        let result = timeout(
            WATCHDOG,
            p.run_isolated_interpreter("code-secret", language, options),
        )
        .await
        .unwrap()
        .unwrap();
        let error = result.execution().unwrap_err();
        assert_eq!(error.phase(), ProcessExecutionPhase::Start);
        assert_eq!(error.error(), &Error::HttpStatus { status: 503 });
        assert!(result.cleanup().is_ok());
        safe(&format!(
            "{result:?} {error:?} {error} {:?}",
            std::error::Error::source(error)
        ));
        let requests = server.await.unwrap();
        let (h, body) = split(&requests[0]);
        assert_eq!(
            h.lines().next().unwrap(),
            "POST /prefix/endpoint-secret/sessions HTTP/1.1"
        );
        headers(h, "bearer-secret");
        let expected = match case {
            0 => r#"{"kernel":"python"}"#.to_owned(),
            1 => r#"{"kernel":"python","cwd":"","env":{}}"#.to_owned(),
            _ => format!("{{\"kernel\":{},\"cwd\":{},\"env\":{{\"\":\"\",\"env-key-secret\\n\":\"env-value-secret☃\\\"\\\\\"}}}}", serde_json::to_string(language).unwrap(), serde_json::to_string(cwd.unwrap()).unwrap()),
        };
        assert_eq!(body, expected);
        let (h, body) = split(&requests[1]);
        assert_eq!(
            h.lines().next().unwrap(),
            "POST /prefix/endpoint-secret/processes HTTP/1.1"
        );
        headers(h, "bearer-secret");
        assert_eq!(body, code_body("code-secret", language, id, cwd));
        let (h, body) = split(&requests[2]);
        assert_eq!(
            h.lines().next().unwrap(),
            "DELETE /prefix/endpoint-secret/sessions/id-secret%2F%E9%9B%AA%20x HTTP/1.1"
        );
        assert!(h
            .to_ascii_lowercase()
            .contains("authorization: bearer bearer-secret"));
        assert_eq!(body, "");
    }
}

#[tokio::test]
async fn preflight_precedence_and_serialized_body_caps() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = toolbox(&listener);
    let base = code_body("", "python", "", None).len();
    let make_code = |size: usize| {
        let n = size - base;
        format!("{}{}", "\n".repeat(n / 2), "x".repeat(n % 2))
    };
    let at_cap = make_code(65_536);
    let over = make_code(65_537);
    assert_eq!(code_body(&at_cap, "python", "", None).len(), 65_536);
    assert_eq!(code_body(&over, "python", "", None).len(), 65_537);
    for language in ["", "shell"] {
        let mut execution = ExecuteProcessOptions::default();
        execution.wait.timeout = Duration::ZERO;
        execution.logs.cursor = Some(String::new());
        execution.timeout = Duration::ZERO;
        let err = p
            .run_isolated_interpreter(
                &over,
                language,
                IsolatedInterpreterOptions {
                    execution,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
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
            2 => execution.logs.page_limit = 0,
            _ => execution.timeout = Duration::ZERO,
        }
        let err = p
            .run_isolated_interpreter(
                &over,
                "python",
                IsolatedInterpreterOptions {
                    execution,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            if case == 1 || case == 2 {
                Error::InvalidLogCollectOptions
            } else {
                Error::InvalidWaitOptions
            }
        );
    }
    assert_eq!(
        p.run_isolated_interpreter(&over, "python", Default::default())
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    let huge_env = BTreeMap::from([("k".to_owned(), "x".repeat(65_536))]);
    assert_eq!(
        p.run_isolated_interpreter(
            "",
            "python",
            IsolatedInterpreterOptions {
                env: Some(&huge_env),
                ..Default::default()
            }
        )
        .await
        .unwrap_err(),
        Error::InvalidConfig
    );
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    let server = tokio::spawn(serve(
        listener,
        vec![
            json_response(201, r#"{"id":"id-secret","kernel":"python"}"#),
            response(204, "", b""),
        ],
    ));
    let result = p
        .run_isolated_interpreter(&at_cap, "python", Default::default())
        .await
        .unwrap();
    let error = result.execution().unwrap_err();
    assert_eq!(error.phase(), ProcessExecutionPhase::Preflight);
    assert_eq!(error.error(), &Error::InvalidConfig);
    assert!(result.cleanup().is_ok());
    let requests = server.await.unwrap();
    assert_eq!(split(&requests[0]).1, r#"{"kernel":"python"}"#);
    assert_eq!(
        split(&requests[1]).0.lines().next().unwrap(),
        "DELETE /prefix/endpoint-secret/sessions/id-secret HTTP/1.1"
    );
}

#[tokio::test]
async fn unknown_languages_are_forwarded_and_status_is_authoritative() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = toolbox(&listener);
    let server = tokio::spawn(serve(
        listener,
        (0..3)
            .map(|_| {
                response(
                    403,
                    "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
                    b"response-secret {",
                )
            })
            .collect(),
    ));
    for language in ["Shell", " ", "unknown-λ"] {
        let error = p
            .run_isolated_interpreter("code-secret", language, Default::default())
            .await
            .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status: 403 });
        safe(&format!(
            "{error:?} {error} {:?}",
            std::error::Error::source(&error)
        ));
    }
    for (req, language) in server
        .await
        .unwrap()
        .iter()
        .zip(["Shell", " ", "unknown-λ"])
    {
        assert_eq!(
            split(req).1,
            format!(
                "{{\"kernel\":{}}}",
                serde_json::to_string(language).unwrap()
            )
        );
    }
}

#[tokio::test]
async fn malformed_or_untrusted_acknowledgements_never_authorize_cleanup() {
    let mut cases = vec![
        (json_response(200, "{"), Error::InvalidResponse),
        (
            response(200, "Content-Type: text/plain\r\n", b"{}"),
            Error::InvalidResponse,
        ),
        (
            response(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                b"{}",
            ),
            Error::InvalidResponse,
        ),
        (
            json_response(
                200,
                &format!(
                    "{{\"id\":\"id-secret\",\"kernel\":\"python\",\"ignored\":\"{}\"}}",
                    "x".repeat(65_536)
                ),
            ),
            Error::ResponseTooLarge,
        ),
    ];
    for body in [
        r#"{"kernel":"python","other":{"id":"id-secret"}}"#,
        r#"{"id":null,"kernel":"python"}"#,
        r#"{"id":42,"kernel":"python"}"#,
        r#"{"id":"","kernel":"python"}"#,
        r#"{"id":" ","kernel":"python"}"#,
        r#"{"id":".","kernel":"python"}"#,
        r#"{"id":"..","kernel":"python"}"#,
        r#"{"id":"id-secret"}"#,
        r#"{"id":"id-secret","kernel":null}"#,
        r#"{"id":"id-secret","kernel":1}"#,
        r#"{"id":"id-secret","kernel":"other"}"#,
        r#"{"id":"id-secret","kernel":"python","id":"id-secret"}"#,
    ] {
        cases.push((json_response(200, body), Error::InvalidResponse));
    }
    for (reply, expected) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = toolbox(&listener);
        let server = tokio::spawn(serve(listener, vec![reply]));
        let error = p
            .run_isolated_interpreter(
                "code-secret",
                "python",
                IsolatedInterpreterOptions {
                    cwd: Some("cwd-secret"),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        safe(&format!(
            "{error:?} {error} {:?}",
            std::error::Error::source(&error)
        ));
        assert_eq!(server.await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn lost_response_and_actual_cancellation_do_not_guess_a_context() {
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = toolbox(&listener);
        let (seen, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            let req = request(&mut socket).await;
            seen.send(()).unwrap();
            timeout(WATCHDOG, released).await.unwrap().unwrap();
            drop(socket);
            assert!(timeout(QUIET, listener.accept()).await.is_err());
            req
        });
        let mut release = Some(release);
        {
            let run = p.run_isolated_interpreter("code-secret", "python", Default::default());
            tokio::pin!(run);
            timeout(WATCHDOG, async {
                tokio::select! { _ = observed => {}, _ = &mut run => panic!("setup unexpectedly completed") }
                if !cancel {
                    release.take().unwrap().send(()).unwrap();
                    let error = run.await.unwrap_err();
                    assert_eq!(error, Error::Transport);
                    safe(&format!("{error:?} {error}"));
                }
            }).await.unwrap();
        }
        if let Some(release) = release {
            release.send(()).unwrap();
        }
        assert_eq!(split(&server.await.unwrap()).1, r#"{"kernel":"python"}"#);
    }
}

#[tokio::test]
async fn real_preparation_scopes_platform_and_toolbox_credentials() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let toolbox_url = format!(
        "http://{}/prefix/endpoint-secret",
        toolbox_listener.local_addr().unwrap()
    );
    let (release, released) = tokio::sync::oneshot::channel();
    let platform_task = tokio::spawn(async move {
        for step in 0..2 {
            let (mut socket, _) = timeout(WATCHDOG, platform.accept()).await.unwrap().unwrap();
            let req = request(&mut socket).await;
            let (head, body) = split(&req);
            assert!(head
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer platform-secret")));
            let value = if step == 0 {
                assert_eq!(
                    head.lines().next().unwrap(),
                    "GET /sandboxes/sandbox HTTP/1.1"
                );
                json!({"id":"sandbox","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url})
            } else {
                assert_eq!(
                    head.lines().next().unwrap(),
                    "POST /sandboxes/sandbox/access-token HTTP/1.1"
                );
                assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                json!({"access_token":"bearer-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
            };
            socket
                .write_all(&json_response(200, &value.to_string()))
                .await
                .unwrap();
        }
        timeout(WATCHDOG, released).await.unwrap().unwrap();
        assert!(timeout(QUIET, platform.accept()).await.is_err());
    });
    let toolbox_task = tokio::spawn(serve(
        toolbox_listener,
        vec![
            json_response(200, r#"{"id":"id-secret","kernel":"unknown"}"#),
            json_response(503, "response-secret"),
            response(204, "", b""),
        ],
    ));
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let prepared = client.prepare_toolbox("sandbox").await.unwrap();
    let result = prepared
        .run_isolated_interpreter("code-secret", "unknown", Default::default())
        .await
        .unwrap();
    assert_eq!(
        result.execution().unwrap_err().error(),
        &Error::HttpStatus { status: 503 }
    );
    assert!(result.cleanup().is_ok());
    release.send(()).unwrap();
    platform_task.await.unwrap();
    let requests = toolbox_task.await.unwrap();
    for req in &requests {
        assert!(!String::from_utf8_lossy(req).contains("platform-secret"));
    }
    let (head, body) = split(&requests[0]);
    assert_eq!(
        head.lines().next().unwrap(),
        "POST /prefix/endpoint-secret/sandbox/sessions HTTP/1.1"
    );
    headers(head, "bearer-secret");
    assert_eq!(body, r#"{"kernel":"unknown"}"#);
    assert_eq!(
        split(&requests[1]).1,
        code_body("code-secret", "unknown", "id-secret", None)
    );
    assert_eq!(
        split(&requests[2]).0.lines().next().unwrap(),
        "DELETE /prefix/endpoint-secret/sandbox/sessions/id-secret HTTP/1.1"
    );
}

#[tokio::test]
async fn valid_option_extremes_reach_setup_and_invalid_extremes_do_not() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = toolbox(&listener);
    let mut invalid = Vec::new();
    let mut options = ExecuteProcessOptions::default();
    options.wait.poll_interval = Duration::from_millis(199);
    invalid.push((options, Error::InvalidWaitOptions));
    let mut options = ExecuteProcessOptions::default();
    options.wait.timeout = Duration::from_secs(86_401);
    invalid.push((options, Error::InvalidWaitOptions));
    let mut options = ExecuteProcessOptions::default();
    options.wait.poll_interval = Duration::from_secs(61);
    invalid.push((options, Error::InvalidWaitOptions));
    let mut options = ExecuteProcessOptions::default();
    options.logs.max_pages = 17;
    invalid.push((options, Error::InvalidLogCollectOptions));
    let mut options = ExecuteProcessOptions::default();
    options.logs.max_frames = 4097;
    invalid.push((options, Error::InvalidLogCollectOptions));
    let mut options = ExecuteProcessOptions::default();
    options.logs.max_decoded_bytes = 1_048_577;
    invalid.push((options, Error::InvalidLogCollectOptions));
    let mut options = ExecuteProcessOptions::default();
    options.logs.timeout = Duration::ZERO;
    invalid.push((options, Error::InvalidLogCollectOptions));
    let options = ExecuteProcessOptions {
        timeout: Duration::from_secs(86_401),
        ..Default::default()
    };
    invalid.push((options, Error::InvalidWaitOptions));
    for (execution, expected) in invalid {
        let err = p
            .run_isolated_interpreter(
                "",
                "python",
                IsolatedInterpreterOptions {
                    execution,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err, expected);
    }
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    let server = tokio::spawn(serve(
        listener,
        vec![json_response(403, ""), json_response(403, "")],
    ));
    let mut min = ExecuteProcessOptions::default();
    // Leave enough overall time for loopback I/O while testing the phase minima.
    min.wait.timeout = Duration::from_millis(1);
    min.wait.poll_interval = Duration::from_millis(200);
    min.logs.page_limit = 1;
    min.logs.max_pages = 1;
    min.logs.max_frames = 1;
    min.logs.max_decoded_bytes = 1;
    min.logs.timeout = Duration::from_millis(1);
    let mut max = ExecuteProcessOptions::default();
    max.wait.timeout = Duration::from_secs(86_400);
    max.wait.poll_interval = Duration::from_secs(60);
    max.logs.page_limit = 256;
    max.logs.max_pages = 16;
    max.logs.max_frames = 4096;
    max.logs.max_decoded_bytes = 1_048_576;
    max.logs.timeout = Duration::from_secs(86_400);
    max.timeout = Duration::from_secs(86_400);
    for execution in [min, max] {
        let err = p
            .run_isolated_interpreter(
                "",
                "python",
                IsolatedInterpreterOptions {
                    execution,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status: 403 });
    }
    assert_eq!(server.await.unwrap().len(), 2);
}

#[tokio::test]
async fn unpolled_future_is_inert_and_listener_detects_a_control_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = toolbox(&listener);
    let future = p.run_isolated_interpreter("code-secret", "python", Default::default());
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    drop(future);
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    let control = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
    drop((control, accepted));
}

#[tokio::test]
async fn independently_prepared_toolboxes_never_cross_endpoints_or_credentials() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let urls = [
        format!("http://{}/first", first.local_addr().unwrap()),
        format!("http://{}/second", second.local_addr().unwrap()),
    ];
    let (done, done_rx) = tokio::sync::oneshot::channel();
    let platform_task = tokio::spawn(async move {
        for (index, name, token) in [(0, "alpha", "token-alpha"), (1, "beta", "token-beta")] {
            for mint in [false, true] {
                let (mut socket, _) = timeout(WATCHDOG, platform.accept()).await.unwrap().unwrap();
                let bytes = request(&mut socket).await;
                let (head, body) = split(&bytes);
                assert!(
                    head.lines()
                        .any(|line| line
                            .eq_ignore_ascii_case("authorization: Bearer platform-secret"))
                );
                assert_eq!(
                    head.lines().next().unwrap(),
                    if mint {
                        format!("POST /sandboxes/{name}/access-token HTTP/1.1")
                    } else {
                        format!("GET /sandboxes/{name} HTTP/1.1")
                    }
                );
                let value = if mint {
                    assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                    json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
                } else {
                    json!({"id":name,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":urls[index]})
                };
                socket
                    .write_all(&json_response(200, &value.to_string()))
                    .await
                    .unwrap();
            }
        }
        timeout(WATCHDOG, done_rx).await.unwrap().unwrap();
        assert!(timeout(QUIET, platform.accept()).await.is_err());
    });
    let first_task = tokio::spawn(serve(
        first,
        vec![
            json_response(200, r#"{"id":"id-alpha","kernel":"python"}"#),
            json_response(503, "{}"),
            response(204, "", b""),
        ],
    ));
    let second_task = tokio::spawn(serve(
        second,
        vec![
            json_response(200, r#"{"id":"id-beta","kernel":"python"}"#),
            json_response(503, "{}"),
            response(204, "", b""),
        ],
    ));
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let alpha = client.prepare_toolbox("alpha").await.unwrap();
    let beta = client.prepare_toolbox("beta").await.unwrap();
    let (a, b) = tokio::join!(
        alpha.run_isolated_interpreter("code-alpha", "python", Default::default()),
        beta.run_isolated_interpreter("code-beta", "python", Default::default()),
    );
    for result in [a.unwrap(), b.unwrap()] {
        assert_eq!(
            result.execution().unwrap_err().error(),
            &Error::HttpStatus { status: 503 }
        );
        assert!(result.cleanup().is_ok());
    }
    done.send(()).unwrap();
    platform_task.await.unwrap();
    for (requests, prefix, name, own, other) in [
        (
            first_task.await.unwrap(),
            "first",
            "alpha",
            "token-alpha",
            "token-beta",
        ),
        (
            second_task.await.unwrap(),
            "second",
            "beta",
            "token-beta",
            "token-alpha",
        ),
    ] {
        assert_eq!(requests.len(), 3);
        for bytes in &requests {
            let (head, _) = split(bytes);
            let lower = head.to_ascii_lowercase();
            assert!(lower
                .lines()
                .any(|line| line == format!("authorization: bearer {own}")));
            assert!(!lower.contains(other));
            assert!(!lower.contains("platform-secret"));
        }
        assert_eq!(
            split(&requests[0]).0.lines().next().unwrap(),
            format!("POST /{prefix}/{name}/sessions HTTP/1.1")
        );
        assert_eq!(
            split(&requests[1]).0.lines().next().unwrap(),
            format!("POST /{prefix}/{name}/processes HTTP/1.1")
        );
        assert_eq!(
            split(&requests[1]).1,
            code_body(
                &format!("code-{name}"),
                "python",
                &format!("id-{name}"),
                None
            )
        );
        assert_eq!(
            split(&requests[2]).0.lines().next().unwrap(),
            format!("DELETE /{prefix}/{name}/sessions/id-{name} HTTP/1.1")
        );
    }
}
