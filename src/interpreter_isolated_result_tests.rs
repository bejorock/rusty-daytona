//! Synthetic loopback only: fixture code and responses are never executed.
use crate::{
    interpreter_isolated::IsolatedInterpreterOptions, Error, ExecuteProcessOptions,
    PreparedToolbox, ProcessExecutionPhase,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, error::Error as _, future::Future, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const ID: &str = " acknowledged-secret /☃%?# ";
const ID_PATH: &str = "%20acknowledged-secret%20%2F%E2%98%83%25%3F%23%20";
const CHILD: &str = "child-secret";
const TOKEN: &str = "bearer-secret";
const CODE: &str = "code-secret never executed";
const CWD: &str = "cwd-secret\n";

fn prepared(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!("http://{}/endpoint-secret", listener.local_addr().unwrap()),
        token: TOKEN.into(),
        expires_at: "synthetic-expiry".into(),
    }
}
fn dto() -> Value {
    json!({"id":CHILD,"kind":"code","cwd":CWD,"stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-01-01T00:00:00Z","truncatedHead":false,"exitCode":7,"reason":"exited"})
}
fn b64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let a = c[0];
        let b = c.get(1).copied().unwrap_or(0);
        let d = c.get(2).copied().unwrap_or(0);
        out.push(T[(a >> 2) as usize] as char);
        out.push(T[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        out.push(if c.len() > 1 {
            T[(((b & 15) << 2) | (d >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[(d & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
fn page() -> Value {
    let frames: Vec<Value> = [
        ("stdout", "stdout-secret"),
        ("stderr", "stderr-secret"),
        ("display", r#"{"text/plain":"display-secret"}"#),
        ("execute_result", r#"{"data":{"text/plain":"result-secret"}}"#),
    ].iter().enumerate().map(|(i, (channel, data))| json!({"cursor":format!("frame-{i}"),"channel":channel,"timestamp":i,"data":b64(data.as_bytes())})).collect();
    json!({"frames":frames,"nextCursor":"","truncatedHead":false,"eof":true})
}
async fn read_request(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, s.read(&mut buf)).await.unwrap().unwrap();
        assert_ne!(n, 0);
        out.extend_from_slice(&buf[..n]);
        if let Some(end) = out.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&out[..end]).unwrap();
            let len = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if out.len() >= end + 4 + len {
                return out;
            }
        }
    }
}
fn split(bytes: &[u8]) -> (&str, &[u8]) {
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        std::str::from_utf8(&bytes[..end]).unwrap(),
        &bytes[end + 4..],
    )
}
fn check(req: &[u8], method: &str, path: &str) {
    let (head, _) = split(req);
    assert!(head.starts_with(&format!("{method} /endpoint-secret{path} HTTP/1.1\r\n")));
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("authorization: bearer bearer-secret\r\n"));
    assert!(lower.contains("accept-encoding: identity\r\n"));
    assert!(!lower.contains("platform-secret"));
}
fn assert_safe(text: &str) {
    for secret in [
        ID,
        "acknowledged-secret",
        CHILD,
        TOKEN,
        CODE,
        "cwd-secret",
        "env-key-secret",
        "env-value-secret",
        "endpoint-secret",
        "response-secret",
        "stdout-secret",
        "stderr-secret",
        "display-secret",
        "result-secret",
    ] {
        assert!(!text.contains(secret), "sensitive sentinel leaked");
    }
}
async fn fixture(
    replies: Vec<(u16, String)>,
) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener);
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for (status, body) in replies {
            let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            requests.push(read_request(&mut socket).await);
            let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            socket.write_all(response.as_bytes()).await.unwrap();
        }
        assert!(
            timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err(),
            "unexpected extra request"
        );
        requests
    });
    (p, server)
}
fn creation() -> (u16, String) {
    (200, json!({"id":ID,"kernel":"python"}).to_string())
}
fn success_replies(cleanup: u16) -> Vec<(u16, String)> {
    vec![
        creation(),
        (200, dto().to_string()),
        (200, dto().to_string()),
        (200, page().to_string()),
        (
            cleanup,
            if cleanup == 200 {
                "{}"
            } else {
                "response-secret"
            }
            .into(),
        ),
    ]
}
fn assert_routes(requests: &[Vec<u8>]) {
    check(&requests[0], "POST", "/sessions");
    check(&requests[1], "POST", "/processes");
    check(&requests[2], "GET", "/processes/child-secret");
    check(
        &requests[3],
        "GET",
        "/processes/child-secret/logs?encoding=base64&limit=128",
    );
    check(&requests[4], "DELETE", &format!("/sessions/{ID_PATH}"));
    assert!(split(&requests[4]).1.is_empty());
}

#[tokio::test]
async fn success_nonzero_structured_output_exact_identity_and_redaction() {
    let (p, server) = fixture(success_replies(200)).await;
    let env = BTreeMap::from([("env-key-secret".into(), "env-value-secret".into())]);
    let options = IsolatedInterpreterOptions {
        cwd: Some(CWD),
        env: Some(&env),
        execution: ExecuteProcessOptions::default(),
    };
    assert_safe(&format!("{options:?}"));
    let outcome = timeout(
        WATCHDOG,
        p.run_isolated_interpreter(CODE, "python", options),
    )
    .await
    .unwrap()
    .unwrap();
    assert_safe(&format!("{outcome:?}"));
    assert!(outcome.cleanup().is_ok());
    let execution = outcome.execution().unwrap();
    assert_eq!(execution.status().completion().unwrap().exit_code, Some(7));
    assert_eq!(execution.expose_stdout(), "stdout-secret");
    assert_eq!(execution.expose_stderr(), "stderr-secret");
    assert_eq!(execution.expose_outputs().len(), 2);
    assert!(!execution.expose_outputs()[0].is_main_result());
    assert!(execution.expose_outputs()[1].is_main_result());
    assert_eq!(
        execution.expose_outputs()[0].expose_data()["text/plain"],
        "display-secret"
    );
    assert_eq!(
        execution.expose_outputs()[1].expose_data()["text/plain"],
        "result-secret"
    );
    assert_eq!(
        execution.raw_logs().pages()[0].frames()[0].data(),
        b"stdout-secret"
    );
    let (execution, cleanup) = outcome.into_parts();
    assert_eq!(
        execution.unwrap().status().completion().unwrap().exit_code,
        Some(7)
    );
    assert!(cleanup.is_ok());
    let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
    assert_routes(&requests);
    let create: Value = serde_json::from_slice(split(&requests[0]).1).unwrap();
    assert_eq!(create, json!({"kernel":"python","cwd":CWD,"env":env}));
    assert!(create.get("id").is_none());
    let code: Value = serde_json::from_slice(split(&requests[1]).1).unwrap();
    assert_eq!(
        code,
        json!({"kind":"code","code":CODE,"language":"python","sessionId":ID,"cwd":CWD,"stdin":"closed","keepLogs":"on_exit_ttl"})
    );
    assert!(code.get("env").is_none());
}

#[tokio::test]
async fn independent_cleanup_failures_preserve_success_and_failure() {
    for (fail_run, cleanup_status) in [(false, 503), (true, 200), (true, 503)] {
        let replies = if fail_run {
            vec![
                creation(),
                (200, dto().to_string()),
                (403, "response-secret".into()),
                (
                    cleanup_status,
                    if cleanup_status == 200 {
                        "{}"
                    } else {
                        "response-secret"
                    }
                    .into(),
                ),
            ]
        } else {
            success_replies(cleanup_status)
        };
        let (p, server) = fixture(replies).await;
        let outcome = timeout(
            WATCHDOG,
            p.run_isolated_interpreter(CODE, "python", Default::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_safe(&format!("{outcome:?}"));
        if fail_run {
            let e = outcome.execution().unwrap_err();
            assert_eq!(e.phase(), ProcessExecutionPhase::Wait);
            assert_eq!(e.error(), &Error::HttpStatus { status: 403 });
            assert_eq!(e.process_id(), Some(CHILD));
            let mut text = format!("{e:?} {e}");
            let mut source = e.source();
            while let Some(s) = source {
                text.push_str(&format!(" {s:?} {s}"));
                source = s.source();
            }
            assert_safe(&text);
        } else {
            assert_eq!(
                outcome.execution().unwrap().expose_stdout(),
                "stdout-secret"
            );
        }
        if cleanup_status == 200 {
            assert!(outcome.cleanup().is_ok());
        } else {
            let e = outcome.cleanup().unwrap_err();
            assert_eq!(*e, Error::HttpStatus { status: 503 });
            assert_safe(&format!("{e:?} {e} {:?}", e.source()));
        }
        let (execution, cleanup) = outcome.into_parts();
        if fail_run {
            assert_eq!(
                execution.unwrap_err().error(),
                &Error::HttpStatus { status: 403 }
            );
        } else {
            assert_eq!(
                execution.unwrap().status().completion().unwrap().exit_code,
                Some(7)
            );
        }
        if cleanup_status == 200 {
            assert!(cleanup.is_ok());
        } else {
            assert_eq!(cleanup.unwrap_err(), Error::HttpStatus { status: 503 });
        }
        let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
        if fail_run {
            check(&requests[0], "POST", "/sessions");
            check(&requests[1], "POST", "/processes");
            check(&requests[2], "GET", "/processes/child-secret");
            check(&requests[3], "DELETE", &format!("/sessions/{ID_PATH}"));
        } else {
            assert_routes(&requests);
        }
    }
}

#[tokio::test]
async fn setup_rejects_untrusted_identity_without_cleanup() {
    for body in [
        json!({"id":ID,"kernel":"other"}),
        json!({"id":"..","kernel":"python"}),
        json!({"kernel":"python"}),
    ] {
        let (p, server) = fixture(vec![(200, body.to_string())]).await;
        let err = timeout(
            WATCHDOG,
            p.run_isolated_interpreter(CODE, "python", Default::default()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err, Error::InvalidResponse);
        assert_safe(&format!("{err:?} {err}"));
        let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
        check(&requests[0], "POST", "/sessions");
    }
}

fn code_len(code: &str, id: &str) -> usize {
    serde_json::to_vec(&json!({"kind":"code","code":code,"language":"python","sessionId":id,"stdin":"closed","keepLogs":"on_exit_ttl"})).unwrap().len()
}
#[tokio::test]
async fn exact_body_boundary_and_post_setup_recap() {
    let base = code_len("", ID);
    let at = "x".repeat(65_536 - base);
    assert_eq!(code_len(&at, ID), 65_536);
    assert!(code_len(&at, "") < 65_536);
    let over = format!("{at}x");
    assert_eq!(code_len(&over, ID), 65_537);
    assert!(code_len(&over, "") <= 65_536);
    for (code, succeeds) in [(&at, true), (&over, false)] {
        let replies = if succeeds {
            success_replies(200)
        } else {
            vec![creation(), (200, "{}".into())]
        };
        let (p, server) = fixture(replies).await;
        let outcome = timeout(
            WATCHDOG,
            p.run_isolated_interpreter(code, "python", Default::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(outcome.cleanup().is_ok());
        if succeeds {
            assert_eq!(
                outcome
                    .execution()
                    .unwrap()
                    .status()
                    .completion()
                    .unwrap()
                    .exit_code,
                Some(7)
            );
        } else {
            let e = outcome.execution().unwrap_err();
            assert_eq!(e.phase(), ProcessExecutionPhase::Preflight);
            assert_eq!(e.error(), &Error::InvalidConfig);
        }
        let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
        check(&requests[0], "POST", "/sessions");
        if succeeds {
            assert_routes(&requests);
            assert_eq!(split(&requests[1]).1.len(), 65_536);
        } else {
            assert_eq!(requests.len(), 2);
            check(&requests[1], "DELETE", &format!("/sessions/{ID_PATH}"));
        }
    }
}

struct HeldRequest {
    bytes: Vec<u8>,
    reply: oneshot::Sender<(u16, String)>,
}
async fn controlled_fixture() -> (
    PreparedToolbox,
    mpsc::UnboundedReceiver<HeldRequest>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener);
    let (tx, rx) = mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let bytes = read_request(&mut socket).await;
                let (reply, response) = oneshot::channel();
                if tx.send(HeldRequest { bytes, reply }).is_err() {
                    return;
                }
                if let Ok((status, body)) = response.await {
                    let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = socket.write_all(wire.as_bytes()).await;
                }
            });
        }
    });
    (p, rx, server)
}
async fn next<F: Future>(
    rx: &mut mpsc::UnboundedReceiver<HeldRequest>,
    mut run: Pin<&mut F>,
) -> HeldRequest {
    timeout(WATCHDOG, async { tokio::select! { r = rx.recv() => r.unwrap(), _ = &mut run => panic!("operation settled before expected request") } }).await.unwrap()
}
fn respond(request: HeldRequest, status: u16, body: &str) {
    request.reply.send((status, body.into())).unwrap();
}

#[tokio::test]
async fn cleanup_has_independent_budget_after_execution_deadline() {
    for cleanup_times_out in [false, true] {
        let (p, mut rx, server) = controlled_fixture().await;
        let options = IsolatedInterpreterOptions {
            execution: ExecuteProcessOptions {
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut run = Box::pin(p.run_isolated_interpreter(CODE, "python", options));
        let setup = next(&mut rx, run.as_mut()).await;
        check(&setup.bytes, "POST", "/sessions");
        respond(setup, 200, &creation().1);
        let start = next(&mut rx, run.as_mut()).await;
        check(&start.bytes, "POST", "/processes");
        respond(start, 200, &dto().to_string());
        let status = next(&mut rx, run.as_mut()).await;
        check(&status.bytes, "GET", "/processes/child-secret");
        respond(status, 200, &dto().to_string());
        let logs = next(&mut rx, run.as_mut()).await;
        check(
            &logs.bytes,
            "GET",
            "/processes/child-secret/logs?encoding=base64&limit=128",
        );
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();
        let delete = next(&mut rx, run.as_mut()).await;
        check(&delete.bytes, "DELETE", &format!("/sessions/{ID_PATH}"));
        if cleanup_times_out {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(6)).await;
            tokio::time::resume();
        } else {
            respond(delete, 200, "{}");
        }
        let outcome = timeout(WATCHDOG, run).await.unwrap().unwrap();
        let err = outcome.execution().unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Logs);
        assert_eq!(err.error(), &Error::ProcessExecutionTimeout);
        assert_eq!(err.process_id(), Some(CHILD));
        if cleanup_times_out {
            assert_eq!(*outcome.cleanup().unwrap_err(), Error::Timeout);
        } else {
            assert!(outcome.cleanup().is_ok());
        }
        drop(logs);
        assert!(timeout(Duration::from_millis(150), rx.recv())
            .await
            .is_err());
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }
}
