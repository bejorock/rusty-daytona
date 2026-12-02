use super::*;
use serde_json::{json, Value};
use std::{future::Future, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const KEY: &str = "synthetic-limits-key";
const DEADLINE: Duration = Duration::from_secs(10);

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, base)
}
fn client(base: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base.into()),
        },
        DEADLINE,
        100_000,
    )
    .unwrap()
}
fn context(id: &str) -> Value {
    json!({"id":"key-id", "name":"key-name", "project_id":"project-id",
        "project_permissions":[], "created_at":"2024-01-01T00:00:00Z",
        "sync_to_v0":false, "context":{"org_id":id,"org_name":"org-name",
        "project_name":"project-name"}})
}
fn limits(usage: i64) -> Value {
    let item = json!({"limit":null,"usage":usage});
    json!({"sandboxes":{"concurrent":item,"total":item},
        "image_builds":{"concurrent":item},
        "storage":{"volumes":item,"images":item,"snapshots":item},
        "secrets_per_project":item,"api_keys_per_project":item,
        "api_keys_per_organization":item,
        "sandbox_timeout":{"max_seconds":60,"ceiling_seconds":120}})
}
fn populated_limits() -> Value {
    json!({"sandboxes":{"concurrent":{"limit":null,"usage":11},"total":{"limit":0,"usage":12}},
        "image_builds":{"concurrent":{"limit":-3,"usage":13}},
        "storage":{"volumes":{"limit":-4,"usage":14},"images":{"limit":-5,"usage":15},"snapshots":{"limit":-6,"usage":16}},
        "secrets_per_project":{"limit":-7,"usage":17},"api_keys_per_project":{"limit":-8,"usage":18},
        "api_keys_per_organization":{"limit":-9,"usage":19},
        "sandbox_timeout":{"max_seconds":60,"ceiling_seconds":120},
        "mac_reservations":{"limit":-10,"usage":20},
        "sandbox_resources":{"max_cores":-2.5,"max_memory_mib":-21},
        "members":{"limit":null,"usage":23,"pending_invitations":-24}})
}

fn assert_populated_projection(actual: &OrganizationLimits, expected: &OrganizationLimits) {
    fn usages(v: &OrganizationLimits) -> [(Option<i64>, i64); 10] {
        let fields = [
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
        ];
        fields.map(|item| (item.limit(), item.usage()))
    }
    assert_eq!(usages(actual), usages(expected));
    assert_eq!(
        usages(actual),
        [
            (None, 11),
            (Some(0), 12),
            (Some(-3), 13),
            (Some(-4), 14),
            (Some(-5), 15),
            (Some(-6), 16),
            (Some(-7), 17),
            (Some(-8), 18),
            (Some(-9), 19),
            (Some(-10), 20)
        ]
    );
    let resources = actual.sandbox_resources().unwrap();
    let expected_resources = expected.sandbox_resources().unwrap();
    assert_eq!(
        (resources.max_cores(), resources.max_memory_mib()),
        (
            expected_resources.max_cores(),
            expected_resources.max_memory_mib()
        )
    );
    assert_eq!(
        (resources.max_cores(), resources.max_memory_mib()),
        (-2.5, -21)
    );
    let members = actual.members().unwrap();
    let expected_members = expected.members().unwrap();
    assert_eq!(
        (
            members.limit(),
            members.usage(),
            members.pending_invitations()
        ),
        (
            expected_members.limit(),
            expected_members.usage(),
            expected_members.pending_invitations()
        )
    );
    assert_eq!(
        (
            members.limit(),
            members.usage(),
            members.pending_invitations()
        ),
        (None, 23, -24)
    );
}

async fn accept(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = timeout(DEADLINE, listener.accept()).await.unwrap().unwrap();
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(DEADLINE, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    (stream, String::from_utf8(bytes).unwrap())
}
fn check_request(request: &str, path: &str, key: &str) {
    let (head, body) = request.split_once("\r\n\r\n").unwrap();
    assert_eq!(body, "");
    let mut lines = head.lines();
    assert_eq!(lines.next().unwrap(), format!("GET {path} HTTP/1.1"));
    let headers = lines
        .map(|line| line.to_ascii_lowercase())
        .collect::<Vec<_>>();
    for expected in [
        format!("authorization: bearer {key}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(
            headers.contains(&expected.to_ascii_lowercase()),
            "missing {expected}"
        );
    }
}
async fn reply(stream: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
}
async fn json_reply(stream: &mut TcpStream, value: Value) {
    reply(
        stream,
        200,
        "Content-Type: application/json\r\n",
        value.to_string().as_bytes(),
    )
    .await;
}
async fn no_more(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(150), listener.accept())
        .await
        .is_err());
}
fn usage(result: OrganizationLimits) -> i64 {
    result.sandboxes().concurrent().usage()
}

// The callback runs only after polling the actual SDK future to Pending. With
// the first context request already held, a later default caller is waiting on
// the real OnceCell, not a manufactured stand-in future.
async fn observed<F: Future>(future: F, notified: oneshot::Sender<()>) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut notified = Some(notified);
    std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
        Poll::Pending => {
            if let Some(tx) = notified.take() {
                let _ = tx.send(());
            }
            Poll::Pending
        }
        Poll::Ready(value) => Poll::Ready(value),
    })
    .await
}

#[tokio::test]
async fn explicit_bypass_validation_and_projection() {
    let (l, base) = listener().await;
    let c = client(&base);
    for id in ["", " \t\u{1c}", ".", ".."] {
        assert_eq!(
            c.get_limits(Some(id)).await.unwrap_err(),
            Error::InvalidConfig
        );
    }
    no_more(&l).await;
    for (id, path, n) in [
        ("org/2", "/prefix/orgs/org%2F2/limits", 3),
        (" x/é ", "/prefix/orgs/%20x%2F%C3%A9%20/limits", 4),
    ] {
        let c2 = c.clone();
        let id = id.to_owned();
        let task = tokio::spawn(async move { c2.get_limits(Some(&id)).await });
        let (mut s, req) = accept(&l).await;
        check_request(&req, path, KEY);
        json_reply(&mut s, limits(n)).await;
        assert_eq!(usage(task.await.unwrap().unwrap()), n);
    }
    let c2 = c.clone();
    let task = tokio::spawn(async move { c2.get_organization_limits("direct").await });
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/direct/limits", KEY);
    json_reply(&mut s, populated_limits()).await;
    let expected = task.await.unwrap().unwrap();
    let c2 = c.clone();
    let task = tokio::spawn(async move { c2.get_limits(Some("direct")).await });
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/direct/limits", KEY);
    json_reply(&mut s, populated_limits()).await;
    let explicit = task.await.unwrap().unwrap();
    assert_populated_projection(&explicit, &expected);

    let c2 = c.clone();
    let task = tokio::spawn(async move { c2.get_limits(None).await });
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/api-keys/current", KEY);
    json_reply(&mut s, context("direct")).await;
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/direct/limits", KEY);
    json_reply(&mut s, populated_limits()).await;
    let default = task.await.unwrap().unwrap();
    assert_populated_projection(&default, &expected);
    no_more(&l).await;
}

#[tokio::test]
async fn concurrent_defaults_waiter_cancel_and_explicit_bypass() {
    let (l, base) = listener().await;
    let c = client(&base);
    let init = {
        let c = c.clone();
        tokio::spawn(async move { c.get_limits(None).await })
    };
    let (mut initial, req) = accept(&l).await;
    check_request(&req, "/prefix/api-keys/current", KEY);
    let mut waiters = Vec::new();
    for _ in 0..3 {
        let (tx, rx) = oneshot::channel();
        let c = c.clone();
        let task = tokio::spawn(async move { observed(c.get_limits(None), tx).await });
        timeout(DEADLINE, rx).await.unwrap().unwrap();
        waiters.push(task);
    }
    let canceled = waiters.pop().unwrap();
    canceled.abort();
    assert!(canceled.await.unwrap_err().is_cancelled());
    let explicit = {
        let c = c.clone();
        tokio::spawn(async move { c.get_limits(Some("override")).await })
    };
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/override/limits", KEY);
    json_reply(&mut s, limits(99)).await;
    assert_eq!(usage(explicit.await.unwrap().unwrap()), 99);
    json_reply(&mut initial, context("org/2")).await;
    let mut tasks = vec![init];
    tasks.extend(waiters);
    for n in 10..13 {
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/orgs/org%2F2/limits", KEY);
        json_reply(&mut s, limits(n)).await;
    }
    let mut results = Vec::new();
    for task in tasks {
        results.push(usage(
            timeout(DEADLINE, task).await.unwrap().unwrap().unwrap(),
        ));
    }
    results.sort();
    assert_eq!(results, [10, 11, 12]);
    no_more(&l).await;
}

#[tokio::test]
async fn cancel_initializer_allows_waiter_to_initialize() {
    let (l, base) = listener().await;
    let c = client(&base);
    let init = {
        let c = c.clone();
        tokio::spawn(async move { c.get_limits(None).await })
    };
    let (mut initial, req) = accept(&l).await;
    check_request(&req, "/prefix/api-keys/current", KEY);
    let (tx, rx) = oneshot::channel();
    let waiter = {
        let c = c.clone();
        tokio::spawn(async move { observed(c.get_limits(None), tx).await })
    };
    timeout(DEADLINE, rx).await.unwrap().unwrap();
    init.abort();
    assert!(init.await.unwrap_err().is_cancelled());
    let mut byte = [0];
    let closed = timeout(DEADLINE, initial.read(&mut byte)).await.unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));
    let (mut second, req) = accept(&l).await;
    check_request(&req, "/prefix/api-keys/current", KEY);
    json_reply(&mut second, context("retry")).await;
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/retry/limits", KEY);
    json_reply(&mut s, limits(7)).await;
    assert_eq!(usage(waiter.await.unwrap().unwrap()), 7);
    no_more(&l).await;
}

#[tokio::test]
async fn failures_do_not_poison_and_limits_failure_does_not_clear_cache() {
    for invalid in ["", " \t", ".", ".."] {
        let (l, base) = listener().await;
        let c = client(&base);
        let first = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/api-keys/current", KEY);
        json_reply(&mut s, context(invalid)).await;
        let error = first.await.unwrap().unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        assert_redacted(&format!("{error} {error:?} {c:?}"), &base);
        no_more(&l).await;
        let second = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/api-keys/current", KEY);
        json_reply(&mut s, context("valid")).await;
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/orgs/valid/limits", KEY);
        reply(&mut s, 403, "", b"secret error body").await;
        assert_eq!(
            second.await.unwrap().unwrap_err(),
            Error::HttpStatus { status: 403 }
        );
        let third = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/orgs/valid/limits", KEY);
        json_reply(&mut s, limits(42)).await;
        assert_eq!(usage(third.await.unwrap().unwrap()), 42);
        no_more(&l).await;
    }
}

#[tokio::test]
async fn cancel_after_commit_preserves_id() {
    let (l, base) = listener().await;
    let c = client(&base);
    let first = {
        let c = c.clone();
        tokio::spawn(async move { c.get_limits(None).await })
    };
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/api-keys/current", KEY);
    json_reply(&mut s, context("committed")).await;
    let (mut pending, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/committed/limits", KEY);
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let mut byte = [0];
    assert!(matches!(
        timeout(DEADLINE, pending.read(&mut byte)).await.unwrap(),
        Ok(0) | Err(_)
    ));
    for n in [12, 13] {
        let task = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/orgs/committed/limits", KEY);
        json_reply(&mut s, limits(n)).await;
        assert_eq!(usage(task.await.unwrap().unwrap()), n);
    }
    no_more(&l).await;
}

#[tokio::test]
async fn standalone_reads_do_not_seed_or_change_cache_and_clients_are_independent() {
    let (l, base) = listener().await;
    let c = client(&base);
    for (standalone, org) in [
        (true, "standalone-before"),
        (false, "cached"),
        (true, "standalone-after"),
        (false, "cached"),
    ] {
        if standalone {
            let task = {
                let c = c.clone();
                tokio::spawn(async move { c.current_api_key().await })
            };
            let (mut s, req) = accept(&l).await;
            check_request(&req, "/prefix/api-keys/current", KEY);
            json_reply(&mut s, context(org)).await;
            let result = task.await.unwrap().unwrap();
            assert_eq!(result.context().expose_org_id(), org);
            assert_redacted(&format!("{result:?}"), &base);
        } else {
            let task = {
                let c = c.clone();
                tokio::spawn(async move { c.get_limits(None).await })
            };
            if org == "cached" && c.key_organization_id.get().is_none() {
                let (mut s, req) = accept(&l).await;
                check_request(&req, "/prefix/api-keys/current", KEY);
                json_reply(&mut s, context(org)).await;
            }
            let (mut s, req) = accept(&l).await;
            check_request(&req, "/prefix/orgs/cached/limits", KEY);
            json_reply(&mut s, limits(20)).await;
            assert_eq!(usage(task.await.unwrap().unwrap()), 20);
        }
    }
    let independent = client(&base);
    let task = tokio::spawn(async move { independent.get_limits(None).await });
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/api-keys/current", KEY);
    json_reply(&mut s, context("independent")).await;
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/independent/limits", KEY);
    json_reply(&mut s, limits(21)).await;
    assert_eq!(usage(task.await.unwrap().unwrap()), 21);
    no_more(&l).await;
}

#[tokio::test]
async fn context_status_or_decode_failure_retries_on_next_invocation() {
    for (status, body, expected) in [
        (
            403,
            b"not json".as_slice(),
            Error::HttpStatus { status: 403 },
        ),
        (200, b"not json".as_slice(), Error::InvalidResponse),
    ] {
        let (l, base) = listener().await;
        let c = client(&base);
        let first = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/api-keys/current", KEY);
        reply(&mut s, status, "Content-Type: application/json\r\n", body).await;
        assert_eq!(first.await.unwrap().unwrap_err(), expected);
        no_more(&l).await;
        let second = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/api-keys/current", KEY);
        json_reply(&mut s, context("good")).await;
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/orgs/good/limits", KEY);
        json_reply(&mut s, limits(9)).await;
        assert_eq!(usage(second.await.unwrap().unwrap()), 9);
        no_more(&l).await;
    }
}

#[tokio::test]
async fn inherited_limits_validation_and_redaction() {
    let mut missing_timeout = limits(1);
    missing_timeout
        .as_object_mut()
        .unwrap()
        .remove("sandbox_timeout");
    let mut malformed_timeout = limits(1);
    malformed_timeout["sandbox_timeout"]["max_seconds"] = json!("secret-body");
    let mut missing_limit = limits(1);
    missing_limit["secrets_per_project"]
        .as_object_mut()
        .unwrap()
        .remove("limit");
    for value in [missing_timeout, malformed_timeout, missing_limit] {
        let (l, base) = listener().await;
        let c = client(&base);
        let task = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(Some("org-secret")).await })
        };
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/orgs/org-secret/limits", KEY);
        json_reply(&mut s, value).await;
        let error = task.await.unwrap().unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        for text in [format!("{error}"), format!("{error:?}"), format!("{c:?}")] {
            for secret in [KEY, base.as_str(), "org-secret", "secret-body"] {
                assert!(!text.contains(secret));
            }
        }
        no_more(&l).await;
    }
}

#[tokio::test]
async fn independent_phase_timeouts_leave_expected_cache_state() {
    for timeout_context in [true, false] {
        let (l, base) = listener().await;
        let c = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some(KEY.into()),
                api_url: Some(base.clone()),
            },
            Duration::from_secs(1),
            100_000,
        )
        .unwrap();
        let first = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/api-keys/current", KEY);
        if !timeout_context {
            json_reply(&mut s, context("timeout-org")).await;
            let (next, req) = accept(&l).await;
            check_request(&req, "/prefix/orgs/timeout-org/limits", KEY);
            s = next;
        }
        let error = timeout(DEADLINE, first)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::Timeout);
        assert_redacted(&format!("{error} {error:?} {c:?}"), &base);
        let mut byte = [0];
        assert!(matches!(
            timeout(DEADLINE, s.read(&mut byte)).await.unwrap(),
            Ok(0) | Err(_)
        ));
        no_more(&l).await;
        let retry = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        if timeout_context {
            let (mut s, req) = accept(&l).await;
            check_request(&req, "/prefix/api-keys/current", KEY);
            json_reply(&mut s, context("timeout-org")).await;
        }
        let (mut s, req) = accept(&l).await;
        check_request(&req, "/prefix/orgs/timeout-org/limits", KEY);
        json_reply(&mut s, limits(19)).await;
        assert_eq!(usage(retry.await.unwrap().unwrap()), 19);
        no_more(&l).await;
    }
}

fn assert_redacted(text: &str, base: &str) {
    for secret in [
        KEY,
        base,
        "org-secret",
        "body-secret",
        "key-name",
        "project-name",
        "987654321",
    ] {
        assert!(!text.contains(secret), "sensitive value in diagnostic");
    }
}

#[tokio::test]
async fn explicit_errors_match_helper_and_do_not_seed_default() {
    let (l, base) = listener().await;
    let c = client(&base);
    for (status, body, expected) in [
        (
            403,
            b"body-secret".as_slice(),
            Error::HttpStatus { status: 403 },
        ),
        (200, b"body-secret".as_slice(), Error::InvalidResponse),
    ] {
        for direct in [true, false] {
            let c = c.clone();
            let task = tokio::spawn(async move {
                if direct {
                    c.get_organization_limits("org-secret").await
                } else {
                    c.get_limits(Some("org-secret")).await
                }
            });
            let (mut s, req) = accept(&l).await;
            check_request(&req, "/prefix/orgs/org-secret/limits", KEY);
            reply(&mut s, status, "Content-Type: application/json\r\n", body).await;
            let error = task.await.unwrap().unwrap_err();
            assert_eq!(error, expected);
            assert_redacted(&format!("{error} {error:?}"), &base);
        }
    }
    let task = {
        let c = c.clone();
        tokio::spawn(async move { c.get_limits(Some("before")).await })
    };
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/before/limits", KEY);
    json_reply(&mut s, limits(31)).await;
    assert_eq!(usage(task.await.unwrap().unwrap()), 31);
    let task = {
        let c = c.clone();
        tokio::spawn(async move { c.get_limits(None).await })
    };
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/api-keys/current", KEY);
    json_reply(&mut s, context("actual")).await;
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/actual/limits", KEY);
    json_reply(&mut s, limits(987654321)).await;
    let result = task.await.unwrap().unwrap();
    assert_eq!(usage_for_ref(&result), 987654321);
    assert_redacted(&format!("{result:?} {c:?}"), &base);
    let task = {
        let c = c.clone();
        tokio::spawn(async move { c.get_limits(Some("after")).await })
    };
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/after/limits", KEY);
    json_reply(&mut s, limits(32)).await;
    assert_eq!(usage(task.await.unwrap().unwrap()), 32);
    let task = {
        let c = c.clone();
        tokio::spawn(async move { c.get_limits(None).await })
    };
    let (mut s, req) = accept(&l).await;
    check_request(&req, "/prefix/orgs/actual/limits", KEY);
    json_reply(&mut s, limits(33)).await;
    assert_eq!(usage(task.await.unwrap().unwrap()), 33);
    no_more(&l).await;
}

fn usage_for_ref(result: &OrganizationLimits) -> i64 {
    result.sandboxes().concurrent().usage()
}

#[tokio::test]
async fn distinct_clients_keep_key_base_and_cached_ids_isolated() {
    const KEY2: &str = "synthetic-second-key";
    let (a, base_a) = listener().await;
    let (b, base_b) = listener().await;
    let ca = client(&base_a);
    let cb = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY2.into()),
            api_url: Some(base_b),
        },
        DEADLINE,
        100_000,
    )
    .unwrap();
    for (c, l, key, id, n) in [(&ca, &a, KEY, "alpha", 1), (&cb, &b, KEY2, "beta", 2)] {
        let task = {
            let c = c.clone();
            tokio::spawn(async move { c.get_limits(None).await })
        };
        let (mut s, req) = accept(l).await;
        check_request(&req, "/prefix/api-keys/current", key);
        json_reply(&mut s, context(id)).await;
        let (mut s, req) = accept(l).await;
        check_request(&req, &format!("/prefix/orgs/{id}/limits"), key);
        json_reply(&mut s, limits(n)).await;
        assert_eq!(usage(task.await.unwrap().unwrap()), n);
    }
    let task = {
        let c = ca.clone();
        tokio::spawn(async move { c.get_limits(None).await })
    };
    let (mut s, req) = accept(&a).await;
    check_request(&req, "/prefix/orgs/alpha/limits", KEY);
    json_reply(&mut s, limits(3)).await;
    assert_eq!(usage(task.await.unwrap().unwrap()), 3);
    no_more(&a).await;
    no_more(&b).await;
}

// Exercise the shared transport via the public composition, once at each phase.
// The small injected cap allows a real, streamed over-cap body without large allocations.
#[tokio::test]
async fn phase_transport_contract_and_retry_cache() {
    for context_phase in [true, false] {
        for case in [
            "status",
            "redirect",
            "json",
            "media",
            "encoding",
            "cap",
            "transport",
        ] {
            let (l, base) = listener().await;
            let (redirect, redirect_base) = listener().await;
            let c = DaytonaClient::build(
                DaytonaConfig {
                    api_key: Some(KEY.into()),
                    api_url: Some(base.clone()),
                },
                DEADLINE,
                512,
            )
            .unwrap();
            let task = {
                let c = c.clone();
                tokio::spawn(async move { c.get_limits(None).await })
            };
            let (mut s, req) = accept(&l).await;
            check_request(&req, "/prefix/api-keys/current", KEY);
            if !context_phase {
                json_reply(&mut s, context("org-secret")).await;
                let (next, req) = accept(&l).await;
                check_request(&req, "/prefix/orgs/org-secret/limits", KEY);
                s = next;
            }
            let expected = match case {
                "status" | "redirect" => {
                    let status = if case == "status" { 403 } else { 302 };
                    // A declared but unsent body proves status-first handling rather than body decoding.
                    let head = format!("HTTP/1.1 {status} Test\r\nLocation: {redirect_base}/body-secret\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 10000\r\n\r\n");
                    s.write_all(head.as_bytes()).await.unwrap();
                    Error::HttpStatus { status }
                }
                "json" => {
                    reply(
                        &mut s,
                        200,
                        "Content-Type: application/json\r\n",
                        b"body-secret",
                    )
                    .await;
                    Error::InvalidResponse
                }
                "media" => {
                    reply(&mut s, 200, "Content-Type: text/plain\r\n", b"body-secret").await;
                    Error::InvalidResponse
                }
                "encoding" => {
                    reply(
                        &mut s,
                        200,
                        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                        b"body-secret",
                    )
                    .await;
                    Error::InvalidResponse
                }
                "cap" => {
                    reply(
                        &mut s,
                        200,
                        "Content-Type: application/json\r\n",
                        &vec![b'x'; 513],
                    )
                    .await;
                    Error::ResponseTooLarge
                }
                "transport" => {
                    drop(s); // Controlled truncated response after request, not a connection-refused race.
                             // Keep a binding for the common path without another network operation.
                    let error = timeout(DEADLINE, task).await.unwrap().unwrap().unwrap_err();
                    assert_eq!(error, Error::Transport);
                    assert_redacted(&format!("{error} {error:?} {c:?}"), &base);
                    no_more(&l).await;
                    no_more(&redirect).await;
                    let retry = {
                        let c = c.clone();
                        tokio::spawn(async move { c.get_limits(None).await })
                    };
                    if context_phase {
                        let (mut s, req) = accept(&l).await;
                        check_request(&req, "/prefix/api-keys/current", KEY);
                        json_reply(&mut s, context("org-secret")).await;
                    }
                    let (mut s, req) = accept(&l).await;
                    check_request(&req, "/prefix/orgs/org-secret/limits", KEY);
                    json_reply(&mut s, limits(17)).await;
                    assert_eq!(usage(retry.await.unwrap().unwrap()), 17);
                    no_more(&l).await;
                    continue;
                }
                _ => unreachable!(),
            };
            let error = timeout(STATUS_DEADLINE, task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(error, expected);
            assert_redacted(&format!("{error} {error:?} {c:?}"), &base);
            no_more(&l).await;
            no_more(&redirect).await;
            let retry = {
                let c = c.clone();
                tokio::spawn(async move { c.get_limits(None).await })
            };
            if context_phase {
                let (mut s, req) = accept(&l).await;
                check_request(&req, "/prefix/api-keys/current", KEY);
                json_reply(&mut s, context("org-secret")).await;
            }
            let (mut s, req) = accept(&l).await;
            check_request(&req, "/prefix/orgs/org-secret/limits", KEY);
            json_reply(&mut s, limits(17)).await;
            assert_eq!(usage(retry.await.unwrap().unwrap()), 17);
            no_more(&l).await;
        }
    }
}
const STATUS_DEADLINE: Duration = Duration::from_secs(5);
