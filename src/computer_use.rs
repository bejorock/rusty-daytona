use crate::{DaytonaClient, Error, PreparedGrant, PreparedToolbox};
use std::fmt;

/// Desktop grant material, not a connection or a read-only permission boundary.
///
/// The platform and returned endpoint must be trusted: endpoint validation is not
/// SSRF protection, and HTTP is suitable only for trusted local/private networks.
/// The bearer may have server-defined authority and must never be logged. Live
/// grant sufficiency is unverified.
pub struct PreparedComputerUse {
    pub(crate) toolbox: PreparedToolbox,
}

impl fmt::Debug for PreparedComputerUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedComputerUse")
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl PreparedComputerUse {
    /// Sensitive endpoint base; disclose only to a trusted recipient.
    pub fn endpoint(&self) -> &str {
        self.toolbox.endpoint()
    }

    /// Sensitive bearer credential; do not log it.
    pub fn expose_access_token(&self) -> &str {
        self.toolbox.expose_access_token()
    }

    /// Server-supplied expiry, not a guarantee that the token remains valid.
    pub fn expires_at(&self) -> &str {
        self.toolbox.expires_at()
    }
}

impl DaytonaClient {
    /// Discover and mint a fixed desktop grant without contacting the toolbox.
    ///
    /// No retry, refresh, fallback, revocation or cleanup is performed. Failure
    /// or cancellation can occur after a token has been issued. The returned
    /// wrapper is not permission containment or a read-only-token guarantee.
    pub async fn prepare_computer_use(
        &self,
        sandbox_id: &str,
    ) -> Result<PreparedComputerUse, Error> {
        let toolbox = self
            .prepare_grant(sandbox_id, PreparedGrant::Desktop)
            .await?;
        Ok(PreparedComputerUse { toolbox })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DaytonaConfig;
    use serde_json::{json, Value};
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    const KEY: &str = "platform-key-sentinel";
    const TOKEN: &str = "bearer-token-sentinel";
    const ID: &str = "id-sentinel";
    const EXPIRY: &str = "2030-02-28T12:34:56+01:00";

    fn client(url: &str) -> DaytonaClient {
        DaytonaClient::new(DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url.into()),
        })
        .unwrap()
    }
    fn detail(id: &str, endpoint: Value) -> Value {
        json!({"id":id,"name":"name","status":"future","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
    }
    fn grant() -> Value {
        json!({"access_token":TOKEN,"token_type":"Bearer","expires_at":EXPIRY,"operations":["desktop"],"ports":[],"extra":"body-sentinel"})
    }
    fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut result = format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
            body.len()
        )
        .into_bytes();
        result.extend_from_slice(body);
        result
    }
    fn json_reply(value: &Value) -> Vec<u8> {
        reply(
            200,
            "Content-Type: application/json\r\n",
            value.to_string().as_bytes(),
        )
    }
    async fn listen() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        (l, url)
    }
    async fn request(s: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = timeout(Duration::from_secs(2), s.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(n, 0);
            data.extend_from_slice(&buf[..n]);
            assert!(data.len() < 65536);
            if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = std::str::from_utf8(&data[..i]).unwrap();
                let len = header
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if data.len() >= i + 4 + len {
                    return data;
                }
            }
        }
    }
    async fn quiet(l: &TcpListener) {
        assert!(timeout(Duration::from_millis(35), l.accept())
            .await
            .is_err());
    }
    async fn scripted(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
        let (l, url) = listen().await;
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in replies {
                let (mut s, _) = timeout(Duration::from_secs(2), l.accept())
                    .await
                    .unwrap()
                    .unwrap();
                requests.push(request(&mut s).await);
                s.write_all(&response).await.unwrap();
            }
            quiet(&l).await;
            requests
        });
        (url, task)
    }
    fn redacted(e: &Error) {
        for output in [e.to_string(), format!("{e:?}")] {
            for secret in [KEY, TOKEN, ID, EXPIRY, "url-sentinel", "body-sentinel"] {
                assert!(!output.contains(secret));
            }
        }
    }
    async fn bad_grant(response: Vec<u8>) -> Error {
        let (toolbox, toolbox_url) = listen().await;
        let (url, task) = scripted(vec![
            json_reply(&detail(ID, json!(format!("{toolbox_url}/url-sentinel")))),
            response,
        ])
        .await;
        let error = client(&url).prepare_computer_use(ID).await.unwrap_err();
        redacted(&error);
        task.await.unwrap();
        quiet(&toolbox).await;
        error
    }

    #[tokio::test]
    async fn exact_wire_accessors_and_no_toolbox_io() {
        let (toolbox, target) = listen().await;
        let id = "id-sentinel /%?#雪";
        let (url, task) = scripted(vec![
            json_reply(&detail(
                id,
                json!(format!("{target}/url-sentinel/{{sandboxId}}/tail")),
            )),
            json_reply(&grant()),
        ])
        .await;
        let p = client(&format!("{url}/prefix"))
            .prepare_computer_use(id)
            .await
            .unwrap();
        assert_eq!(
            p.endpoint(),
            format!("{target}/url-sentinel/id-sentinel%20%2F%25%3F%23%E9%9B%AA/tail")
        );
        assert_eq!(p.expose_access_token(), TOKEN);
        assert_eq!(p.expires_at(), EXPIRY);
        let debug = format!("{p:?}");
        for secret in [KEY, TOKEN, id, EXPIRY, "url-sentinel", target.as_str()] {
            assert!(!debug.contains(secret));
        }
        let requests = task.await.unwrap();
        let get = std::str::from_utf8(&requests[0]).unwrap();
        let post = std::str::from_utf8(&requests[1]).unwrap();
        let path = "/prefix/sandboxes/id-sentinel%20%2F%25%3F%23%E9%9B%AA";
        assert!(get.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        assert!(post.starts_with(&format!("POST {path}/access-token HTTP/1.1\r\n")));
        for request in [get, post] {
            let lower = request.to_ascii_lowercase();
            for header in [
                format!("authorization: bearer {KEY}"),
                "accept: application/json".into(),
                "accept-encoding: identity".into(),
                "x-daytona-source: sdk-rust".into(),
                format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
                format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
            ] {
                assert!(lower.lines().any(|line| line == header));
            }
        }
        assert!(post
            .to_ascii_lowercase()
            .lines()
            .any(|line| line == "content-type: application/json"));
        assert_eq!(
            post.split_once("\r\n\r\n").unwrap().1,
            r#"{"operations":["desktop"],"ports":[]}"#
        );
        quiet(&toolbox).await;
    }

    #[tokio::test]
    async fn preflight_and_discovery_fail_before_mint() {
        let (l, url) = listen().await;
        let c = client(&url);
        for id in ["", " \t", ".", ".."] {
            let e = c.prepare_computer_use(id).await.unwrap_err();
            assert_eq!(e, Error::InvalidSandboxId);
            redacted(&e);
        }
        quiet(&l).await;
        let mut missing = detail(ID, json!("http://localhost"));
        missing.as_object_mut().unwrap().remove("toolbox_proxy_url");
        let mut cases = vec![
            missing,
            detail(" id-sentinel", json!("http://localhost")),
            json!({"id":ID}),
        ];
        for endpoint in [
            Value::Null,
            json!(3),
            json!(""),
            json!("http://user@localhost/x"),
            json!("http://localhost/x?query"),
            json!("http://localhost/x#frag"),
            json!("http://localhost/a/../b"),
            json!("http://localhost/%2e"),
            json!("http://localhost/x{sandbox_id}"),
            json!("http://localhost/{unknown}"),
        ] {
            cases.push(detail(ID, endpoint));
        }
        for body in cases {
            let (url, task) = scripted(vec![json_reply(&body)]).await;
            let e = client(&url).prepare_computer_use(ID).await.unwrap_err();
            assert_eq!(e, Error::InvalidResponse);
            redacted(&e);
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn grant_fields_and_metadata_are_strict() {
        for field in [
            "access_token",
            "token_type",
            "expires_at",
            "operations",
            "ports",
        ] {
            for value in [None, Some(Value::Null), Some(json!(42))] {
                let mut g = grant();
                if let Some(value) = value {
                    g[field] = value;
                } else {
                    g.as_object_mut().unwrap().remove(field);
                }
                assert_eq!(
                    bad_grant(json_reply(&g)).await,
                    Error::InvalidResponse,
                    "{field}"
                );
            }
        }
        for (field, values) in [
            (
                "access_token",
                vec![
                    json!(""),
                    json!(" bad"),
                    json!("bad "),
                    json!("bad\n"),
                    json!("é"),
                ],
            ),
            ("token_type", vec![json!("bearer"), json!("")]),
            ("expires_at", vec![json!(""), json!("2030-02-30T12:00:00Z")]),
            (
                "operations",
                vec![
                    json!([]),
                    json!(["desktop", "toolbox:exec"]),
                    json!(["toolbox:exec", "desktop"]),
                    json!(["desktop", "desktop"]),
                    json!(["toolbox:exec"]),
                ],
            ),
            ("ports", vec![json!([80])]),
        ] {
            for value in values {
                let mut g = grant();
                g[field] = value;
                assert_eq!(
                    bad_grant(json_reply(&g)).await,
                    Error::InvalidResponse,
                    "{field}"
                );
            }
        }
        for body in [
            b"not json body-sentinel".as_slice(),
            b"{\"access_token\":\"x\",\"access_token\":\"y\"}".as_slice(),
        ] {
            assert_eq!(
                bad_grant(reply(200, "Content-Type: application/json\r\n", body)).await,
                Error::InvalidResponse
            );
        }
        for headers in [
            "Content-Type: text/plain\r\n",
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        ] {
            assert_eq!(
                bad_grant(reply(200, headers, grant().to_string().as_bytes())).await,
                Error::InvalidResponse
            );
        }
        assert_eq!(
            bad_grant(reply(
                200,
                "Content-Type: text/plain\r\n",
                &vec![b'x'; 65537]
            ))
            .await,
            Error::ResponseTooLarge
        );
    }

    #[tokio::test]
    async fn status_errors_do_not_retry_or_follow_redirects() {
        let (target, target_url) = listen().await;
        for status in [301, 403, 404, 503] {
            let headers =
                format!("Location: {target_url}/body-sentinel\r\nContent-Type: text/plain\r\n");
            assert_eq!(
                bad_grant(reply(status, &headers, b"body-sentinel")).await,
                Error::HttpStatus { status }
            );
            let (url, task) = scripted(vec![reply(status, &headers, b"body-sentinel")]).await;
            let e = client(&url).prepare_computer_use(ID).await.unwrap_err();
            assert_eq!(e, Error::HttpStatus { status });
            redacted(&e);
            task.await.unwrap();
        }
        quiet(&target).await;
    }
}
