//! Bounded one-shot computer-use window metadata.
use crate::{
    computer_use_displays::{project_display, ComputerUseDisplay},
    toolbox_read_json::read_toolbox_json,
    Error, JsonParser, PreparedComputerUse,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// A reported window. Accessing its title explicitly reveals sensitive data.
/// This observation is not a consistent snapshot or a guarantee of focus.
pub struct ComputerUseWindow {
    geometry: ComputerUseDisplay,
    title: String,
}

impl ComputerUseWindow {
    /// Server-provided window ID.
    pub fn id(&self) -> u64 {
        self.geometry.id()
    }
    /// Horizontal coordinate.
    pub fn x(&self) -> i32 {
        self.geometry.x()
    }
    /// Vertical coordinate.
    pub fn y(&self) -> i32 {
        self.geometry.y()
    }
    /// Nonnegative width.
    pub fn width(&self) -> u32 {
        self.geometry.width()
    }
    /// Nonnegative height.
    pub fn height(&self) -> u32 {
        self.geometry.height()
    }
    /// Server-reported active flag, not a freshness guarantee.
    pub fn is_active(&self) -> bool {
        self.geometry.is_active()
    }
    /// Exact potentially sensitive server-provided title.
    pub fn expose_title(&self) -> &str {
        &self.title
    }
}
impl fmt::Debug for ComputerUseWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseWindow([REDACTED])")
    }
}

fn project_windows(value: Value) -> Result<Vec<ComputerUseWindow>, Error> {
    let windows = value
        .as_object()
        .and_then(|o| o.get("windows"))
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    if windows.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    windows
        .iter()
        .map(|item| {
            let geometry = project_display(item, 9_007_199_254_740_991)?;
            let title = item
                .as_object()
                .and_then(|o| o.get("title"))
                .and_then(Value::as_str)
                .ok_or(Error::InvalidResponse)?
                .to_owned();
            Ok(ComputerUseWindow { geometry, title })
        })
        .collect()
}

impl PreparedComputerUse {
    /// Fetch window metadata once, preserving order and duplicates.
    ///
    /// The endpoint must be trusted; endpoint validation is not SSRF protection.
    /// The prepared bearer may grant more than read-only access. No readiness,
    /// grant-sufficiency, completeness or freshness guarantee is implied. There is
    /// no retry, redirect, refresh, pagination, auto-start or follow-up. Dropping
    /// the future cancels local work only. Strict bounded parsing differs from Python.
    pub async fn list_windows(&self) -> Result<Vec<ComputerUseWindow>, Error> {
        let value = read_toolbox_json(
            &self.toolbox,
            "/computeruse/display/windows",
            Duration::from_secs(60),
            |body| JsonParser::parse_computer_use_windows(body),
        )
        .await?;
        project_windows(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DaytonaClient, DaytonaConfig, PreparedToolbox};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    const WATCH: Duration = Duration::from_secs(10);
    const QUIET: Duration = Duration::from_millis(50);
    const TOKEN: &str = "window-bearer-secret";
    const KEY: &str = "window-platform-secret";
    const ITEM: &str =
        r#"{"id":12,"x":-3,"y":4,"width":5,"height":6,"isActive":true,"title":"title-secret"}"#;

    async fn listener() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        (l, url)
    }
    async fn request(s: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut b = [0; 4096];
        loop {
            let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
            assert!(n > 0);
            data.extend_from_slice(&b[..n]);
            if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let h = std::str::from_utf8(&data[..i]).unwrap();
                let len = header(h, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
                if data.len() >= i + 4 + len {
                    assert_eq!(data.len(), i + 4 + len);
                    return data;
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
        let mut wire = format!(
            "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(body);
        wire
    }
    async fn quiet(l: &TcpListener) {
        assert!(timeout(QUIET, l.accept()).await.is_err());
    }
    fn prepared(endpoint: String) -> PreparedComputerUse {
        PreparedComputerUse {
            toolbox: PreparedToolbox {
                endpoint,
                token: TOKEN.into(),
                expires_at: "expiry".into(),
            },
        }
    }
    async fn exchange(wire: Vec<u8>) -> Result<Vec<ComputerUseWindow>, Error> {
        let (l, url) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            assert!(req.starts_with(b"GET /prefix/computeruse/display/windows HTTP/1.1\r\n"));
            s.write_all(&wire).await.unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let result = timeout(WATCH, prepared(format!("{url}/prefix")).list_windows())
            .await
            .unwrap();
        if let Err(e) = &result {
            for s in [format!("{e:?}"), e.to_string()] {
                for secret in [TOKEN, KEY, &url, "title-secret", "response-secret"] {
                    assert!(!s.contains(secret));
                }
            }
        }
        release.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
        result
    }
    async fn json(body: &str) -> Result<Vec<ComputerUseWindow>, Error> {
        exchange(reply(
            200,
            "Content-Type: application/json\r\n",
            body.as_bytes(),
        ))
        .await
    }
    fn envelope(items: &str) -> String {
        format!(r#"{{"windows":[{items}]}}"#)
    }
    fn item(field: &str, value: &str) -> String {
        let mut entries = vec![
            ("id", "12"),
            ("x", "-3"),
            ("y", "4"),
            ("width", "5"),
            ("height", "6"),
            ("isActive", "true"),
            ("title", r#""title-secret""#),
        ];
        for (k, v) in &mut entries {
            if *k == field {
                *v = value;
            }
        }
        format!(
            "{{{}}}",
            entries
                .iter()
                .map(|(k, v)| format!("\"{k}\":{v}"))
                .collect::<Vec<_>>()
                .join(",")
        )
    }
    fn invalid(result: Result<Vec<ComputerUseWindow>, Error>) {
        assert!(matches!(result, Err(Error::InvalidResponse)));
    }

    #[tokio::test]
    async fn independently_prepared_pairs_and_headers() {
        let (platform, platform_url) = listener().await;
        let (one, u1) = listener().await;
        let (two, u2) = listener().await;
        let urls = [format!("{u1}/prefix-one"), format!("{u2}/prefix-two")];
        let (release, released) = tokio::sync::oneshot::channel();
        let pt = tokio::spawn(async move {
            for (i, url) in urls.iter().enumerate() {
                let id = if i == 0 { "id-one" } else { "id-two" };
                for step in 0..2 {
                    let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                    let req = request(&mut s).await;
                    let h = std::str::from_utf8(&req).unwrap();
                    assert_eq!(
                        header(h, "authorization"),
                        Some("Bearer window-platform-secret")
                    );
                    let body = if step == 0 {
                        assert!(h.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                        serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                    } else {
                        assert!(h.starts_with(&format!(
                            "POST /sandboxes/{id}/access-token HTTP/1.1\r\n"
                        )));
                        let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        assert_eq!(&req[pos..], br#"{"operations":["desktop"],"ports":[]}"#);
                        serde_json::json!({"access_token":if i==0 {"token-one"} else {"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                    };
                    s.write_all(&reply(
                        200,
                        "Content-Type: application/json\r\n",
                        body.to_string().as_bytes(),
                    ))
                    .await
                    .unwrap();
                }
            }
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&platform).await;
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(platform_url),
        })
        .unwrap();
        let a = client.prepare_computer_use("id-one").await.unwrap();
        let b = client.prepare_computer_use("id-two").await.unwrap();
        let serve =
            |l: TcpListener, path: &'static str, token: &'static str, other: &'static str| {
                tokio::spawn(async move {
                    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                    let req = request(&mut s).await;
                    let h = std::str::from_utf8(&req).unwrap();
                    assert!(h.starts_with(path));
                    assert!(h.ends_with("\r\n\r\n"));
                    assert_eq!(header(h, "authorization"), Some(token));
                    assert!(!h.contains(KEY));
                    assert!(!h.contains(other));
                    assert_eq!(header(h, "accept"), Some("application/json"));
                    assert_eq!(header(h, "accept-encoding"), Some("identity"));
                    assert_eq!(header(h, "x-daytona-source"), Some("sdk-rust"));
                    assert_eq!(
                        header(h, "x-daytona-sdk-version"),
                        Some(env!("CARGO_PKG_VERSION"))
                    );
                    assert_eq!(
                        header(h, "user-agent"),
                        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
                    );
                    s.write_all(&reply(
                        200,
                        "Content-Type: application/json\r\n",
                        br#"{"windows":[]}"#,
                    ))
                    .await
                    .unwrap();
                    quiet(&l).await;
                })
            };
        let ta = serve(
            one,
            "GET /prefix-one/id-one/computeruse/display/windows HTTP/1.1\r\n",
            "Bearer token-one",
            "token-two",
        );
        let tb = serve(
            two,
            "GET /prefix-two/id-two/computeruse/display/windows HTTP/1.1\r\n",
            "Bearer token-two",
            "token-one",
        );
        assert!(a.list_windows().await.unwrap().is_empty());
        assert!(b.list_windows().await.unwrap().is_empty());
        timeout(WATCH, ta).await.unwrap().unwrap();
        timeout(WATCH, tb).await.unwrap().unwrap();
        release.send(()).unwrap();
        timeout(WATCH, pt).await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn values_order_and_redaction() {
        let empty = item("title", r#""""#);
        let unicode = item("title", r#""窗口 🪟""#);
        let result = json(&envelope(&format!("{ITEM},{empty},{unicode},{ITEM}")))
            .await
            .unwrap();
        assert_eq!(result.len(), 4);
        assert_eq!(
            (
                result[0].id(),
                result[0].x(),
                result[0].y(),
                result[0].width(),
                result[0].height(),
                result[0].is_active()
            ),
            (12, -3, 4, 5, 6, true)
        );
        assert_eq!(result[0].expose_title(), "title-secret");
        assert_eq!(result[1].expose_title(), "");
        assert_eq!(result[2].expose_title(), "窗口 🪟");
        assert_eq!(result[3].expose_title(), "title-secret");
        let debug = format!("{:?}", result[0]);
        for secret in ["12", "-3", "4", "5", "6", "true", "title-secret"] {
            assert!(!debug.contains(secret));
        }
    }
    #[tokio::test]
    async fn shape_fields_and_strict_json() {
        for body in [
            "[]",
            "{}",
            r#"{"Windows":[]}"#,
            r#"{"windows":null}"#,
            r#"{"windows":{}}"#,
            r#"{"windows":[null]}"#,
            r#"{"windows":[{}]}"#,
        ] {
            invalid(json(body).await);
        }
        for field in ["id", "x", "y", "width", "height", "isActive", "title"] {
            let valid = item(field, "null");
            invalid(json(&envelope(&valid)).await);
            let original = item(field, "null");
            let needle = format!("\"{field}\":null,");
            let missing = if original.contains(&needle) {
                original.replace(&needle, "")
            } else {
                original.replace(&format!(",\"{field}\":null"), "")
            };
            invalid(json(&envelope(&missing)).await);
        }
        for v in ["0", "\"true\"", "{}", "[]"] {
            invalid(json(&envelope(&item("isActive", v))).await);
        }
        for v in ["0", "true", "{}", "[]"] {
            invalid(json(&envelope(&item("title", v))).await);
        }
        invalid(json(&envelope(&ITEM.replace("isActive", "is_active"))).await);
        let extra = ITEM.replacen(
            "{",
            r#"{"extra":{"id":1.5,"x":1e10,"nested":{"id":-99}},"#,
            1,
        );
        assert_eq!(json(&envelope(&extra)).await.unwrap().len(), 1);
        for body in [
            format!("{} trailing", envelope(ITEM)),
            envelope(&ITEM.replace("\"id\":12", "\"id\":12,\"id\":13")),
            envelope(&ITEM.replacen("{", r#"{"extra":{"a":1,"a":2},"#, 1)),
            envelope(&ITEM.replacen("{", r#"{"extra":[1,],"#, 1)),
        ] {
            invalid(json(&body).await);
        }
        let bytes = b"{\"windows\":[],\"extra\":\"\xff\"}";
        invalid(exchange(reply(200, "Content-Type: application/json\r\n", bytes)).await);
    }
    #[tokio::test]
    async fn numeric_boundaries_and_lexical_tokens() {
        for (field, valid_values, invalid_values) in [
            (
                "id",
                vec!["0", "-0", "9007199254740991"],
                vec!["-1", "9007199254740992", "18446744073709551616"],
            ),
            (
                "x",
                vec!["-2147483648", "2147483647", "-0"],
                vec!["-2147483649", "2147483648"],
            ),
            (
                "y",
                vec!["-2147483648", "2147483647", "-0"],
                vec!["-2147483649", "2147483648"],
            ),
            (
                "width",
                vec!["0", "-0", "2147483647"],
                vec!["-1", "-2147483649", "2147483648"],
            ),
            (
                "height",
                vec!["0", "-0", "2147483647"],
                vec!["-1", "-2147483649", "2147483648"],
            ),
        ] {
            for value in valid_values {
                assert_eq!(
                    json(&envelope(&item(field, value))).await.unwrap().len(),
                    1,
                    "{field} {value}"
                );
            }
            for value in invalid_values
                .into_iter()
                .chain(["1.0", "1e0", "-0.0", "true", r#""1""#])
            {
                invalid(json(&envelope(&item(field, value))).await);
            }
        }
        let z = json(&envelope(
            r#"{"id":-0,"x":-0,"y":-0,"width":-0,"height":-0,"isActive":false,"title":""}"#,
        ))
        .await
        .unwrap();
        assert_eq!(
            (z[0].id(), z[0].x(), z[0].y(), z[0].width(), z[0].height()),
            (0, 0, 0, 0, 0)
        );
    }
    #[tokio::test]
    async fn count_and_parse_precedence() {
        let items = vec![ITEM; 256].join(",");
        let results = json(&envelope(&items)).await.unwrap();
        assert_eq!(results.len(), 256);
        assert!(results
            .iter()
            .all(|w| w.id() == 12 && w.expose_title() == "title-secret"));
        let too_many = format!("{items},{{\"id\":1.5}}");
        assert!(matches!(
            json(&envelope(&too_many)).await,
            Err(Error::ResponseTooLarge)
        ));
        invalid(json(&format!("{},", envelope(&too_many))).await);
    }
    #[tokio::test]
    async fn count_precedes_unrepresentable_direct_numbers_but_not_invalid_json() {
        // Raw response bytes are necessary: serde_json's value construction can
        // reject or normalize these numbers before they reach the SDK parser.
        let huge_integer = "9".repeat(400);
        let valid_with_extra = ITEM.replacen(
            "{",
            r#"{"extra":{"id":1.5,"x":1e10,"nested":{"height":-99}},"#,
            1,
        );
        assert_eq!(json(&envelope(&valid_with_extra)).await.unwrap().len(), 1);
        let prefix = vec![valid_with_extra.as_str(); 256].join(",");

        for field in ["id", "x", "y", "width", "height"] {
            for number in ["1e400", huge_integer.as_str()] {
                let bad_item = item(field, number);
                invalid(json(&envelope(&bad_item)).await);

                let items = format!("{prefix},{bad_item}");
                let body = envelope(&items);
                assert!(body.len() <= 65_536);
                assert!(
                    matches!(json(&body).await, Err(Error::ResponseTooLarge)),
                    "count must precede projection for {field}"
                );
                // This remains malformed JSON despite the 257 apparent items.
                invalid(json(&format!("{{\"windows\":[{items},]}}")).await);
            }
        }
    }
    #[tokio::test]
    async fn media_encoding_and_byte_limits() {
        for h in ["Content-Type: application/json\r\n", "Content-Type: application/vnd.test+json; charset=utf-8\r\nContent-Encoding: identity\r\n"] { assert!(exchange(reply(200,h,br#"{"windows":[]}"#)).await.unwrap().is_empty()); }
        for h in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json; charset=\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] { invalid(exchange(reply(200,h,br#"{"windows":[]}"#)).await); }
        for size in [65_536, 65_537] {
            let mut body = br#"{"windows":[]}"#.to_vec();
            body.resize(size, b' ');
            let result = exchange(reply(200, "Content-Type: application/json\r\n", &body)).await;
            if size == 65_536 {
                assert!(result.unwrap().is_empty());
            } else {
                assert!(matches!(result, Err(Error::ResponseTooLarge)));
            }
        }
        // Chunked framing has no Content-Length and exercises actual bytes.
        let body = format!("{{\"windows\":[]}}{}", " ".repeat(65_537 - 14));
        assert_eq!(body.len(), 65_537);
        let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",body.len(),body).into_bytes();
        assert!(matches!(exchange(wire).await, Err(Error::ResponseTooLarge)));
    }
    #[tokio::test]
    async fn status_first_and_redirect_no_follow() {
        for status in [403, 409, 503, 302] {
            let (destination, dest) = listener().await;
            let (l, url) = listener().await;
            let (release, released) = tokio::sync::oneshot::channel();
            let t = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {dest}/secret\r\nContent-Length: 1000\r\nContent-Type: text/plain\r\n\r\n").as_bytes()).await.unwrap();
                timeout(WATCH, released).await.unwrap().unwrap();
                quiet(&l).await;
                quiet(&destination).await;
            });
            let result = timeout(WATCH, prepared(url).list_windows()).await.unwrap();
            assert!(matches!(result,Err(Error::HttpStatus { status: s }) if s==status));
            release.send(()).unwrap();
            timeout(WATCH, t).await.unwrap().unwrap();
        }
    }
    #[tokio::test]
    async fn cancellation_closes_accepted_body_without_followup() {
        let (l, url) = listener().await;
        let (accepted, got) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"windows\":[").await.unwrap();
            accepted.send(()).unwrap();
            let mut b = [0; 1];
            let outcome = timeout(WATCH, s.read(&mut b)).await.unwrap();
            assert!(matches!(outcome, Ok(0) | Err(_)));
            quiet(&l).await;
        });
        let p = prepared(url);
        let call = tokio::spawn(async move { p.list_windows().await });
        timeout(WATCH, got).await.unwrap().unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}
