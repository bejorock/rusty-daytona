use super::*;

/// Server-reported successful file. Accessors expose sensitive values.
pub struct BulkWriteFile {
    path: String,
    bytes: u64,
}
impl BulkWriteFile {
    /// Sensitive server-reported path, not necessarily an input path.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// Server-reported byte count, not independent verification.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}
impl fmt::Debug for BulkWriteFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BulkWriteFile([REDACTED])")
    }
}
/// Server-reported partial results. Debug hides even counts; accessors expose sensitive data.
pub struct BulkWriteResult {
    files: Vec<BulkWriteFile>,
    errors: Vec<String>,
}
impl BulkWriteResult {
    /// Successful records in server order; paths are sensitive.
    pub fn files(&self) -> &[BulkWriteFile] {
        &self.files
    }
    /// Partial failure messages in server order; messages are sensitive.
    pub fn errors(&self) -> &[String] {
        &self.errors
    }
}
impl fmt::Debug for BulkWriteResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BulkWriteResult([REDACTED])")
    }
}
const MAX_BODY: usize = 2_162_688;
fn add(size: &mut usize, n: usize) -> Result<(), Error> {
    *size = size.checked_add(n).ok_or(Error::InvalidConfig)?;
    if *size > MAX_BODY {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}
fn boundary<'a>(inputs: impl Iterator<Item = &'a [u8]>) -> String {
    const PREFIX: &[u8] = b"daytona-boundary-";
    let mut seen = HashSet::new();
    for input in inputs {
        for (i, window) in input.windows(PREFIX.len()).enumerate() {
            if window != PREFIX {
                continue;
            }
            let mut n = 0u64;
            for (j, digit) in input[i + PREFIX.len()..].iter().enumerate() {
                if !digit.is_ascii_digit() || (j > 0 && n == 0) {
                    break;
                }
                let Some(next) = n
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(digit - b'0')))
                else {
                    break;
                };
                n = next;
                seen.insert(n);
            }
        }
    }
    for n in 0u64.. {
        if !seen.contains(&n) {
            return format!("daytona-boundary-{n}");
        }
    }
    unreachable!()
}
fn parse(body: &[u8]) -> Result<BulkWriteResult, Error> {
    let Value::Object(mut obj) = JsonParser::parse_bulk_write(body)? else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(files)) = obj.remove("files") else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(errors)) = obj.remove("errors") else {
        return Err(Error::InvalidResponse);
    };
    if files
        .len()
        .checked_add(errors.len())
        .is_none_or(|n| n > 256)
    {
        return Err(Error::ResponseTooLarge);
    }
    let files = files
        .into_iter()
        .map(|v| {
            let Value::Object(mut m) = v else {
                return Err(Error::InvalidResponse);
            };
            let path = take_string(&mut m, "path")?;
            let bytes = m
                .remove("bytes")
                .and_then(|v| v.as_u64())
                .filter(|n| *n <= i64::MAX as u64)
                .ok_or(Error::InvalidResponse)?;
            Ok(BulkWriteFile { path, bytes })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let errors = errors
        .into_iter()
        .map(|v| match v {
            Value::String(s) => Ok(s),
            _ => Err(Error::InvalidResponse),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(BulkWriteResult { files, errors })
}
impl PreparedFilesystem {
    /// Send one bounded bulk upload request. `atomic` is only a request, not proof
    /// of batch or per-file atomicity, rollback, containment, durability or completeness.
    /// Check both arrays: success may include failures. Accessors expose sensitive data.
    /// Empty input still sends a bodyless POST. Maximum 256 entries, 1 MiB per file,
    /// 2 MiB aggregate, 2,162,688 serialized bytes and 65,536 response bytes.
    /// Duplicate exact paths are rejected; paths are not normalized. This typed,
    /// bounded interface differs from Python's dynamic buffers and unlimited sizes.
    /// Errors, cancellation or timeout can follow remote effects; do not blindly replay.
    /// No refresh, retry, reconciliation or cleanup. Deadline is 60 seconds for network
    /// and body, not CPU; dropping stops only local work. Live authorization is unverified.
    pub async fn write_many<P: AsRef<str>, C: AsRef<[u8]>>(
        &self,
        files: &[(P, C)],
        atomic: bool,
    ) -> Result<BulkWriteResult, Error> {
        self.write_many_inner(files, atomic, TIMEOUT).await
    }
    pub(super) async fn write_many_inner<P: AsRef<str>, C: AsRef<[u8]>>(
        &self,
        files: &[(P, C)],
        atomic: bool,
        timeout: Duration,
    ) -> Result<BulkWriteResult, Error> {
        #[cfg(test)]
        trace_validation("bulk count");
        if files.len() > 256 {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        trace_validation("bulk paths");
        let paths_snapshot: Vec<&str> = files.iter().map(|(p, _)| p.as_ref()).collect();
        if paths_snapshot.iter().any(|p| !p.starts_with('/')) {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        trace_validation("bulk duplicates");
        let mut paths = HashSet::new();
        for p in &paths_snapshot {
            if !paths.insert(*p) {
                return Err(Error::InvalidConfig);
            }
        }
        #[cfg(test)]
        trace_validation("bulk sizes");
        let mut total = 0usize;
        let mut contents = Vec::with_capacity(files.len());
        for (_, c) in files {
            let c = c.as_ref();
            let n = c.len();
            if n > 1_048_576 {
                return Err(Error::InvalidConfig);
            }
            total = total.checked_add(n).ok_or(Error::InvalidConfig)?;
            if total > 2_097_152 {
                return Err(Error::InvalidConfig);
            }
            contents.push(c);
        }
        // Retain the exact slices validated above: user-defined AsRef implementations
        // can return different references on successive calls.
        let files: Vec<(&str, &[u8])> = paths_snapshot.into_iter().zip(contents).collect();
        #[cfg(test)]
        trace_validation("bulk serialized");
        // A path occurs verbatim at least once, so this bounds all auxiliary work
        // before allocating escaped names or marker bookkeeping.
        let mut lower = total;
        for (p, _) in &files {
            add(&mut lower, p.len())?;
            let name = p
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("file");
            for c in name.chars() {
                let n = match c {
                    '"' => 3,
                    '\\' => 2,
                    c if (c as u32) < 32 => 3,
                    c => c.len_utf8(),
                };
                add(&mut lower, n)?;
            }
        }
        let names: Vec<_> = files
            .iter()
            .map(|(p, _)| {
                let name = p
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("file");
                (
                    escape_filename(name),
                    mime_guess::from_path(name)
                        .first_or_octet_stream()
                        .to_string(),
                )
            })
            .collect();
        let marker = boundary(
            files
                .iter()
                .flat_map(|(p, c)| [p.as_bytes(), *c])
                .chain(names.iter().map(|(n, _)| n.as_bytes())),
        );
        let mut size = 0usize;
        for (i, ((p, c), (name, mime))) in files.iter().zip(&names).enumerate() {
            let h1 = format!(
                "--{marker}\r\nContent-Disposition: form-data; name=\"files[{i}].path\"\r\n\r\n"
            );
            let h2 = format!("\r\n--{marker}\r\nContent-Disposition: form-data; name=\"files[{i}].file\"; filename=\"{name}\"\r\nContent-Type: {mime}\r\n\r\n");
            for n in [h1.len(), p.len(), h2.len(), c.len(), 2] {
                add(&mut size, n)?;
            }
        }
        if !files.is_empty() {
            add(&mut size, format!("--{marker}--\r\n").len())?;
        }
        let mut body = Vec::with_capacity(size);
        for (i, ((p, c), (name, mime))) in files.iter().zip(&names).enumerate() {
            body.extend_from_slice(format!("--{marker}\r\nContent-Disposition: form-data; name=\"files[{i}].path\"\r\n\r\n").as_bytes());
            body.extend_from_slice(p.as_bytes());
            body.extend_from_slice(format!("\r\n--{marker}\r\nContent-Disposition: form-data; name=\"files[{i}].file\"; filename=\"{name}\"\r\nContent-Type: {mime}\r\n\r\n").as_bytes());
            body.extend_from_slice(c);
            body.extend_from_slice(b"\r\n");
        }
        if !files.is_empty() {
            body.extend_from_slice(format!("--{marker}--\r\n").as_bytes());
        }
        let client = safe_client(timeout)?;
        let mut request = client
            .post(format!(
                "{}/files/bulk-upload{}",
                self.endpoint,
                if atomic { "?atomic=true" } else { "" }
            ))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            );
        if !files.is_empty() {
            request = request.header(
                "Content-Type",
                format!("multipart/form-data; boundary={marker}"),
            );
        }
        let mut response = request.body(body).send().await.map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let mut types = response
            .headers()
            .get_all(reqwest::header::CONTENT_TYPE)
            .iter();
        if !types
            .next()
            .is_some_and(|v| valid_stat_json_type(v.as_bytes()))
            || types.next().is_some()
            || !response
                .headers()
                .get_all(reqwest::header::CONTENT_ENCODING)
                .iter()
                .all(|v| {
                    v.to_str()
                        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("identity"))
                })
        {
            return Err(Error::InvalidResponse);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > 65_536usize.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        parse(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn parsed(body: &str) -> Result<BulkWriteResult, Error> {
        parse(body.as_bytes())
    }
    #[test]
    fn projection_and_numeric_validation() {
        let r = parsed(r#"{"files":[{"path":"not-an-input","bytes":-0},{"path":"p","bytes":9223372036854775807}],"errors":["failure","", "failure"],"unknown":{}}"#).unwrap();
        assert_eq!(
            (r.files()[0].path(), r.files()[0].bytes()),
            ("not-an-input", 0)
        );
        assert_eq!(r.files()[1].bytes(), i64::MAX as u64);
        assert_eq!(r.errors(), &["failure", "", "failure"]);
        assert!(!format!("{r:?} {:?}", r.files()[0]).contains("not-an-input"));
        for value in [
            "-1",
            "9223372036854775808",
            "1.0",
            "1e0",
            "true",
            "null",
            "\"1\"",
        ] {
            assert!(
                matches!(
                    parsed(&format!(
                        "{{\"files\":[{{\"path\":\"p\",\"bytes\":{value}}}],\"errors\":[]}}"
                    )),
                    Err(Error::InvalidResponse)
                ),
                "{value}"
            );
        }
        for value in [
            r#"{}"#,
            r#"{"files":[],"errors":null}"#,
            r#"{"files":[{}],"errors":[]}"#,
            r#"{"files":[],"errors":[2]}"#,
            r#"{"files":[],"errors":[],"extra":{"x":1,"x":2}}"#,
        ] {
            assert!(
                matches!(parsed(value), Err(Error::InvalidResponse)),
                "{value}"
            );
        }
        let many = format!(
            "{{\"files\":[{}],\"errors\":[\"e\"]}}",
            std::iter::repeat_n("{}", 256).collect::<Vec<_>>().join(",")
        );
        assert!(matches!(parsed(&many), Err(Error::ResponseTooLarge)));
    }
    #[tokio::test]
    async fn request_and_empty_batch() {
        for atomic in [false, true] {
            for empty in [false, true] {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let fs = PreparedFilesystem {
                    endpoint: format!("http://{}/prefix", l.local_addr().unwrap()),
                    token: "secret".into(),
                    expires_at: "expiry".into(),
                };
                let task = tokio::spawn(async move {
                    let (mut s, _) = l.accept().await.unwrap();
                    let mut data = Vec::new();
                    let mut b = [0u8; 4096];
                    loop {
                        let n = s.read(&mut b).await.unwrap();
                        assert!(n > 0);
                        data.extend_from_slice(&b[..n]);
                        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                            let h = String::from_utf8_lossy(&data[..p]);
                            let len = h
                                .lines()
                                .filter_map(|s| s.split_once(':'))
                                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .map_or("0", |(_, v)| v)
                                .trim()
                                .parse::<usize>()
                                .unwrap();
                            if data.len() >= p + 4 + len {
                                break;
                            }
                        }
                    }
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 37\r\nConnection: close\r\n\r\n{\"files\":[],\"errors\":[\"not written\"]}").await.unwrap();
                    data
                });
                let files: Vec<(&str, &[u8])> = if empty {
                    vec![]
                } else {
                    vec![("/a.txt", b"abc"), ("/", b"\0")]
                };
                // Build response length explicitly in production fixture.
                let result = fs.write_many(&files, atomic).await;
                let req = task.await.unwrap();
                let h = String::from_utf8_lossy(&req);
                assert!(h.starts_with(&format!(
                    "POST /prefix/files/bulk-upload{} HTTP/1.1",
                    if atomic { "?atomic=true" } else { "" }
                )));
                assert!(h
                    .to_ascii_lowercase()
                    .contains("authorization: bearer secret"));
                if empty {
                    assert!(!h.to_ascii_lowercase().contains("content-type:"));
                } else {
                    assert!(h.contains("name=\"files[0].path\""));
                    assert!(h.contains("name=\"files[1].file\"; filename=\"file\""));
                }
                assert!(result.is_ok(), "{result:?}");
            }
        }
    }
}

#[cfg(test)]
mod regression;
