//! Bounded archive-byte context upload and image submission.
//!
//! The caller must trust the archive and the selected storage origin. The URL
//! policy is not DNS or SSRF containment. Server claims are not verified.

#[cfg(unix)]
use crate::ImageBuilder;
use crate::{
    before_deadline, encode_sandbox_id, image_build_logs_download::trusted_origin, network_error,
    python_strip, safe_client, sandbox_capture_support::encode_capture_json,
    sandbox_placement_region::create_region, validate_sandbox_id, DaytonaClient, Error,
    ImageBuildAccepted, ImageBuildOptions, ImagePullArchitecture,
};
use bytes::Bytes;
use serde::Serialize;
use std::{fmt, time::Duration};
use tokio::time::Instant;

#[cfg(all(test, unix))]
#[path = "image_builder_context_failure_tests.rs"]
mod builder_context_failure_tests;
#[cfg(all(test, unix))]
#[path = "image_builder_context_pack_tests.rs"]
mod builder_context_pack_tests;
#[cfg(all(test, unix))]
#[path = "image_builder_context_preflight_tests.rs"]
mod builder_context_preflight_tests;
#[cfg(all(test, unix))]
#[path = "image_builder_context_wire_tests.rs"]
mod builder_context_wire_tests;

const OVERALL: Duration = Duration::from_secs(600);
const PART_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_ARCHIVE: usize = 16_777_216;

// The byte path retains its existing validation and observer sequence. Builder
// inputs are packed only after their additional, invariant preflight.
enum ArchiveInput<'a> {
    Bytes(Bytes),
    #[cfg(unix)]
    Builder(&'a ImageBuilder),
    #[cfg(not(unix))]
    _Lifetime(std::marker::PhantomData<&'a ()>),
}

struct ArchiveControl {
    part_timeout: Duration,
    #[cfg(test)]
    trace: Option<std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>>,
    #[cfg(test)]
    expire_after: Option<&'static str>,
}
impl Default for ArchiveControl {
    fn default() -> Self {
        Self {
            part_timeout: PART_TIMEOUT,
            #[cfg(test)]
            trace: None,
            #[cfg(test)]
            expire_after: None,
        }
    }
}
macro_rules! stage {
    ($control:expr, $name:literal) => {
        #[cfg(test)]
        if let Some(trace) = &$control.trace {
            trace.lock().unwrap().push($name);
        }
    };
}

/// Options for the opaque in-memory archive context build.
pub struct ImageContextBuildOptions<'a> {
    pub dockerfile: &'a str,
    pub image: ImageBuildOptions<'a>,
}
impl Default for ImageContextBuildOptions<'_> {
    fn default() -> Self {
        Self {
            dockerfile: "Dockerfile",
            image: ImageBuildOptions::default(),
        }
    }
}
impl fmt::Debug for ImageContextBuildOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageContextBuildOptions([REDACTED])")
    }
}

#[derive(Serialize)]
struct Declaration<'a> {
    dockerfile: &'a str,
    bytes: usize,
    sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<&'a str>,
}
#[derive(Serialize)]
struct ImageBody<'a> {
    context_upload_id: &'a str,
    region_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_expiry_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_arch: Option<ImagePullArchitecture>,
}
#[derive(Serialize)]
struct Completion<'a> {
    region_id: &'a str,
}

struct Part {
    url: reqwest::Url,
    start: usize,
    end: usize,
}
struct Plan {
    id: String,
    region: String,
    parts: Vec<Part>,
    ready: bool,
}

fn signed_url(raw: &str, origin: &reqwest::Url) -> Result<reqwest::Url, Error> {
    let invalid = || Error::InvalidResponse;
    if raw.is_empty()
        || raw.len() > 4096
        || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || raw.contains(['\\', '#'])
    {
        return Err(invalid());
    }
    let (scheme, rest) = raw.split_once("://").ok_or_else(invalid)?;
    if !matches!(scheme, "http" | "https") {
        return Err(invalid());
    }
    let slash = rest.find('/').ok_or_else(invalid)?;
    let (authority, path_query) = rest.split_at(slash);
    if authority.is_empty()
        || authority.contains('@')
        || authority.ends_with(':')
        || authority.contains('?')
    {
        return Err(invalid());
    }
    let (path, query) = path_query.split_once('?').ok_or_else(invalid)?;
    if query.is_empty() {
        return Err(invalid());
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| invalid())?;
    if parsed.origin() != origin.origin() || parsed.path() != path || parsed.query() != Some(query)
    {
        return Err(invalid());
    }
    Ok(parsed)
}

fn integer(value: Option<&serde_json::Value>) -> Result<usize, Error> {
    let n = value
        .and_then(serde_json::Value::as_number)
        .ok_or(Error::InvalidResponse)?;
    let token = n.to_string();
    if !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    token.parse().map_err(|_| Error::InvalidResponse)
}

fn parse_plan(
    value: &serde_json::Value,
    size: usize,
    origin: &reqwest::Url,
) -> Result<Plan, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let text = |key| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .ok_or(Error::InvalidResponse)
    };
    let id = text("id")?;
    validate_sandbox_id(id).map_err(|_| Error::InvalidResponse)?;
    let region = text("region_id")?;
    if python_strip(region).is_empty() {
        return Err(Error::InvalidResponse);
    }
    let state = text("state")?;
    let raw_parts = object
        .get("parts")
        .and_then(serde_json::Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    let ready = match state {
        "ready" if raw_parts.is_empty() => true,
        "uploading" if (1..=128).contains(&raw_parts.len()) => false,
        _ => return Err(Error::InvalidResponse),
    };
    let mut parts = Vec::with_capacity(raw_parts.len());
    let mut offset = 0usize;
    for (index, item) in raw_parts.iter().enumerate() {
        let part = item.as_object().ok_or(Error::InvalidResponse)?;
        let number = integer(part.get("part_number"))?;
        let length = integer(part.get("bytes"))?;
        if number != index + 1 || length == 0 {
            return Err(Error::InvalidResponse);
        }
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= size)
            .ok_or(Error::InvalidResponse)?;
        let url = signed_url(
            part.get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or(Error::InvalidResponse)?,
            origin,
        )?;
        parts.push(Part {
            url,
            start: offset,
            end,
        });
        offset = end;
    }
    if !ready && offset != size {
        return Err(Error::InvalidResponse);
    }
    Ok(Plan {
        id: id.to_owned(),
        region: region.to_owned(),
        parts,
        ready,
    })
}

fn check(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::WaitTimeout)
    } else {
        Ok(())
    }
}
fn checked<T>(deadline: Instant, result: Result<T, Error>) -> Result<T, Error> {
    check(deadline)?;
    result
}
fn image_body<'a>(
    id: &'a str,
    region: &'a str,
    options: &'a ImageBuildOptions<'a>,
) -> ImageBody<'a> {
    ImageBody {
        context_upload_id: id,
        region_id: region,
        name: options.name,
        idle_expiry_seconds: options.idle_expiry_seconds,
        cpu_arch: options.cpu_arch,
    }
}

impl DaytonaClient {
    /// Submit a build using opaque archive bytes, returning only an acknowledgement.
    ///
    /// There is no archive inspection, path input, retry, cleanup, follow-up GET,
    /// or readiness guarantee. Failure or cancellation may leave an upload or a
    /// billable build; blind replay is unsafe. Storage URLs are credentials.
    pub async fn request_image_build_from_archive(
        &self,
        archive: Bytes,
        trusted_storage_origin: &str,
        options: ImageContextBuildOptions<'_>,
    ) -> Result<ImageBuildAccepted, Error> {
        self.archive_driver(
            ArchiveInput::Bytes(archive),
            trusted_storage_origin,
            options,
            OVERALL,
            ArchiveControl::default(),
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn request_image_build_from_archive_with_budget(
        &self,
        archive: Bytes,
        trusted_storage_origin: &str,
        options: ImageContextBuildOptions<'_>,
        budget: Duration,
    ) -> Result<ImageBuildAccepted, Error> {
        self.archive_driver(
            ArchiveInput::Bytes(archive),
            trusted_storage_origin,
            options,
            budget,
            ArchiveControl::default(),
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn request_image_build_from_archive_with_controls(
        &self,
        archive: Bytes,
        origin: &str,
        options: ImageContextBuildOptions<'_>,
        budget: Duration,
        part_timeout: Duration,
        trace: Option<std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>>,
    ) -> Result<ImageBuildAccepted, Error> {
        self.archive_driver(
            ArchiveInput::Bytes(archive),
            origin,
            options,
            budget,
            ArchiveControl {
                part_timeout,
                trace,
                expire_after: None,
            },
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn request_image_build_from_archive_expiring_after(
        &self,
        archive: Bytes,
        origin: &str,
        options: ImageContextBuildOptions<'_>,
        stage: &'static str,
        trace: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    ) -> Result<ImageBuildAccepted, Error> {
        self.archive_driver(
            ArchiveInput::Bytes(archive),
            origin,
            options,
            OVERALL,
            ArchiveControl {
                trace: Some(trace),
                expire_after: Some(stage),
                ..ArchiveControl::default()
            },
        )
        .await
    }

    /// Submit a build from a builder with declared local sources.
    ///
    /// Packing is synchronous and can block the polling thread; the shared
    /// deadline cannot preempt filesystem work, hashing, or serialization.
    /// The caller must trust the local tree and storage origin. The origin
    /// check is not DNS pinning or storage ownership verification. Storage
    /// requests do not forward platform credentials and do not follow redirects.
    /// Both packing and archive submission use an inclusive 16 MiB limit.
    ///
    /// This returns only an acknowledgement, not Python's resulting Image:
    /// there is no follow-up GET, retry, cleanup, or inline fallback. Failure
    /// or cancellation after traffic starts can leave remote effects, including
    /// a billable build. Dropping the future performs no cleanup.
    #[cfg(unix)]
    pub async fn request_image_build_from_builder_context(
        &self,
        builder: &ImageBuilder,
        trusted_storage_origin: &str,
        options: ImageBuildOptions<'_>,
    ) -> Result<ImageBuildAccepted, Error> {
        self.archive_driver(
            ArchiveInput::Builder(builder),
            trusted_storage_origin,
            ImageContextBuildOptions {
                dockerfile: "Dockerfile",
                image: options,
            },
            OVERALL,
            ArchiveControl::default(),
        )
        .await
    }

    #[cfg(all(test, unix))]
    pub(crate) async fn request_builder_context_expiring_after_pack(
        &self,
        builder: &ImageBuilder,
        trusted_storage_origin: &str,
        options: ImageBuildOptions<'_>,
    ) -> Result<ImageBuildAccepted, Error> {
        self.archive_driver(
            ArchiveInput::Builder(builder),
            trusted_storage_origin,
            ImageContextBuildOptions {
                dockerfile: "Dockerfile",
                image: options,
            },
            OVERALL,
            ArchiveControl {
                expire_after: Some("pack"),
                ..ArchiveControl::default()
            },
        )
        .await
    }

    async fn archive_driver(
        &self,
        input: ArchiveInput<'_>,
        storage_origin: &str,
        options: ImageContextBuildOptions<'_>,
        budget: Duration,
        control: ArchiveControl,
    ) -> Result<ImageBuildAccepted, Error> {
        let deadline = Instant::now()
            .checked_add(budget)
            .ok_or(Error::InvalidConfig)?;
        check(deadline)?;
        #[cfg(unix)]
        if let ArchiveInput::Builder(builder) = &input {
            if !builder.has_local_sources() {
                return checked(deadline, Err(Error::InvalidCreateSource));
            }
        }
        let image = &options.image;
        stage!(control, "name");
        if image.name.is_some_and(|s| python_strip(s).is_empty()) {
            return checked(deadline, Err(Error::InvalidConfig));
        }
        #[cfg(test)]
        let deadline = if control.expire_after == Some("name") {
            Instant::now()
        } else {
            deadline
        };
        check(deadline)?;
        stage!(control, "region");
        let region = checked(deadline, create_region(image.region))?;
        stage!(control, "expiry");
        if image
            .idle_expiry_seconds
            .is_some_and(|n| n != -1 && !(1..=9_007_199_254_740_991).contains(&n))
        {
            return checked(deadline, Err(Error::InvalidConfig));
        }
        check(deadline)?;
        stage!(control, "pair");
        if image.name.is_some() && image.idle_expiry_seconds.is_some() {
            return checked(deadline, Err(Error::InvalidConfig));
        }
        check(deadline)?;
        stage!(control, "dockerfile");
        if python_strip(options.dockerfile).is_empty() {
            return checked(deadline, Err(Error::InvalidConfig));
        }
        #[cfg(test)]
        let deadline = if control.expire_after == Some("dockerfile") {
            Instant::now()
        } else {
            deadline
        };
        check(deadline)?;
        let archive = match input {
            ArchiveInput::Bytes(archive) => archive,
            #[cfg(unix)]
            ArchiveInput::Builder(builder) => {
                checked(deadline, trusted_origin(storage_origin))?;
                let minimum = Declaration {
                    dockerfile: options.dockerfile,
                    bytes: 1,
                    sha256: "0000000000000000000000000000000000000000000000000000000000000000",
                    region_id: region,
                };
                checked(deadline, encode_capture_json(&minimum))?;
                checked(deadline, encode_capture_json(&image_body("x", "x", image)))?;
                check(deadline)?;
                let packed = builder.pack_local_context();
                #[cfg(test)]
                let deadline = if control.expire_after == Some("pack") {
                    Instant::now()
                } else {
                    deadline
                };
                checked(deadline, packed)?
            }
            #[cfg(not(unix))]
            ArchiveInput::_Lifetime(_) => unreachable!(),
        };
        stage!(control, "size");
        if !(1..=MAX_ARCHIVE).contains(&archive.len()) {
            return checked(deadline, Err(Error::InvalidConfig));
        }
        check(deadline)?;
        stage!(control, "origin");
        let origin = checked(deadline, trusted_origin(storage_origin))?;
        let mut declaration = Declaration {
            dockerfile: options.dockerfile,
            bytes: archive.len(),
            sha256: "0000000000000000000000000000000000000000000000000000000000000000",
            region_id: region,
        };
        stage!(control, "declaration");
        checked(deadline, encode_capture_json(&declaration))?;
        stage!(control, "image");
        checked(deadline, encode_capture_json(&image_body("x", "x", image)))?;
        check(deadline)?;
        stage!(control, "hash");
        let digest = ring::digest::digest(&ring::digest::SHA256, &archive);
        #[cfg(test)]
        let deadline = if control.expire_after == Some("hash") {
            Instant::now()
        } else {
            deadline
        };
        check(deadline)?;
        let mut hex = String::with_capacity(64);
        use std::fmt::Write as _;
        for byte in digest.as_ref() {
            let _ = write!(hex, "{byte:02x}");
        }
        check(deadline)?;
        declaration.sha256 = &hex;
        let declaration_body = checked(deadline, encode_capture_json(&declaration))?;
        let response = before_deadline(deadline, async {
            self.platform_json_request(
                reqwest::Method::POST,
                format!("{}/build-contexts", self.base),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(declaration_body)
            .send()
            .await
            .map_err(network_error)
        })
        .await??;
        let value = before_deadline(deadline, self.archive_response(response)).await??;
        let plan = checked(deadline, parse_plan(&value, archive.len(), &origin))?;
        let image_body = checked(
            deadline,
            encode_capture_json(&image_body(&plan.id, &plan.region, image)),
        )?;
        if !plan.ready {
            let completion = checked(
                deadline,
                encode_capture_json(&Completion {
                    region_id: &plan.region,
                }),
            )?;
            let storage = checked(deadline, safe_client(control.part_timeout))?;
            for part in &plan.parts {
                let response = before_deadline(deadline, async {
                    storage
                        .put(part.url.clone())
                        .header(reqwest::header::CONTENT_LENGTH, part.end - part.start)
                        .body(archive.slice(part.start..part.end))
                        .send()
                        .await
                        .map_err(network_error)
                })
                .await??;
                if !response.status().is_success() {
                    return checked(
                        deadline,
                        Err(Error::HttpStatus {
                            status: response.status().as_u16(),
                        }),
                    );
                }
                drop(response);
                check(deadline)?;
            }
            let route = format!(
                "{}/build-contexts/{}/complete",
                self.base,
                encode_sandbox_id(&plan.id)
            );
            check(deadline)?;
            let response = before_deadline(deadline, async {
                self.platform_json_request(reqwest::Method::POST, route)
                    .timeout(OVERALL)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(completion)
                    .send()
                    .await
                    .map_err(network_error)
            })
            .await??;
            let value = before_deadline(deadline, self.archive_response(response)).await??;
            let completed = checked(deadline, parse_plan(&value, archive.len(), &origin))?;
            if !completed.ready || completed.id != plan.id || completed.region != plan.region {
                return checked(deadline, Err(Error::InvalidResponse));
            }
        }
        let response = before_deadline(deadline, async {
            self.platform_json_request(reqwest::Method::POST, format!("{}/images", self.base))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(image_body)
                .send()
                .await
                .map_err(network_error)
        })
        .await??;
        let id = before_deadline(deadline, self.decode_capture_id(response)).await??;
        check(deadline)?;
        Ok(ImageBuildAccepted { id })
    }

    async fn archive_response(
        &self,
        response: reqwest::Response,
    ) -> Result<serde_json::Value, Error> {
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_resource_json(response).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signed_destinations_preserve_path_and_query_and_match_origin() {
        let origin = trusted_origin("http://127.0.0.1:8080").unwrap();
        let raw = "http://127.0.0.1:8080/a%2Fb?q=a%2Fb&x=1";
        let url = signed_url(raw, &origin).unwrap();
        assert_eq!(url.as_str(), raw);
        for bad in [
            "http://127.0.0.1:8080/a/../b?q=x",
            "http://127.0.0.1:8081/a?q=x",
            "http://127.0.0.1:8080/a?",
            "http://127.0.0.1:8080/a?q=x#f",
            "http://user@127.0.0.1:8080/a?q=x",
            "http://127.0.0.1:8080/a b?q=x",
            "http://127.0.0.1:8080/a\\b?q=x",
            "http://127.0.0.1:8080?q=x",
        ] {
            assert!(signed_url(bad, &origin).is_err());
        }
    }

    #[test]
    fn plans_validate_all_parts_and_exact_coverage() {
        let origin = trusted_origin("http://127.0.0.1:8080").unwrap();
        let good = json!({"id":"a/雪", "region_id":" server ", "state":"uploading", "parts":[
            {"part_number":1,"bytes":2,"url":"http://127.0.0.1:8080/a?sig=one"},
            {"part_number":2,"bytes":3,"url":"http://127.0.0.1:8080/b?sig=two"}
        ]});
        let plan = parse_plan(&good, 5, &origin).unwrap();
        assert_eq!(plan.id, "a/雪");
        assert_eq!(plan.region, " server ");
        assert_eq!((plan.parts[1].start, plan.parts[1].end), (2, 5));
        let mut invalid = good.clone();
        invalid["parts"][1]["url"] = json!("http://127.0.0.1:8081/b?sig=two");
        assert!(parse_plan(&invalid, 5, &origin).is_err());
        for field in [json!(0), json!(2.0), json!(true), json!("2")] {
            let mut invalid = good.clone();
            invalid["parts"][1]["part_number"] = field;
            assert!(parse_plan(&invalid, 5, &origin).is_err());
        }
        assert!(parse_plan(&good, 6, &origin).is_err());
        for state in ["future", "ready"] {
            let mut invalid = good.clone();
            invalid["state"] = json!(state);
            assert!(parse_plan(&invalid, 5, &origin).is_err());
        }
        let ready = json!({"id":"x", "region_id":"r", "state":"ready", "parts":[]});
        assert!(parse_plan(&ready, 5, &origin).unwrap().ready);
    }

    #[test]
    fn options_and_errors_do_not_reveal_secrets() {
        let options = ImageContextBuildOptions {
            dockerfile: "secret-dockerfile",
            image: ImageBuildOptions {
                name: Some("secret-name"),
                ..Default::default()
            },
        };
        let debug = format!("{options:?}");
        assert_eq!(debug, "ImageContextBuildOptions([REDACTED])");
        let origin = trusted_origin("http://127.0.0.1:8080").unwrap();
        let error = signed_url("http://127.0.0.1:8080/a?secret#fragment", &origin).unwrap_err();
        assert!(!format!("{error:?} {error}").contains("secret"));
    }

    async fn request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        let end = loop {
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            assert!(data.len() < 70_000);
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8(data[..end].to_vec()).unwrap();
        let len: usize = head
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().unwrap())
            })
            .unwrap();
        while data.len() - end < len {
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
        }
        assert_eq!(data.len() - end, len);
        (head, data[end..].to_vec())
    }
    async fn reply(stream: &mut tokio::net::TcpStream, body: &str) {
        use tokio::io::AsyncWriteExt;
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        stream.write_all(response.as_bytes()).await.unwrap();
    }
    fn test_client(base: String) -> DaytonaClient {
        DaytonaClient::build(
            crate::DaytonaConfig {
                api_url: Some(base),
                api_key: Some("synthetic-key".into()),
            },
            Duration::from_secs(5),
            65536,
        )
        .unwrap()
    }
    async fn accept(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
        tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap()
            .0
    }
    async fn no_connection(listener: &tokio::net::TcpListener) {
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn ready_reuse_sends_digest_and_server_region_only() {
        let platform = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let storage = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = test_client(format!("http://{}/prefix", platform.local_addr().unwrap()));
        let origin = format!("http://{}", storage.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut first = accept(&platform).await;
            let (head, body) = request(&mut first).await;
            assert!(head.starts_with("POST /prefix/build-contexts HTTP/1.1"));
            assert!(head
                .to_ascii_lowercase()
                .contains("authorization: bearer synthetic-key"));
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                body,
                json!({"dockerfile":"Dockerfile","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"})
            );
            reply(
                &mut first,
                r#"{"id":"upload/雪","region_id":"server-region","state":"ready","parts":[]}"#,
            )
            .await;
            let mut second = accept(&platform).await;
            let (head, body) = request(&mut second).await;
            assert!(head.starts_with("POST /prefix/images HTTP/1.1"));
            assert!(!head.to_ascii_lowercase().contains("x-daytona-region"));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                json!({"context_upload_id":"upload/雪","region_id":"server-region"})
            );
            reply(&mut second, r#"{"id":"image"}"#).await;
            no_connection(&platform).await;
            no_connection(&storage).await;
        });
        let result = client
            .request_image_build_from_archive(
                Bytes::from_static(b"abc"),
                &origin,
                ImageContextBuildOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(result.expose_image_id(), "image");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ordered_upload_and_verified_completion() {
        let platform = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let storage = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", storage.local_addr().unwrap());
        let client = test_client(format!("http://{}/prefix", platform.local_addr().unwrap()));
        let storage_origin = origin.clone();
        let server = tokio::spawn(async move {
            let mut first = accept(&platform).await;
            request(&mut first).await;
            let declaration = json!({"id":"up/雪", "region_id":"r", "state":"uploading", "parts":[
                {"part_number":1,"bytes":2,"url":format!("{storage_origin}/a%2Fb?sig=one")},
                {"part_number":2,"bytes":3,"url":format!("{storage_origin}/two?sig=two")}]});
            reply(&mut first, &declaration.to_string()).await;
            for (target, expected) in [
                ("/a%2Fb?sig=one", &b"ab"[..]),
                ("/two?sig=two", &b"cde"[..]),
            ] {
                let mut socket = accept(&storage).await;
                let (head, body) = request(&mut socket).await;
                assert!(head.starts_with(&format!("PUT {target} HTTP/1.1")));
                let h = head.to_ascii_lowercase();
                for forbidden in [
                    "authorization:",
                    "x-daytona",
                    "cookie:",
                    "transfer-encoding:",
                ] {
                    assert!(!h.contains(forbidden));
                }
                assert_eq!(body, expected);
                reply(&mut socket, "").await;
            }
            let mut complete = accept(&platform).await;
            let (head, body) = request(&mut complete).await;
            assert!(
                head.starts_with("POST /prefix/build-contexts/up%2F%E9%9B%AA/complete HTTP/1.1")
            );
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                json!({"region_id":"r"})
            );
            reply(
                &mut complete,
                r#"{"id":"up/雪","region_id":"r","state":"ready","parts":[]}"#,
            )
            .await;
            let mut image = accept(&platform).await;
            let (head, body) = request(&mut image).await;
            assert!(head.starts_with("POST /prefix/images HTTP/1.1"));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                json!({"context_upload_id":"up/雪","region_id":"r","idle_expiry_seconds":-1,"cpu_arch":"arm64"})
            );
            reply(&mut image, r#"{"id":"image"}"#).await;
            no_connection(&platform).await;
            no_connection(&storage).await;
        });
        let options = ImageContextBuildOptions {
            image: ImageBuildOptions {
                idle_expiry_seconds: Some(-1),
                cpu_arch: Some(ImagePullArchitecture::Arm64),
                ..Default::default()
            },
            ..Default::default()
        };
        let result = client
            .request_image_build_from_archive(Bytes::from_static(b"abcde"), &origin, options)
            .await
            .unwrap();
        assert_eq!(result.expose_image_id(), "image");
        server.await.unwrap();
    }
    #[tokio::test]
    async fn expired_budget_precedes_validation_and_network() {
        let platform = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = test_client(format!("http://{}", platform.local_addr().unwrap()));
        let result = client
            .request_image_build_from_archive_with_budget(
                Bytes::new(),
                "not-an-origin",
                ImageContextBuildOptions::default(),
                Duration::ZERO,
            )
            .await;
        assert!(matches!(result, Err(Error::WaitTimeout)));
        no_connection(&platform).await;
    }
}
