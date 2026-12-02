//! One bounded volume list page, projected from wire data rather than a Python
//! `Volume` model. A listed status does not establish readiness, authorization,
//! consistency, or completeness; remote service behavior remains unverified.

use crate::{
    encode_sandbox_id, filesystem, network_error, python_strip, take_string, DaytonaClient, Error,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::io::{self, Write};

const CREATE_BODY_LIMIT: usize = 65_536;

/// Optional creation parameters. Omitted fields are left to the service.
#[derive(Default, Debug)]
pub struct CreateVolumeOptions {
    pub volume_type: Option<VolumeCreateType>,
    pub size_gib: Option<u32>,
}

/// The supported volume creation types; other service types are not modeled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VolumeCreateType {
    Disk,
    Bucket,
}

#[derive(Serialize)]
struct CreateVolumeBody<'a> {
    name: &'a str,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    volume_type: Option<VolumeCreateType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_gib: Option<u32>,
}

// Allocate at most the fixed limit, never an encoded copy proportional to input.
struct CappedCreateBody(Vec<u8>);

impl Write for CappedCreateBody {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > CREATE_BODY_LIMIT - self.0.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "body limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_create_body(name: &str, options: CreateVolumeOptions) -> Result<Vec<u8>, Error> {
    if python_strip(name).is_empty() {
        return Err(Error::InvalidConfig);
    }
    if options
        .size_gib
        .is_some_and(|size| !(1..=i32::MAX as u32).contains(&size))
    {
        return Err(Error::InvalidConfig);
    }
    let mut body = CappedCreateBody(Vec::with_capacity(CREATE_BODY_LIMIT));
    serde_json::to_writer(
        &mut body,
        &CreateVolumeBody {
            name,
            volume_type: options.volume_type,
            size_gib: options.size_gib,
        },
    )
    .map_err(|_| Error::InvalidConfig)?;
    Ok(body.0)
}

/// Optional pagination for one list request. An explicit empty cursor is sent.
#[derive(Default)]
pub struct ListVolumesOptions<'a> {
    pub cursor: Option<&'a str>,
    pub limit: Option<u16>,
}

impl fmt::Debug for ListVolumesOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListVolumesOptions([REDACTED])")
    }
}

/// A partial page; accessors deliberately expose potentially sensitive data.
pub struct VolumeListPage {
    items: Vec<VolumeSummary>,
    next_cursor: Option<String>,
}

impl fmt::Debug for VolumeListPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VolumeListPage([REDACTED])")
    }
}

impl VolumeListPage {
    pub(crate) fn into_parts(self) -> (Vec<VolumeSummary>, Option<String>) {
        (self.items, self.next_cursor)
    }

    /// Returns the ordered items, including duplicates.
    pub fn expose_items(&self) -> &[VolumeSummary] {
        &self.items
    }

    /// Returns the exact cursor, including an explicit empty string.
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}

/// Six required raw wire strings, not a complete Python volume model.
/// Optional and additional fields are discarded; status and type are not normalized.
pub struct VolumeSummary {
    id: String,
    name: String,
    status: String,
    volume_type: String,
    created_at: String,
    updated_at: String,
}

impl fmt::Debug for VolumeSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VolumeSummary([REDACTED])")
    }
}

impl VolumeSummary {
    /// Exposes the volume ID.
    pub fn expose_id(&self) -> &str {
        &self.id
    }

    /// Exposes the name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }

    /// Exposes the raw status, including unrecognized values.
    pub fn expose_status(&self) -> &str {
        &self.status
    }

    /// Exposes the raw volume type, including unrecognized values.
    pub fn expose_volume_type(&self) -> &str {
        &self.volume_type
    }

    /// Exposes the exact validated creation timestamp.
    pub fn expose_created_at(&self) -> &str {
        &self.created_at
    }

    /// Exposes the exact validated update timestamp.
    pub fn expose_updated_at(&self) -> &str {
        &self.updated_at
    }
}

/// Lazy iteration over partial volume projections, not a consistent snapshot.
///
/// Only one page is buffered, but the history of distinct cursors is unbounded.
/// A repeated nonempty cursor produces a cycle error, unlike Python's silent stop.
/// Dropping a pending `next` permits retrying the same cursor; it does not
/// guarantee cancellation of transmitted service work. Each request retains its
/// existing timeout and response bounds; there is no overall iteration deadline.
pub struct VolumeIterator {
    client: DaytonaClient,
    cursor: Option<String>,
    limit: Option<u16>,
    seen: HashSet<String>,
    items: VecDeque<VolumeSummary>,
    phase: VolumeIterPhase,
}

enum VolumeIterPhase {
    Fetch,
    Page(Option<String>),
    Done,
}

impl fmt::Debug for VolumeIterator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VolumeIterator([REDACTED])")
    }
}

impl VolumeIterator {
    /// Returns the next item, fetching only after the buffered page is drained.
    /// An error is returned once; subsequent calls return `Ok(None)`.
    pub async fn next(&mut self) -> Result<Option<VolumeSummary>, Error> {
        loop {
            if let Some(item) = self.items.pop_front() {
                return Ok(Some(item));
            }
            match &mut self.phase {
                VolumeIterPhase::Done => return Ok(None),
                VolumeIterPhase::Page(cursor) => match cursor.take() {
                    None => self.phase = VolumeIterPhase::Done,
                    Some(cursor) if cursor.is_empty() => self.phase = VolumeIterPhase::Done,
                    Some(cursor) if !self.seen.insert(cursor.clone()) => {
                        self.phase = VolumeIterPhase::Done;
                        return Err(Error::PaginationCycle);
                    }
                    Some(cursor) => {
                        self.cursor = Some(cursor);
                        self.phase = VolumeIterPhase::Fetch;
                    }
                },
                VolumeIterPhase::Fetch => {
                    // Do not consume the cursor or change phase across the await:
                    // dropping this future leaves the request ready to retry.
                    match self
                        .client
                        .list_volumes(ListVolumesOptions {
                            cursor: self.cursor.as_deref(),
                            limit: self.limit,
                        })
                        .await
                    {
                        Ok(page) => {
                            self.items = page.items.into();
                            self.phase = VolumeIterPhase::Page(page.next_cursor);
                        }
                        Err(error) => {
                            self.phase = VolumeIterPhase::Done;
                            return Err(error);
                        }
                    }
                }
            }
        }
    }
}

impl DaytonaClient {
    /// Sends one explicit volume creation request and returns a partial acknowledgement.
    ///
    /// No lookup, retry, wait, mount, or cleanup is performed. The service may
    /// create a volume and incur costs even if this call fails or is cancelled;
    /// blind replay is unsafe. A successful acknowledgement does not prove
    /// readiness, availability, authorization, or durability. Server behavior
    /// and defaults have not been verified. The summary's accessors deliberately
    /// expose potentially sensitive strings.
    pub async fn create_volume(
        &self,
        name: &str,
        options: CreateVolumeOptions,
    ) -> Result<VolumeSummary, Error> {
        let body = encode_create_body(name, options)?;
        let response = self
            .platform_json_request(reqwest::Method::POST, format!("{}/volumes", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let summary = parse_volume_summary(self.decode_resource_json(response).await?)?;
        if python_strip(summary.expose_id()).is_empty() {
            return Err(Error::InvalidResponse);
        }
        Ok(summary)
    }

    /// Reads a volume by name or ID with one request and no create-on-404.
    ///
    /// The result is a partial wire projection, not the full Python volume model.
    /// Its accessors intentionally expose sensitive strings; optional fields are
    /// discarded and unknown status and type strings remain unchanged. A returned
    /// ID can differ from the reference. This does not establish remote resolution,
    /// authorization, readiness, consistency, or accessibility.
    pub async fn get_volume(&self, name_or_id: &str) -> Result<VolumeSummary, Error> {
        self.get_volume_impl(name_or_id, false).await
    }

    /// Reads a volume with server-side ID-only resolution in one request.
    ///
    /// This does not validate ID syntax or require the returned ID to match.
    /// The partial projection's accessors intentionally expose sensitive strings;
    /// optional fields are discarded and unknown status and type remain raw.
    /// No creation, retry, or follow-up is performed, and remote resolution,
    /// authorization, readiness, consistency, and accessibility are unverified.
    pub async fn get_volume_by_id(&self, volume_id: &str) -> Result<VolumeSummary, Error> {
        self.get_volume_impl(volume_id, true).await
    }

    async fn get_volume_impl(
        &self,
        reference: &str,
        id_only: bool,
    ) -> Result<VolumeSummary, Error> {
        let url = format!("{}{}", self.base, get_route(reference, id_only)?);
        parse_volume_summary(self.read_resource_json(url).await?)
    }

    /// Requests deletion by name or ID with one bodyless platform request.
    ///
    /// This destructive operation does not look up, wait for, confirm, or retry
    /// deletion. An acknowledgement does not prove deletion, erasure, or cessation
    /// of costs. An error or cancellation may follow remote deletion; reconcile
    /// deliberately before replaying. Remote authorization and effects are unverified.
    pub async fn request_volume_delete(&self, name_or_id: &str) -> Result<(), Error> {
        self.request_volume_delete_impl(name_or_id, false).await
    }

    /// Requests deletion using server-side ID-only resolution.
    ///
    /// ID syntax is not checked locally. Like [`Self::request_volume_delete`],
    /// this sends one request without waiting or confirmation; a failed or
    /// cancelled call can still have initiated deletion, so do not blindly replay.
    pub async fn request_volume_delete_by_id(&self, volume_id: &str) -> Result<(), Error> {
        self.request_volume_delete_impl(volume_id, true).await
    }

    async fn request_volume_delete_impl(
        &self,
        reference: &str,
        id_only: bool,
    ) -> Result<(), Error> {
        if python_strip(reference).is_empty() || reference == "." || reference == ".." {
            return Err(Error::InvalidConfig);
        }
        let mut url = format!("{}/volumes/{}", self.base, encode_sandbox_id(reference));
        if id_only {
            url.push_str("?id_only=true");
        }
        let response = self
            .platform_json_request(reqwest::Method::DELETE, url)
            .send()
            .await
            .map_err(network_error)?;
        filesystem::consume_write_ack(response).await
    }

    /// Constructs an owned, lazy volume iterator without validation or I/O.
    ///
    /// Results are partial wire projections and do not prove remote readiness,
    /// authorization, completeness, or consistency.
    pub fn iter_volumes(&self, options: ListVolumesOptions<'_>) -> VolumeIterator {
        let cursor = options.cursor.map(str::to_owned);
        let mut seen = HashSet::new();
        if let Some(cursor) = &cursor {
            seen.insert(cursor.clone());
        }
        VolumeIterator {
            client: self.clone(),
            cursor,
            limit: options.limit,
            seen,
            items: VecDeque::new(),
            phase: VolumeIterPhase::Fetch,
        }
    }

    /// Lists one partial page with no automatic follow-up, fallback, or retry.
    /// Listing is not proof of readiness, authorization, consistency, or completeness.
    pub async fn list_volumes(
        &self,
        options: ListVolumesOptions<'_>,
    ) -> Result<VolumeListPage, Error> {
        let route = list_route(options)?;
        let url = format!("{}{route}", self.base);
        parse_volume_page(self.read_resource_json(url).await?)
    }
}

pub(crate) fn get_route(reference: &str, id_only: bool) -> Result<String, Error> {
    if python_strip(reference).is_empty() || reference == "." || reference == ".." {
        return Err(Error::InvalidConfig);
    }
    let mut route = format!("/volumes/{}", encode_sandbox_id(reference));
    if id_only {
        route.push_str("?id_only=true");
    }
    Ok(route)
}

pub(crate) fn list_route(options: ListVolumesOptions<'_>) -> Result<String, Error> {
    if options
        .limit
        .is_some_and(|limit| !(1..=200).contains(&limit))
    {
        return Err(Error::InvalidListLimit);
    }

    let mut url = String::from("/volumes");
    let mut separator = '?';
    let mut add = |key: &str, value: &str| {
        url.push(separator);
        separator = '&';
        url.push_str(key);
        url.push('=');
        url.push_str(&encode_sandbox_id(value).replace("%20", "+"));
    };
    if let Some(cursor) = options.cursor {
        add("cursor", cursor);
    }
    if let Some(limit) = options.limit {
        add("limit", &limit.to_string());
    }

    Ok(url)
}

pub(crate) fn parse_volume_page(value: Value) -> Result<VolumeListPage, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = object.remove("volumes") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }
    let next_cursor = match object.remove("next_cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) => Some(cursor),
        _ => return Err(Error::InvalidResponse),
    };
    let items = items
        .into_iter()
        .map(parse_volume_summary)
        .collect::<Result<_, _>>()?;
    Ok(VolumeListPage { items, next_cursor })
}

pub(crate) fn parse_volume_summary(value: Value) -> Result<VolumeSummary, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let id = take_string(&mut object, "id")?;
    let name = take_string(&mut object, "name")?;
    let status = take_string(&mut object, "status")?;
    let volume_type = take_string(&mut object, "type")?;
    let created_at = take_string(&mut object, "created_at")?;
    let updated_at = take_string(&mut object, "updated_at")?;
    if !filesystem::valid_file_timestamp(&created_at)
        || !filesystem::valid_file_timestamp(&updated_at)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(VolumeSummary {
        id,
        name,
        status,
        volume_type,
        created_at,
        updated_at,
    })
}

#[cfg(test)]
mod create_tests {
    use super::*;
    use crate::DaytonaConfig;
    use std::{future::Future, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    const KEY: &str = "secret-create-key";
    const ITEM: &str = r#"{"id":"  secret-id  ","name":"secret-name","status":"future-state","type":"future-type","created_at":"2024-02-29T00:00:00Z","updated_at":"2024-03-01T00:00:00Z","optional":"secret-extra"}"#;

    async fn setup() -> (TcpListener, String, DaytonaClient) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/prefix", listener.local_addr().unwrap());
        let client = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some(KEY.into()),
                api_url: Some(url.clone()),
            },
            Duration::from_secs(2),
            1_000_000,
        )
        .unwrap();
        (listener, url, client)
    }

    async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let n = timeout(Duration::from_secs(2), stream.read(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buffer[..n]);
            if let Some(end) = data.windows(4).position(|part| part == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&data[..end]).unwrap();
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                if data.len() >= end + 4 + length {
                    return data;
                }
            }
        }
    }

    async fn no_extra(listener: &TcpListener) {
        assert!(timeout(Duration::from_millis(40), listener.accept())
            .await
            .is_err());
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

    async fn exchange(wire: Vec<u8>, cap: usize) -> Result<VolumeSummary, Error> {
        let (listener, url, _) = setup().await;
        let client = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some(KEY.into()),
                api_url: Some(url.clone()),
            },
            Duration::from_secs(2),
            cap,
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut stream).await;
            stream.write_all(&wire).await.unwrap();
            no_extra(&listener).await;
        });
        let result = client
            .create_volume("secret-input", CreateVolumeOptions::default())
            .await;
        if let Err(error) = &result {
            for text in [format!("{error}"), format!("{error:?}")] {
                assert!(!text.contains("secret"));
                assert!(!text.contains(&url));
            }
        }
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn requests_are_ordered_bounded_and_isolated() {
        let (listener1, _, client1) = setup().await;
        let (listener2, url2, _) = setup().await;
        let client2 = DaytonaClient::new(DaytonaConfig {
            api_key: Some("secret-other-key".into()),
            api_url: Some(url2),
        })
        .unwrap();
        let serve = |listener: TcpListener| {
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                stream
                    .write_all(&response(
                        201,
                        "Content-Type: application/json\r\n",
                        ITEM.as_bytes(),
                    ))
                    .await
                    .unwrap();
                no_extra(&listener).await;
                request
            })
        };
        let s1 = serve(listener1);
        let s2 = serve(listener2);
        let name = " 雪\"\\\n\u{1} ";
        let (first, second) = tokio::join!(
            client1.create_volume(
                name,
                CreateVolumeOptions {
                    volume_type: Some(VolumeCreateType::Bucket),
                    size_gib: Some(1)
                }
            ),
            client2.create_volume(
                "other",
                CreateVolumeOptions {
                    volume_type: Some(VolumeCreateType::Disk),
                    size_gib: Some(i32::MAX as u32)
                }
            )
        );
        let volume = first.unwrap();
        assert_eq!(volume.expose_id(), "  secret-id  ");
        assert_eq!(volume.expose_name(), "secret-name");
        assert_eq!(volume.expose_status(), "future-state");
        assert_eq!(volume.expose_volume_type(), "future-type");
        assert_eq!(volume.expose_created_at(), "2024-02-29T00:00:00Z");
        assert_eq!(volume.expose_updated_at(), "2024-03-01T00:00:00Z");
        assert!(!format!("{volume:?}").contains("secret"));
        second.unwrap();
        let first = String::from_utf8(s1.await.unwrap()).unwrap();
        let second = String::from_utf8(s2.await.unwrap()).unwrap();
        for (wire, key) in [(&first, KEY), (&second, "secret-other-key")] {
            assert!(wire.starts_with("POST /prefix/volumes HTTP/1.1\r\n"));
            let (headers, _) = wire.split_once("\r\n\r\n").unwrap();
            let headers = headers.to_ascii_lowercase();
            for header in [
                format!("authorization: bearer {key}"),
                "accept: application/json".into(),
                "accept-encoding: identity".into(),
                "content-type: application/json".into(),
                "x-daytona-source: sdk-rust".into(),
                format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
                format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
            ] {
                assert!(headers.contains(&header), "missing {header}");
            }
            assert!(!headers.contains("idempotency"));
        }
        let body = first.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(
            body,
            "{\"name\":\" 雪\\\"\\\\\\n\\u0001 \",\"type\":\"bucket\",\"size_gib\":1}"
        );
        assert_eq!(serde_json::from_str::<Value>(body).unwrap()["name"], name);
        assert_eq!(
            second.split_once("\r\n\r\n").unwrap().1,
            "{\"name\":\"other\",\"type\":\"disk\",\"size_gib\":2147483647}"
        );
    }

    #[tokio::test]
    async fn preflight_first_poll_and_serialized_limit() {
        let (listener, _, client) = setup().await;
        for (name, size) in [
            ("", None),
            ("\u{1c}\u{1d}\u{1e}\u{1f}", None),
            (" ", Some(0)),
            ("valid", Some(0)),
            ("valid", Some(i32::MAX as u32 + 1)),
        ] {
            let mut future = Box::pin(client.create_volume(
                name,
                CreateVolumeOptions {
                    volume_type: None,
                    size_gib: size,
                },
            ));
            let result = std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
                std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
                std::task::Poll::Pending => panic!("preflight did not finish on first poll"),
            })
            .await;
            assert_eq!(result.unwrap_err(), Error::InvalidConfig);
        }
        // Ten bytes of object syntax plus escaped quotes (two bytes each).
        let exact = "\"".repeat((CREATE_BODY_LIMIT - 11) / 2) + "x";
        let encoded = encode_create_body(&exact, CreateVolumeOptions::default()).unwrap();
        assert_eq!(encoded.len(), CREATE_BODY_LIMIT);
        assert_eq!(
            encode_create_body(&(exact + "x"), CreateVolumeOptions::default()).unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(
            encode_create_body(&"x".repeat(2_000_000), CreateVolumeOptions::default()).unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(
            encode_create_body("v", CreateVolumeOptions::default()).unwrap(),
            br#"{"name":"v"}"#
        );
        no_extra(&listener).await;
    }

    #[tokio::test]
    async fn strict_responses_and_create_only_blank_id() {
        for id in ["", " ", "\u{1c}\u{1d}\u{1e}\u{1f}"] {
            let mut item: Value = serde_json::from_str(ITEM).unwrap();
            item["id"] = id.into();
            let error = exchange(
                response(
                    200,
                    "Content-Type: application/json\r\n",
                    item.to_string().as_bytes(),
                ),
                1_000_000,
            )
            .await
            .unwrap_err();
            assert_eq!(error, Error::InvalidResponse);
        }
        for field in ["id", "name", "status", "type", "created_at", "updated_at"] {
            for val in [None, Some(Value::Null), Some(Value::Bool(false))] {
                let mut item: Value = serde_json::from_str(ITEM).unwrap();
                let object = item.as_object_mut().unwrap();
                if let Some(val) = val {
                    object.insert(field.into(), val);
                } else {
                    object.remove(field);
                }
                assert_eq!(
                    exchange(
                        response(
                            200,
                            "Content-Type: application/json\r\n",
                            item.to_string().as_bytes()
                        ),
                        1_000_000
                    )
                    .await
                    .unwrap_err(),
                    Error::InvalidResponse
                );
            }
        }
        for body in [
            "[]",
            "null",
            "{}",
            "{\"a\":1,\"a\":2}",
            "{\"nested\":{\"x\":1,\"x\":2}}",
            "{} trailing",
            "\"bad\"",
        ] {
            assert_eq!(
                exchange(
                    response(202, "Content-Type: application/json\r\n", body.as_bytes()),
                    1_000_000
                )
                .await
                .unwrap_err(),
                Error::InvalidResponse
            );
        }
        let mut item: Value = serde_json::from_str(ITEM).unwrap();
        item["updated_at"] = "not-a-timestamp".into();
        assert_eq!(
            exchange(
                response(
                    200,
                    "Content-Type: application/json\r\n",
                    item.to_string().as_bytes()
                ),
                1_000_000
            )
            .await
            .unwrap_err(),
            Error::InvalidResponse
        );
        for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
            assert_eq!(exchange(response(200, headers, ITEM.as_bytes()), 1_000_000).await.unwrap_err(), Error::InvalidResponse);
        }
        for headers in [
            "Content-Type: application/json\r\n",
            "Content-Type: application/problem+json\r\nContent-Encoding: Identity\r\n",
        ] {
            assert!(exchange(response(202, headers, ITEM.as_bytes()), 1_000_000)
                .await
                .is_ok());
        }
        assert_eq!(
            exchange(
                response(200, "Content-Type: application/json\r\n", &[0xff]),
                1_000_000
            )
            .await
            .unwrap_err(),
            Error::InvalidResponse
        );
        assert_eq!(
            exchange(
                response(200, "Content-Type: application/json\r\n", ITEM.as_bytes()),
                ITEM.len() - 1
            )
            .await
            .unwrap_err(),
            Error::ResponseTooLarge
        );
        assert!(exchange(
            response(200, "Content-Type: application/json\r\n", ITEM.as_bytes()),
            ITEM.len()
        )
        .await
        .is_ok());
        let exact = format!("{ITEM}{}", " ".repeat(CREATE_BODY_LIMIT - ITEM.len()));
        assert!(exchange(
            response(200, "Content-Type: application/json\r\n", exact.as_bytes()),
            1_000_000
        )
        .await
        .is_ok());
        assert_eq!(
            exchange(
                response(
                    200,
                    "Content-Type: application/json\r\n",
                    format!("{exact} ").as_bytes()
                ),
                1_000_000
            )
            .await
            .unwrap_err(),
            Error::ResponseTooLarge
        );
    }

    #[tokio::test]
    async fn exact_request_limit_and_lookup_no_create() {
        let (listener, _, client) = setup().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            let offset = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            assert_eq!(request.len() - offset, CREATE_BODY_LIMIT);
            stream
                .write_all(&response(
                    201,
                    "Content-Type: application/json\r\n",
                    ITEM.as_bytes(),
                ))
                .await
                .unwrap();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                assert!(request.starts_with(b"GET /prefix/volumes/"));
                stream
                    .write_all(&response(404, "", b"secret-body"))
                    .await
                    .unwrap();
            }
            no_extra(&listener).await;
        });
        let name = "\"".repeat((CREATE_BODY_LIMIT - 11) / 2) + "x";
        client
            .create_volume(&name, CreateVolumeOptions::default())
            .await
            .unwrap();
        assert_eq!(
            client.get_volume("missing").await.unwrap_err(),
            Error::HttpStatus { status: 404 }
        );
        assert_eq!(
            client.get_volume_by_id("missing").await.unwrap_err(),
            Error::HttpStatus { status: 404 }
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn status_precedes_headers_and_body_and_redirect_is_not_followed() {
        for status in [403, 409, 302] {
            let (listener, _, client) = setup().await;
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let location = target.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_request(&mut stream).await;
                stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nLocation: http://{location}/secret\r\nContent-Length: 1000\r\n\r\n").as_bytes()).await.unwrap();
                let mut byte = [0];
                let closed = timeout(Duration::from_secs(1), stream.read(&mut byte))
                    .await
                    .unwrap();
                assert!(matches!(closed, Ok(0) | Err(_)));
                no_extra(&listener).await;
                no_extra(&target).await;
            });
            let error = timeout(
                Duration::from_millis(500),
                client.create_volume("secret", CreateVolumeOptions::default()),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(error, Error::HttpStatus { status });
            assert!(!format!("{error:?} {error}").contains("secret"));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn body_timeout_and_cancellation_stop_local_io() {
        for cancel in [false, true] {
            let (listener, url, _) = setup().await;
            let client = DaytonaClient::build(
                DaytonaConfig {
                    api_key: Some(KEY.into()),
                    api_url: Some(url),
                },
                Duration::from_millis(150),
                1_000_000,
            )
            .unwrap();
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_request(&mut stream).await;
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
                seen_tx.send(()).unwrap();
                let mut byte = [0];
                let closed = timeout(Duration::from_secs(2), stream.read(&mut byte))
                    .await
                    .unwrap();
                assert!(matches!(closed, Ok(0) | Err(_)));
                no_extra(&listener).await;
            });
            let task = tokio::spawn(async move {
                client
                    .create_volume("secret", CreateVolumeOptions::default())
                    .await
            });
            seen_rx.await.unwrap();
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                let err = task.await.unwrap().unwrap_err();
                assert_eq!(err, Error::Timeout);
                assert!(!format!("{err:?} {err}").contains("secret"));
            }
            server.await.unwrap();
        }
    }
}

#[cfg(test)]
mod delete_tests {
    use crate::{DaytonaClient, DaytonaConfig, Error};
    use std::{future::Future, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    #[tokio::test]
    async fn delete_validates_on_first_poll_without_io() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some("synthetic-key".into()),
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
        })
        .unwrap();
        for reference in ["", " ", "\u{1c}\u{1d}\u{1e}\u{1f}", ".", ".."] {
            for id_only in [false, true] {
                let mut future = Box::pin(async {
                    if id_only {
                        client.request_volume_delete_by_id(reference).await
                    } else {
                        client.request_volume_delete(reference).await
                    }
                });
                let result = std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
                    std::task::Poll::Pending => panic!("preflight did not finish on first poll"),
                })
                .await;
                assert_eq!(result.unwrap_err(), Error::InvalidConfig);
            }
        }
        assert!(timeout(Duration::from_millis(40), listener.accept())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn delete_sends_encoded_bodyless_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some("synthetic-key".into()),
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
        })
        .unwrap();
        let server = tokio::spawn(async move {
            for suffix in ["", "?id_only=true"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&buf[..n]);
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with(&format!("DELETE /prefix/volumes/%20a%2F%25%2B%3F%23%E9%9B%AA%01%20{suffix} HTTP/1.1\r\n")));
                let (headers, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(body.is_empty());
                let headers = headers.to_ascii_lowercase();
                for header in [
                    "authorization: bearer synthetic-key".to_owned(),
                    "accept: application/json".to_owned(),
                    "accept-encoding: identity".to_owned(),
                    "x-daytona-source: sdk-rust".to_owned(),
                    format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
                    format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
                ] {
                    assert!(headers.lines().any(|line| line == header));
                }
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            assert!(timeout(Duration::from_millis(40), listener.accept())
                .await
                .is_err());
        });
        client
            .request_volume_delete(" a/%+?#雪\u{1} ")
            .await
            .unwrap();
        client
            .request_volume_delete_by_id(" a/%+?#雪\u{1} ")
            .await
            .unwrap();
        server.await.unwrap();
    }
}
