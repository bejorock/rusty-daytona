//! Bounded, partial image projections; these are not full Python image models.
//! Optional model fields are discarded and unknown retention values are rejected.
use crate::{encode_sandbox_id, filesystem, python_strip, take_string, DaytonaClient, Error};
use serde_json::{Map, Value};
use std::{fmt, sync::atomic::Ordering, time::Duration};

mod iteration;
pub use iteration::ImageIterator;

/// Bounded local observation budget and completion-to-next-request interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitImageOptions {
    pub timeout: Duration,
    pub poll_interval: Duration,
}

impl Default for WaitImageOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1),
        }
    }
}

pub(crate) fn validate_wait_image_options(options: &WaitImageOptions) -> Result<(), Error> {
    if !(Duration::from_millis(1)..=Duration::from_secs(24 * 60 * 60)).contains(&options.timeout)
        || !(Duration::from_millis(200)..=Duration::from_secs(60)).contains(&options.poll_interval)
    {
        return Err(Error::InvalidWaitOptions);
    }
    Ok(())
}

pub(crate) fn validate_image_reference(image_id: &str) -> Result<(), Error> {
    if image_id == "search"
        || python_strip(image_id).is_empty()
        || image_id == "."
        || image_id == ".."
    {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

/// Filters for a single search page. Supplied strings, including empty strings, are sent unchanged.
#[derive(Default)]
pub struct ListImagesOptions<'a> {
    pub cursor: Option<&'a str>,
    pub limit: Option<u16>,
    pub anonymous: bool,
    pub platform: Option<ImagePlatformFilter>,
    pub sandbox_id: Option<&'a str>,
    pub name: Option<&'a str>,
}
impl fmt::Debug for ListImagesOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListImagesOptions([REDACTED])")
    }
}
/// Restrict search to project or platform images, or explicitly include both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImagePlatformFilter {
    ProjectOnly,
    PlatformOnly,
    Any,
}

/// A partial page. Accessors expose potentially sensitive server data.
pub struct ImageSearchPage {
    items: Vec<ImageSummary>,
    next_cursor: Option<String>,
}
impl fmt::Debug for ImageSearchPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageSearchPage([REDACTED])")
    }
}
impl ImageSearchPage {
    pub(crate) fn into_parts(self) -> (Vec<ImageSummary>, Option<String>) {
        (self.items, self.next_cursor)
    }

    /// Returns ordered items, including duplicates.
    pub fn expose_items(&self) -> &[ImageSummary] {
        &self.items
    }
    /// Returns the exact cursor, including an empty cursor.
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}

/// Selected image fields, retaining exact wire strings. Not a complete model.
pub struct ImageSummary {
    id: String,
    name: Option<String>,
    status: String,
    sandbox_class: String,
    origin: String,
    retention: String,
    region_id: String,
    region_ids: Vec<String>,
    created_at: String,
    updated_at: String,
    format_version: i32,
    anonymous: bool,
    format_outdated: bool,
    platform: bool,
    default: bool,
    deprecated: bool,
}
impl fmt::Debug for ImageSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageSummary([REDACTED])")
    }
}
impl ImageSummary {
    /// Exposes the ID.
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    /// Exposes the optional name.
    pub fn expose_name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    /// Exposes the raw status.
    pub fn expose_status(&self) -> &str {
        &self.status
    }
    /// Exposes the raw class.
    pub fn expose_sandbox_class(&self) -> &str {
        &self.sandbox_class
    }
    /// Exposes the raw origin.
    pub fn expose_origin(&self) -> &str {
        &self.origin
    }
    /// Exposes the retention string.
    pub fn expose_retention(&self) -> &str {
        &self.retention
    }
    /// Exposes the home region.
    pub fn expose_region_id(&self) -> &str {
        &self.region_id
    }
    /// Exposes the ordered regions.
    pub fn expose_region_ids(&self) -> &[String] {
        &self.region_ids
    }
    /// Exposes the exact creation timestamp.
    pub fn expose_created_at(&self) -> &str {
        &self.created_at
    }
    /// Exposes the exact update timestamp.
    pub fn expose_updated_at(&self) -> &str {
        &self.updated_at
    }
    /// Returns the signed format version.
    pub fn format_version(&self) -> i32 {
        self.format_version
    }
    /// Returns the anonymous flag.
    pub fn is_anonymous(&self) -> bool {
        self.anonymous
    }
    /// Returns the format-outdated flag.
    pub fn is_format_outdated(&self) -> bool {
        self.format_outdated
    }
    /// Returns the platform flag.
    pub fn is_platform(&self) -> bool {
        self.platform
    }
    /// Returns the default flag.
    pub fn is_default(&self) -> bool {
        self.default
    }
    /// Returns the deprecated flag.
    pub fn is_deprecated(&self) -> bool {
        self.deprecated
    }
}
impl DaytonaClient {
    /// Reads one image page with cached search/list capability fallback.
    /// No automatic pagination or general retry is performed. Results do not
    /// prove index completeness, consistency or live authorization.
    pub async fn list_images(
        &self,
        options: ListImagesOptions<'_>,
    ) -> Result<ImageSearchPage, Error> {
        validate_list_options(&options)?;
        let list = self.image_list_mode.load(Ordering::SeqCst);
        let query = list_query(options);
        let route = if list { "/images" } else { "/images/search" };
        let mut response = self
            .response(format!("{}{route}{query}", self.base))
            .await?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let fallback = match (list, status) {
                (false, 404) => true,
                (false, 501) => self.has_code(&mut response, "SEARCH_NOT_CONFIGURED").await,
                (true, 410) => self.has_code(&mut response, "GONE").await,
                _ => false,
            };
            if !fallback {
                return Err(Error::HttpStatus { status });
            }
            drop(response);
            self.image_list_mode.store(!list, Ordering::SeqCst);
            let route = if list { "/images/search" } else { "/images" };
            response = self
                .response(format!("{}{route}{query}", self.base))
                .await?;
            if !response.status().is_success() {
                return Err(Error::HttpStatus {
                    status: response.status().as_u16(),
                });
            }
        }
        parse_page(self.decode_image_json(response, true).await?)
    }
    /// Reads one image by opaque ID or alias, without readiness waiting or follow-up.
    pub async fn get_image(&self, image_id: &str) -> Result<ImageSummary, Error> {
        validate_image_reference(image_id)?;
        self.get_image_validated(image_id).await
    }

    async fn get_image_validated(&self, image_id: &str) -> Result<ImageSummary, Error> {
        let value = self
            .read_image_json(
                format!("{}/images/{}", self.base, encode_sandbox_id(image_id)),
                false,
            )
            .await?;
        let result = parse_summary(value);
        #[cfg(test)]
        if let Some(observer) = &self.image_projection_observer {
            observer.advance_clock();
        }
        result
    }

    /// Observe settlement using bounded ordinary GETs, not Python server holds.
    /// Exact ready, failed and error statuses are returned as data; only ready
    /// indicates readiness. Completion-spaced polling differs from Python's
    /// start-spaced polling. This partial projection proves neither readiness
    /// at the present instant nor authorization. Dropping the future stops
    /// local polling but cannot undo an already transmitted request.
    pub async fn wait_image_settled(
        &self,
        image_id: &str,
        options: WaitImageOptions,
    ) -> Result<ImageSummary, Error> {
        validate_image_reference(image_id)?;
        validate_wait_image_options(&options)?;
        let deadline = tokio::time::Instant::now()
            .checked_add(options.timeout)
            .ok_or(Error::InvalidWaitOptions)?;
        #[cfg(test)]
        if let Some(observer) = &self.image_projection_observer {
            *observer.deadline.lock().unwrap() = Some(deadline);
        }
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let summary = crate::before_deadline(deadline, self.get_image_validated(image_id))
                .await
                .map_err(|error| match error {
                    Error::WaitTimeout => Error::Timeout,
                    other => other,
                })??;
            if matches!(summary.expose_status(), "ready" | "failed" | "error") {
                return Ok(summary);
            }
            let wake = tokio::time::Instant::now()
                .checked_add(options.poll_interval)
                .unwrap_or(deadline)
                .min(deadline);
            #[cfg(test)]
            if let Some(observer) = &self.wait_sleep_observer {
                let _ = observer.send(tokio::time::Instant::now());
            }
            tokio::time::sleep_until(wake).await;
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
        }
    }
}
pub(crate) fn validate_list_options(options: &ListImagesOptions<'_>) -> Result<(), Error> {
    if options.limit.is_some_and(|n| !(1..=200).contains(&n)) {
        return Err(Error::InvalidListLimit);
    }
    Ok(())
}

pub(crate) fn list_query(options: ListImagesOptions<'_>) -> String {
    let mut query = String::new();
    let mut add = |key: &str, value: &str| {
        query.push(if query.is_empty() { '?' } else { '&' });
        query.push_str(key);
        query.push('=');
        query.push_str(&encode_sandbox_id(value).replace("%20", "+"));
    };
    if let Some(v) = options.cursor {
        add("cursor", v);
    }
    if let Some(v) = options.limit {
        add("limit", &v.to_string());
    }
    add(
        "anonymous",
        if options.anonymous { "true" } else { "false" },
    );
    if let Some(v) = options.platform {
        add(
            "platform",
            match v {
                ImagePlatformFilter::ProjectOnly => "false",
                ImagePlatformFilter::PlatformOnly => "true",
                ImagePlatformFilter::Any => "any",
            },
        );
    }
    if let Some(v) = options.sandbox_id {
        add("sandbox_id", v);
    }
    if let Some(v) = options.name {
        add("name", v);
    }
    query
}
pub(crate) fn parse_page(value: Value) -> Result<ImageSearchPage, Error> {
    let Value::Object(mut obj) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = obj.remove("images") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }
    let next_cursor = match obj.remove("next_cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        _ => return Err(Error::InvalidResponse),
    };
    let items = items
        .into_iter()
        .map(parse_summary)
        .collect::<Result<_, _>>()?;
    Ok(ImageSearchPage { items, next_cursor })
}
fn take_bool(object: &mut Map<String, Value>, key: &str) -> Result<bool, Error> {
    match object.remove(key) {
        Some(Value::Bool(v)) => Ok(v),
        _ => Err(Error::InvalidResponse),
    }
}
pub(crate) fn parse_summary(value: Value) -> Result<ImageSummary, Error> {
    let Value::Object(mut obj) = value else {
        return Err(Error::InvalidResponse);
    };
    let id = take_string(&mut obj, "id")?;
    let name = match obj.remove("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(v)) => Some(v),
        _ => return Err(Error::InvalidResponse),
    };
    let status = take_string(&mut obj, "status")?;
    let sandbox_class = take_string(&mut obj, "class")?;
    let origin = take_string(&mut obj, "origin")?;
    let retention = take_string(&mut obj, "retention")?;
    if !matches!(
        retention.as_str(),
        "permanent" | "idle" | "unknown_default_open_api"
    ) {
        return Err(Error::InvalidResponse);
    }
    let region_id = take_string(&mut obj, "region_id")?;
    let Some(Value::Array(regions)) = obj.remove("region_ids") else {
        return Err(Error::InvalidResponse);
    };
    let region_ids = regions
        .into_iter()
        .map(|v| match v {
            Value::String(s) => Ok(s),
            _ => Err(Error::InvalidResponse),
        })
        .collect::<Result<_, _>>()?;
    let created_at = take_string(&mut obj, "created_at")?;
    let updated_at = take_string(&mut obj, "updated_at")?;
    if !filesystem::valid_file_timestamp(&created_at)
        || !filesystem::valid_file_timestamp(&updated_at)
    {
        return Err(Error::InvalidResponse);
    }
    let format_version = obj
        .remove("format_version")
        .and_then(|v| v.as_i64())
        .and_then(|v| i32::try_from(v).ok())
        .ok_or(Error::InvalidResponse)?;
    let anonymous = take_bool(&mut obj, "anonymous")?;
    let format_outdated = take_bool(&mut obj, "format_outdated")?;
    let platform = take_bool(&mut obj, "platform")?;
    let default = take_bool(&mut obj, "default")?;
    let deprecated = take_bool(&mut obj, "deprecated")?;
    Ok(ImageSummary {
        id,
        name,
        status,
        sandbox_class,
        origin,
        retention,
        region_id,
        region_ids,
        created_at,
        updated_at,
        format_version,
        anonymous,
        format_outdated,
        platform,
        default,
        deprecated,
    })
}
