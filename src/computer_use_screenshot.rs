//! Bounded, read-only screenshots from a prepared computer-use endpoint.
use crate::{
    toolbox_read_json::read_toolbox_json_with_limit, Error, JsonParser, PreparedComputerUse,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// Optional screenshot parameters. The absence of a region selects the full screen.
/// Values are forwarded without clipping or range policy, except non-finite scale
/// values, which are rejected before any request.
#[derive(Default, Copy, Clone)]
pub struct ComputerUseScreenshotOptions {
    pub region: Option<ComputerUseScreenshotRegion>,
    pub format: Option<ComputerUseScreenshotFormat>,
    pub quality: Option<i32>,
    pub scale: Option<f64>,
    pub show_cursor: Option<bool>,
}

impl fmt::Debug for ComputerUseScreenshotOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseScreenshotOptions([REDACTED])")
    }
}

/// Requested region, forwarded as supplied without display discovery or adjustment.
#[derive(Copy, Clone)]
pub struct ComputerUseScreenshotRegion {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl fmt::Debug for ComputerUseScreenshotRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseScreenshotRegion([REDACTED])")
    }
}

/// Compression format requested from the server.
#[derive(Debug, Copy, Clone)]
pub enum ComputerUseScreenshotFormat {
    Png,
    Jpeg,
}

/// An opaque, potentially sensitive server-provided screenshot and metadata.
/// Explicit accessors reveal sensitive information; avoid logging or persisting it.
pub struct ComputerUseScreenshot {
    screenshot: String,
    size_bytes: u64,
    cursor_position: Option<ComputerUseScreenshotPoint>,
}

impl ComputerUseScreenshot {
    /// Server-reported size; not checked against the screenshot string.
    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Exact decoded JSON string, without base64 or image validation.
    pub fn expose_screenshot(&self) -> &str {
        &self.screenshot
    }

    /// Server-reported cursor position, if present and non-null.
    pub fn cursor_position(&self) -> Option<ComputerUseScreenshotPoint> {
        self.cursor_position
    }
}

impl fmt::Debug for ComputerUseScreenshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseScreenshot([REDACTED])")
    }
}

/// A potentially sensitive server-reported cursor position.
#[derive(Copy, Clone)]
pub struct ComputerUseScreenshotPoint {
    x: i32,
    y: i32,
}

impl ComputerUseScreenshotPoint {
    /// Horizontal coordinate.
    pub fn x(&self) -> i32 {
        self.x
    }

    /// Vertical coordinate.
    pub fn y(&self) -> i32 {
        self.y
    }
}

impl fmt::Debug for ComputerUseScreenshotPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseScreenshotPoint([REDACTED])")
    }
}

fn project_screenshot(value: Value) -> Result<ComputerUseScreenshot, Error> {
    let mut object = match value {
        Value::Object(object) => object,
        _ => return Err(Error::InvalidResponse),
    };
    let screenshot = match object.remove("screenshot") {
        Some(Value::String(screenshot)) => screenshot,
        _ => return Err(Error::InvalidResponse),
    };
    let size_bytes = object
        .get("sizeBytes")
        .and_then(Value::as_u64)
        .ok_or(Error::InvalidResponse)?;
    let cursor_position = match object.get("cursorPosition") {
        None | Some(Value::Null) => None,
        Some(Value::Object(cursor)) => {
            let coordinate = |key: &str| {
                cursor
                    .get(key)
                    .and_then(Value::as_i64)
                    .and_then(|value| i32::try_from(value).ok())
                    .ok_or(Error::InvalidResponse)
            };
            Some(ComputerUseScreenshotPoint {
                x: coordinate("x")?,
                y: coordinate("y")?,
            })
        }
        Some(_) => return Err(Error::InvalidResponse),
    };
    Ok(ComputerUseScreenshot {
        screenshot,
        size_bytes,
        cursor_position,
    })
}

impl PreparedComputerUse {
    /// Capture one bounded screenshot with a single bodyless GET.
    ///
    /// No live grant sufficiency, freshness, completeness, authenticity or safety
    /// of disclosure is implied. The endpoint must be trusted. Do not inadvertently
    /// log or persist screenshots or credentials. There is no retry, refresh,
    /// display discovery, or coordinate adjustment.
    pub async fn screenshot(
        &self,
        options: ComputerUseScreenshotOptions,
    ) -> Result<ComputerUseScreenshot, Error> {
        self.screenshot_with_timeout(options, Duration::from_secs(60))
            .await
    }

    async fn screenshot_with_timeout(
        &self,
        options: ComputerUseScreenshotOptions,
        timeout: Duration,
    ) -> Result<ComputerUseScreenshot, Error> {
        if options.scale.is_some_and(|scale| !scale.is_finite()) {
            return Err(Error::InvalidConfig);
        }

        let mut route = String::from("/computeruse/screenshot");
        if options.region.is_some() {
            route.push_str("/region");
        }
        if options.format.is_some() || options.quality.is_some() || options.scale.is_some() {
            route.push_str("/compressed");
        }
        // All values are decimal numbers or fixed ASCII tokens and contain no
        // query delimiters; preserving their exact spelling is therefore safe.
        let mut query = Vec::new();
        if let Some(region) = options.region {
            query.push(format!("x={}", region.x));
            query.push(format!("y={}", region.y));
            query.push(format!("width={}", region.width));
            query.push(format!("height={}", region.height));
        }
        if let Some(format) = options.format {
            let value = match format {
                ComputerUseScreenshotFormat::Png => "png",
                ComputerUseScreenshotFormat::Jpeg => "jpeg",
            };
            query.push(format!("format={value}"));
        }
        if let Some(quality) = options.quality {
            query.push(format!("quality={quality}"));
        }
        if let Some(scale) = options.scale {
            query.push(format!("scale={scale}"));
        }
        if let Some(show_cursor) = options.show_cursor {
            query.push(format!("show_cursor={show_cursor}"));
        }
        if !query.is_empty() {
            route.push('?');
            route.push_str(&query.join("&"));
        }

        let value =
            read_toolbox_json_with_limit(&self.toolbox, &route, timeout, 2_097_152, |body| {
                JsonParser::parse_computer_use_screenshot(body)
            })
            .await?;
        project_screenshot(value)
    }
}

#[cfg(test)]
#[path = "computer_use_screenshot_projection_tests.rs"]
mod projection_tests;
#[cfg(test)]
#[path = "computer_use_screenshot_routes_tests.rs"]
mod routes_tests;
#[cfg(test)]
#[path = "computer_use_screenshot_transport_tests.rs"]
mod transport_tests;
