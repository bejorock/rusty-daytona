//! Bounded accessibility reads. Returned accessibility data is sensitive;
//! accessors explicitly expose it. The trusted endpoint and its bearer are not
//! a security boundary, and these reads do not prove completeness, matching,
//! privacy, availability, or live grant sufficiency.
use crate::{
    sandbox_capture_support::encode_capture_json,
    toolbox_read_json::{post_toolbox_json, read_toolbox_json},
    Error, JsonParser, PreparedComputerUse,
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::{fmt, time::Duration};

/// Server-side accessibility scope. PID is independent of this choice.
#[derive(Copy, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ComputerUseA11yScope {
    Focused,
    Pid,
    All,
}

impl ComputerUseA11yScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Focused => "focused",
            Self::Pid => "pid",
            Self::All => "all",
        }
    }
}

/// Server-side name matching mode; no local regex processing is performed.
#[derive(Copy, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ComputerUseA11yNameMatch {
    Exact,
    Substring,
    Regex,
}

/// Borrowed find inputs. Debug intentionally reveals no values.
#[derive(Default, Copy, Clone)]
pub struct ComputerUseA11yFindOptions<'a> {
    pub pid: Option<i64>,
    pub role: Option<&'a str>,
    pub name: Option<&'a str>,
    pub name_match: Option<ComputerUseA11yNameMatch>,
    pub states: Option<&'a [&'a str]>,
    pub limit: Option<i64>,
}

macro_rules! redacted_debug {
    ($($ty:ty => $name:literal),+ $(,)?) => {$ (
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($name)
            }
        }
    )+};
}

/// Tree returned by the server, with no inferred completeness.
pub struct ComputerUseA11yTree {
    root: ComputerUseAccessibilityNode,
    truncated: bool,
}
/// Ordered find results; duplicates are retained.
pub struct ComputerUseA11yFindResult {
    matches: Vec<ComputerUseAccessibilityNode>,
    truncated: bool,
}
/// Sensitive accessibility node data.
pub struct ComputerUseAccessibilityNode {
    id: String,
    role: String,
    name: String,
    bounds: ComputerUseAccessibilityBounds,
    states: Vec<String>,
    description: Option<String>,
    value: Option<String>,
    actions: Option<Vec<String>>,
    children: Option<Vec<ComputerUseAccessibilityNode>>,
    value_truncated: bool,
}
/// Signed server-provided bounds.
#[derive(Copy, Clone)]
pub struct ComputerUseAccessibilityBounds {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}
redacted_debug!(
    ComputerUseA11yFindOptions<'_> => "ComputerUseA11yFindOptions([REDACTED])",
    ComputerUseA11yTree => "ComputerUseA11yTree([REDACTED])",
    ComputerUseA11yFindResult => "ComputerUseA11yFindResult([REDACTED])",
    ComputerUseAccessibilityNode => "ComputerUseAccessibilityNode([REDACTED])",
    ComputerUseAccessibilityBounds => "ComputerUseAccessibilityBounds([REDACTED])",
);

impl ComputerUseA11yTree {
    /// Root node; its accessors expose sensitive data.
    pub fn root(&self) -> &ComputerUseAccessibilityNode {
        &self.root
    }
    /// Server-provided truncation flag.
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}
impl ComputerUseA11yFindResult {
    /// Ordered nodes; their accessors expose sensitive data.
    pub fn matches(&self) -> &[ComputerUseAccessibilityNode] {
        &self.matches
    }
    /// Server-provided truncation flag.
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}
impl ComputerUseAccessibilityNode {
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    pub fn expose_role(&self) -> &str {
        &self.role
    }
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    pub fn expose_description(&self) -> Option<&str> {
        self.description.as_deref()
    }
    pub fn expose_value(&self) -> Option<&str> {
        self.value.as_deref()
    }
    pub fn expose_states(&self) -> &[String] {
        &self.states
    }
    pub fn expose_actions(&self) -> Option<&[String]> {
        self.actions.as_deref()
    }
    pub fn children(&self) -> Option<&[ComputerUseAccessibilityNode]> {
        self.children.as_deref()
    }
    pub fn bounds(&self) -> ComputerUseAccessibilityBounds {
        self.bounds
    }
    pub fn value_truncated(&self) -> bool {
        self.value_truncated
    }
}
impl ComputerUseAccessibilityBounds {
    pub fn x(&self) -> i32 {
        self.x
    }
    pub fn y(&self) -> i32 {
        self.y
    }
    pub fn width(&self) -> i32 {
        self.width
    }
    pub fn height(&self) -> i32 {
        self.height
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FindBody<'a> {
    scope: ComputerUseA11yScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name_match: Option<ComputerUseA11yNameMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    states: Option<&'a [&'a str]>,
}

impl PreparedComputerUse {
    /// Read one tree with depth bounded to 32. No retries or other traffic.
    pub async fn accessibility_tree(
        &self,
        scope: ComputerUseA11yScope,
        pid: Option<i64>,
        max_depth: Option<u16>,
    ) -> Result<ComputerUseA11yTree, Error> {
        self.accessibility_tree_with_timeout(scope, pid, max_depth, Duration::from_secs(60))
            .await
    }
    async fn accessibility_tree_with_timeout(
        &self,
        scope: ComputerUseA11yScope,
        pid: Option<i64>,
        max_depth: Option<u16>,
        timeout: Duration,
    ) -> Result<ComputerUseA11yTree, Error> {
        let depth = max_depth.unwrap_or(32);
        if depth > 32 {
            return Err(Error::InvalidConfig);
        }
        let mut route = format!("/computeruse/a11y/tree?scope={}", scope.as_str());
        if let Some(pid) = pid {
            route.push_str(&format!("&pid={pid}"));
        }
        route.push_str(&format!("&maxDepth={depth}"));
        let value = read_toolbox_json(&self.toolbox, &route, timeout, |body| {
            JsonParser::parse_computer_use_a11y(body)
        })
        .await?;
        let obj = value.as_object().ok_or(Error::InvalidResponse)?;
        let root = obj
            .get("root")
            .and_then(Value::as_object)
            .ok_or(Error::InvalidResponse)?;
        let truncated = obj
            .get("truncated")
            .and_then(Value::as_bool)
            .ok_or(Error::InvalidResponse)?;
        let root = project_node(root, 0, depth, &mut 0)?;
        Ok(ComputerUseA11yTree { root, truncated })
    }
    /// Ask the server to find accessibility nodes; no local filtering.
    pub async fn accessibility_find(
        &self,
        scope: ComputerUseA11yScope,
        options: ComputerUseA11yFindOptions<'_>,
    ) -> Result<ComputerUseA11yFindResult, Error> {
        self.accessibility_find_with_timeout(scope, options, Duration::from_secs(60))
            .await
    }
    async fn accessibility_find_with_timeout(
        &self,
        scope: ComputerUseA11yScope,
        options: ComputerUseA11yFindOptions<'_>,
        timeout: Duration,
    ) -> Result<ComputerUseA11yFindResult, Error> {
        let body = encode_capture_json(&FindBody {
            scope,
            pid: options.pid,
            role: options.role,
            name: options.name,
            name_match: options.name_match,
            limit: options.limit,
            states: options.states,
        })?;
        let value = post_toolbox_json(
            &self.toolbox,
            "/computeruse/a11y/find",
            timeout,
            body,
            |body| JsonParser::parse_computer_use_a11y(body),
        )
        .await?;
        let obj = value.as_object().ok_or(Error::InvalidResponse)?;
        let matches = obj
            .get("matches")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidResponse)?;
        let truncated = obj
            .get("truncated")
            .and_then(Value::as_bool)
            .ok_or(Error::InvalidResponse)?;
        let mut count = 0;
        let matches = matches
            .iter()
            .map(|v| project_value(v, 0, 32, &mut count))
            .collect::<Result<_, _>>()?;
        Ok(ComputerUseA11yFindResult { matches, truncated })
    }
}

fn required_string(obj: &Map<String, Value>, key: &str) -> Result<String, Error> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(Error::InvalidResponse)
}
fn optional_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, Error> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(Error::InvalidResponse),
    }
}
fn strings(value: &Value) -> Result<Vec<String>, Error> {
    value
        .as_array()
        .ok_or(Error::InvalidResponse)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or(Error::InvalidResponse))
        .collect()
}
fn project_value(
    value: &Value,
    depth: u16,
    max: u16,
    count: &mut usize,
) -> Result<ComputerUseAccessibilityNode, Error> {
    // Depth and aggregate count precede validation of each encountered node.
    if depth > max {
        return Err(Error::InvalidResponse);
    }
    *count += 1;
    if *count > 256 {
        return Err(Error::ResponseTooLarge);
    }
    let obj = value.as_object().ok_or(Error::InvalidResponse)?;
    project_node_fields(obj, depth, max, count)
}
fn project_node(
    obj: &Map<String, Value>,
    depth: u16,
    max: u16,
    count: &mut usize,
) -> Result<ComputerUseAccessibilityNode, Error> {
    if depth > max {
        return Err(Error::InvalidResponse);
    }
    *count += 1;
    if *count > 256 {
        return Err(Error::ResponseTooLarge);
    }
    project_node_fields(obj, depth, max, count)
}
fn project_node_fields(
    obj: &Map<String, Value>,
    depth: u16,
    max: u16,
    count: &mut usize,
) -> Result<ComputerUseAccessibilityNode, Error> {
    let id = required_string(obj, "id")?;
    let role = required_string(obj, "role")?;
    let name = required_string(obj, "name")?;
    let bounds = obj
        .get("bounds")
        .and_then(Value::as_object)
        .ok_or(Error::InvalidResponse)?;
    let coord = |key: &str| {
        bounds
            .get(key)
            .and_then(Value::as_i64)
            .and_then(|n| i32::try_from(n).ok())
            .ok_or(Error::InvalidResponse)
    };
    let bounds = ComputerUseAccessibilityBounds {
        x: coord("x")?,
        y: coord("y")?,
        width: coord("width")?,
        height: coord("height")?,
    };
    let states = strings(obj.get("states").ok_or(Error::InvalidResponse)?)?;
    let description = optional_string(obj, "description")?;
    let value = optional_string(obj, "value")?;
    let actions = match obj.get("actions") {
        None | Some(Value::Null) => None,
        Some(v) => Some(strings(v)?),
    };
    let value_truncated = match obj.get("valueTruncated") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or(Error::InvalidResponse)?,
    };
    let children = match obj.get("children") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_array()
                .ok_or(Error::InvalidResponse)?
                .iter()
                .map(|child| project_value(child, depth + 1, max, count))
                .collect::<Result<_, _>>()?,
        ),
    };
    Ok(ComputerUseAccessibilityNode {
        id,
        role,
        name,
        bounds,
        states,
        description,
        value,
        actions,
        children,
        value_truncated,
    })
}

#[cfg(test)]
#[path = "computer_use_a11y_find_tests.rs"]
mod find_tests;
#[cfg(test)]
#[path = "computer_use_a11y_projection_tests.rs"]
mod projection_tests;
#[cfg(test)]
#[path = "computer_use_a11y_transport_tests.rs"]
mod transport_tests;
#[cfg(test)]
#[path = "computer_use_a11y_tree_tests.rs"]
mod tree_tests;
