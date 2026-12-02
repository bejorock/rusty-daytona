//! Individual mouse actions over the prepared computer-use endpoint.
//!
//! Each method sends one request without replay or follow-up. A failure,
//! timeout, or cancellation may occur after the server has acted; neither an
//! acknowledgement nor an error proves the actual effect or safe replay.
use crate::{
    computer_use_mouse_position::project_mouse_position,
    sandbox_capture_support::encode_capture_json, toolbox_read_json::post_toolbox_json,
    ComputerUseMousePosition, Error, JsonParser, PreparedComputerUse,
};
use serde::Serialize;
use std::{fmt, time::Duration};

/// Mouse button sent to the server when explicitly supplied.
#[derive(Debug, Copy, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ComputerUseMouseButton {
    Left,
    Right,
    Middle,
}

/// Scroll direction sent to the server.
#[derive(Debug, Copy, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ComputerUseScrollDirection {
    Up,
    Down,
}

/// Sensitive server-reported acknowledgement, not proof of an actual effect.
pub struct ComputerUseScrollResult {
    success: bool,
}

impl ComputerUseScrollResult {
    /// Disclose the exact server-reported boolean.
    pub fn success(&self) -> bool {
        self.success
    }
}

impl fmt::Debug for ComputerUseScrollResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseScrollResult([REDACTED])")
    }
}

#[derive(Serialize)]
struct MoveRequest {
    x: i64,
    y: i64,
}

#[derive(Serialize)]
struct ClickRequest {
    x: i64,
    y: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    button: Option<ComputerUseMouseButton>,
    #[serde(skip_serializing_if = "Option::is_none")]
    double: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DragRequest {
    start_x: i64,
    start_y: i64,
    end_x: i64,
    end_y: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    button: Option<ComputerUseMouseButton>,
}

#[derive(Serialize)]
struct ScrollRequest {
    x: i64,
    y: i64,
    direction: ComputerUseScrollDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount: Option<i64>,
}

async fn request_point<T: Serialize>(
    computer: &PreparedComputerUse,
    route: &str,
    request: &T,
    timeout: Duration,
) -> Result<ComputerUseMousePosition, Error> {
    let body = encode_capture_json(request)?;
    let value = post_toolbox_json(&computer.toolbox, route, timeout, body, |body| {
        JsonParser::parse_computer_use_mouse_position(body)
    })
    .await?;
    project_mouse_position(&value)
}

impl PreparedComputerUse {
    /// Send one mouse move. Returned coordinates are reported by the server.
    /// No readiness, actual effect, or safe replay is implied.
    pub async fn move_mouse(&self, x: i64, y: i64) -> Result<ComputerUseMousePosition, Error> {
        self.move_mouse_with_timeout(x, y, Duration::from_secs(60))
            .await
    }

    async fn move_mouse_with_timeout(
        &self,
        x: i64,
        y: i64,
        timeout: Duration,
    ) -> Result<ComputerUseMousePosition, Error> {
        request_point(
            self,
            "/computeruse/mouse/move",
            &MoveRequest { x, y },
            timeout,
        )
        .await
    }

    /// Send one mouse click, omitting unspecified options without adding defaults.
    /// An error or cancellation may follow a remote action; do not blindly replay.
    pub async fn click_mouse(
        &self,
        x: i64,
        y: i64,
        button: Option<ComputerUseMouseButton>,
        double: Option<bool>,
    ) -> Result<ComputerUseMousePosition, Error> {
        request_point(
            self,
            "/computeruse/mouse/click",
            &ClickRequest {
                x,
                y,
                button,
                double,
            },
            Duration::from_secs(60),
        )
        .await
    }

    /// Send one mouse drag, forwarding all coordinates without local validation.
    /// An error or cancellation may follow a remote action; do not blindly replay.
    pub async fn drag_mouse(
        &self,
        start_x: i64,
        start_y: i64,
        end_x: i64,
        end_y: i64,
        button: Option<ComputerUseMouseButton>,
    ) -> Result<ComputerUseMousePosition, Error> {
        request_point(
            self,
            "/computeruse/mouse/drag",
            &DragRequest {
                start_x,
                start_y,
                end_x,
                end_y,
                button,
            },
            Duration::from_secs(60),
        )
        .await
    }

    /// Send one scroll, omitting an unspecified amount without adding a default.
    /// An error or cancellation may follow a remote action; do not blindly replay.
    pub async fn scroll_mouse(
        &self,
        x: i64,
        y: i64,
        direction: ComputerUseScrollDirection,
        amount: Option<i64>,
    ) -> Result<ComputerUseScrollResult, Error> {
        let body = encode_capture_json(&ScrollRequest {
            x,
            y,
            direction,
            amount,
        })?;
        let value = post_toolbox_json(
            &self.toolbox,
            "/computeruse/mouse/scroll",
            Duration::from_secs(60),
            body,
            |body| JsonParser::parse(body),
        )
        .await?;
        let success = value
            .as_object()
            .and_then(|object| object.get("success"))
            .and_then(|value| value.as_bool())
            .ok_or(Error::InvalidResponse)?;
        Ok(ComputerUseScrollResult { success })
    }
}

#[cfg(test)]
#[path = "computer_use_mouse_action_click_tests.rs"]
mod click_tests;
#[cfg(test)]
#[path = "computer_use_mouse_action_drag_tests.rs"]
mod drag_tests;
#[cfg(test)]
#[path = "computer_use_mouse_action_move_tests.rs"]
mod move_tests;
#[cfg(test)]
#[path = "computer_use_mouse_action_scroll_tests.rs"]
mod scroll_tests;
