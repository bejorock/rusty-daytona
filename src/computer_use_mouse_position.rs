//! One bounded, read-only observation of the server-reported mouse position.
use crate::{toolbox_read_json::read_toolbox_json, Error, JsonParser, PreparedComputerUse};
use serde_json::Value;
use std::{fmt, time::Duration};

/// Sensitive server-reported coordinates. They do not establish a coordinate
/// frame, desktop readiness, permission, or a consistent state snapshot.
pub struct ComputerUseMousePosition {
    x: i32,
    y: i32,
}

impl ComputerUseMousePosition {
    /// Disclose the sensitive horizontal coordinate without transformation.
    pub fn x(&self) -> i32 {
        self.x
    }

    /// Disclose the sensitive vertical coordinate without transformation.
    pub fn y(&self) -> i32 {
        self.y
    }
}

impl fmt::Debug for ComputerUseMousePosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseMousePosition([REDACTED])")
    }
}

impl PreparedComputerUse {
    /// Fetch one position using the prepared desktop bearer. The grant may
    /// authorize more than read-only access; no grant sufficiency is implied.
    /// This does not perform an input action or retry a rejected request.
    pub async fn get_mouse_position(&self) -> Result<ComputerUseMousePosition, Error> {
        self.get_mouse_position_with_timeout(Duration::from_secs(60))
            .await
    }

    async fn get_mouse_position_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<ComputerUseMousePosition, Error> {
        let value = read_toolbox_json(
            &self.toolbox,
            "/computeruse/mouse/position",
            timeout,
            |body| JsonParser::parse_computer_use_mouse_position(body),
        )
        .await?;
        project_mouse_position(&value)
    }
}

pub(crate) fn project_mouse_position(value: &Value) -> Result<ComputerUseMousePosition, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let coordinate = |key| {
        object
            .get(key)
            .and_then(|value| value.as_i64())
            .and_then(|number| i32::try_from(number).ok())
            .ok_or(Error::InvalidResponse)
    };
    Ok(ComputerUseMousePosition {
        x: coordinate("x")?,
        y: coordinate("y")?,
    })
}

#[cfg(test)]
#[path = "computer_use_mouse_position_deadline_tests.rs"]
mod deadline_tests;
#[cfg(test)]
#[path = "computer_use_mouse_position_projection_tests.rs"]
mod projection_tests;
#[cfg(test)]
#[path = "computer_use_mouse_position_transport_tests.rs"]
mod transport_tests;
#[cfg(test)]
#[path = "computer_use_mouse_position_wire_tests.rs"]
mod wire_tests;
