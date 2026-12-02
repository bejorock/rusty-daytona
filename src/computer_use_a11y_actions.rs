//! Individual accessibility actions over a prepared computer-use endpoint.
//!
//! An acknowledgement does not prove a desktop effect. Errors, timeouts, or
//! cancellation may follow an action; no replay or rollback is performed.

use crate::{
    sandbox_capture_support::encode_capture_json, toolbox_read_json::post_toolbox_write_ack, Error,
    PreparedComputerUse,
};
use serde::Serialize;
use std::time::Duration;

#[derive(Serialize)]
struct FocusRequest<'a> {
    id: &'a str,
}

#[derive(Serialize)]
struct InvokeRequest<'a> {
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'a str>,
}

#[derive(Serialize)]
struct SetValueRequest<'a> {
    id: &'a str,
    value: &'a str,
}

impl PreparedComputerUse {
    /// Send one literal accessibility focus request.
    ///
    /// Success is only an acknowledgement, not proof of focus or an effect.
    /// Errors and cancellation may follow an action and do not imply safe replay.
    pub async fn accessibility_focus(&self, id: &str) -> Result<(), Error> {
        self.accessibility_focus_impl(
            id,
            Duration::from_secs(60),
            #[cfg(test)]
            None,
        )
        .await
    }

    async fn accessibility_focus_impl(
        &self,
        id: &str,
        timeout: Duration,
        #[cfg(test)] observer: Option<&tokio::sync::mpsc::UnboundedSender<usize>>,
    ) -> Result<(), Error> {
        let body = encode_capture_json(&FocusRequest { id })?;
        post_toolbox_write_ack(
            &self.toolbox,
            "/computeruse/a11y/node/focus",
            timeout,
            body,
            #[cfg(test)]
            observer,
        )
        .await
    }

    /// Invoke one literal accessibility node action, omitting an absent action.
    ///
    /// Success is only an acknowledgement; an error or cancellation may follow
    /// an effect. No server default, readiness, or safe replay is guaranteed.
    pub async fn accessibility_invoke(&self, id: &str, action: Option<&str>) -> Result<(), Error> {
        let body = encode_capture_json(&InvokeRequest { id, action })?;
        post_toolbox_write_ack(
            &self.toolbox,
            "/computeruse/a11y/node/invoke",
            Duration::from_secs(60),
            body,
            #[cfg(test)]
            None,
        )
        .await
    }

    /// Set one accessibility node's value, forwarding both strings literally.
    ///
    /// Success is only an acknowledgement, not proof of an effect. Errors and
    /// cancellation may follow an action and do not imply safe replay.
    pub async fn accessibility_set_value(&self, id: &str, value: &str) -> Result<(), Error> {
        let body = encode_capture_json(&SetValueRequest { id, value })?;
        post_toolbox_write_ack(
            &self.toolbox,
            "/computeruse/a11y/node/value",
            Duration::from_secs(60),
            body,
            #[cfg(test)]
            None,
        )
        .await
    }
}

#[cfg(test)]
#[path = "computer_use_a11y_actions_ack_tests.rs"]
mod ack_tests;
#[cfg(test)]
#[path = "computer_use_a11y_actions_focus_tests.rs"]
mod focus_tests;
#[cfg(test)]
#[path = "computer_use_a11y_actions_invoke_tests.rs"]
mod invoke_tests;
#[cfg(test)]
#[path = "computer_use_a11y_actions_value_tests.rs"]
mod value_tests;
