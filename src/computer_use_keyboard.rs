//! Individual keyboard requests over a prepared desktop endpoint.
//!
//! Acknowledgement is not proof of an effect. Errors, timeouts and cancellation
//! may follow a partial or complete remote action; no replay or rollback occurs.

use crate::{
    sandbox_capture_support::encode_capture_json, toolbox_read_json::post_toolbox_write_ack, Error,
    PreparedComputerUse,
};
use serde::Serialize;
use std::time::Duration;

/// A keyboard modifier forwarded literally to the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ComputerUseKeyboardModifier {
    Ctrl,
    Alt,
    Shift,
    Cmd,
}

#[derive(Serialize)]
struct TypeRequest<'a> {
    text: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    delay: Option<u64>,
}

#[derive(Serialize)]
struct KeyRequest<'a> {
    key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    modifiers: Option<&'a [ComputerUseKeyboardModifier]>,
}

#[derive(Serialize)]
struct HotkeyRequest<'a> {
    keys: &'a str,
}

fn delay_millis(delay: Duration) -> Result<u64, Error> {
    const MAX_MILLIS: u64 = 9_007_199_254_740_991;
    if delay > Duration::from_millis(MAX_MILLIS) {
        return Err(Error::InvalidConfig);
    }
    let nanos = delay.as_nanos();
    Ok(nanos.div_ceil(1_000_000) as u64)
}

impl PreparedComputerUse {
    /// Send literal text and an optional exact-duration delay in milliseconds.
    ///
    /// A successful response is only a bounded transport acknowledgement, not
    /// proof of focus or an effect. Errors and cancellation may follow action.
    pub async fn type_text(&self, text: &str, delay: Option<Duration>) -> Result<(), Error> {
        let delay = delay.map(delay_millis).transpose()?;
        let body = encode_capture_json(&TypeRequest { text, delay })?;
        post_toolbox_write_ack(
            &self.toolbox,
            "/computeruse/keyboard/type",
            Duration::from_secs(60),
            body,
            #[cfg(test)]
            None,
        )
        .await
    }

    /// Send one literal key and optional ordered modifiers, without interpretation.
    /// An acknowledgement does not establish an effect or safe replay.
    pub async fn press_key(
        &self,
        key: &str,
        modifiers: Option<&[ComputerUseKeyboardModifier]>,
    ) -> Result<(), Error> {
        let body = encode_capture_json(&KeyRequest { key, modifiers })?;
        post_toolbox_write_ack(
            &self.toolbox,
            "/computeruse/keyboard/key",
            Duration::from_secs(60),
            body,
            #[cfg(test)]
            None,
        )
        .await
    }

    /// Send one literal shortcut string; no chord parsing or replay is performed.
    /// An acknowledgement does not establish an effect or safe replay.
    pub async fn hotkey(&self, keys: &str) -> Result<(), Error> {
        self.hotkey_impl(
            keys,
            Duration::from_secs(60),
            #[cfg(test)]
            None,
        )
        .await
    }

    async fn hotkey_impl(
        &self,
        keys: &str,
        timeout: Duration,
        #[cfg(test)] observer: Option<&tokio::sync::mpsc::UnboundedSender<usize>>,
    ) -> Result<(), Error> {
        let body = encode_capture_json(&HotkeyRequest { keys })?;
        post_toolbox_write_ack(
            &self.toolbox,
            "/computeruse/keyboard/hotkey",
            timeout,
            body,
            #[cfg(test)]
            observer,
        )
        .await
    }
}

#[cfg(test)]
#[path = "computer_use_keyboard_ack_tests.rs"]
mod ack_tests;
#[cfg(test)]
#[path = "computer_use_keyboard_hotkey_tests.rs"]
mod hotkey_tests;
#[cfg(test)]
#[path = "computer_use_keyboard_key_tests.rs"]
mod key_tests;
#[cfg(test)]
#[path = "computer_use_keyboard_type_tests.rs"]
mod type_tests;
