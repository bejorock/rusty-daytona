//! Bounded interpreter-context listing on a prepared toolbox.
use crate::{
    interpreter_context::{parse_interpreter_identity, InterpreterContext},
    interpreter_context_wire::decode_interpreter_json,
    network_error, Error, PreparedToolbox, TIMEOUT,
};
use reqwest::Method;
use serde_json::Value;
use std::time::Duration;

impl PreparedToolbox {
    /// List one bounded page of interpreter identities without following cursors.
    ///
    /// The endpoint must be trusted. IDs and languages are sensitive. The
    /// returned observations establish neither completeness nor server identity,
    /// health or readiness. Authorization for this route is not established by
    /// toolbox preparation; a 403 is authoritative. There is no retry, refresh,
    /// pagination, cleanup or remote action on cancellation.
    pub async fn list_interpreter_contexts(&self) -> Result<Vec<InterpreterContext<'_>>, Error> {
        self.list_interpreter_contexts_inner(TIMEOUT).await
    }

    pub(crate) async fn list_interpreter_contexts_inner(
        &self,
        timeout: Duration,
    ) -> Result<Vec<InterpreterContext<'_>>, Error> {
        let response = self
            .interpreter_request(Method::GET, "/sessions", timeout)?
            .send()
            .await
            .map_err(network_error)?;
        let value = decode_interpreter_json(response).await?;
        self.project_interpreter_contexts(value)
    }

    fn project_interpreter_contexts(
        &self,
        value: Value,
    ) -> Result<Vec<InterpreterContext<'_>>, Error> {
        let items = value
            .get("items")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidResponse)?;
        if items.len() > 256 {
            return Err(Error::ResponseTooLarge);
        }
        let mut contexts = Vec::new();
        for item in items {
            let (id, kernel) = parse_interpreter_identity(item.clone())?;
            if kernel == "shell" {
                continue;
            }
            contexts.push(
                self.connect_interpreter_context(&id, &kernel)
                    .map_err(|_| Error::InvalidResponse)?,
            );
        }
        Ok(contexts)
    }
}
