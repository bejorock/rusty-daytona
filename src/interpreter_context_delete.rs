use crate::{
    encode_sandbox_id, network_error, process::validate_process_id, Error, InterpreterContext,
    PreparedToolbox, TIMEOUT,
};
use std::time::Duration;

// The public deletion path uses the same acknowledgement decoder with an
// optional task-scoped test observer, so cancellation tests can witness body
// consumption without substituting a different public future.
#[cfg(test)]
tokio::task_local! {
    pub(crate) static DELETE_CHUNK_OBSERVER: tokio::sync::mpsc::UnboundedSender<usize>;
}

impl PreparedToolbox {
    /// Request deletion of a caller-known session with one destructive request.
    ///
    /// Acknowledgement does not establish deletion, termination, or erasure. Errors,
    /// timeouts, and cancellation can follow remote effects; no retry, verification,
    /// or cleanup is performed. Authorization of the exec grant is not established.
    pub async fn request_interpreter_context_delete(&self, context_id: &str) -> Result<(), Error> {
        self.request_interpreter_context_delete_inner(context_id, TIMEOUT)
            .await
    }

    pub(crate) async fn request_interpreter_context_delete_inner(
        &self,
        context_id: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.request_interpreter_context_delete_impl(
            context_id,
            timeout,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn request_interpreter_context_delete_observed(
        &self,
        context_id: &str,
        timeout: Duration,
        observer: &tokio::sync::mpsc::UnboundedSender<usize>,
    ) -> Result<(), Error> {
        self.request_interpreter_context_delete_impl(context_id, timeout, Some(observer))
            .await
    }

    async fn request_interpreter_context_delete_impl(
        &self,
        context_id: &str,
        timeout: Duration,
        #[cfg(test)] observer: Option<&tokio::sync::mpsc::UnboundedSender<usize>>,
    ) -> Result<(), Error> {
        validate_process_id(context_id)?;
        let path = format!("/sessions/{}", encode_sandbox_id(context_id));
        let response = self
            .interpreter_request(reqwest::Method::DELETE, &path, timeout)?
            .send()
            .await
            .map_err(network_error)?;
        #[cfg(test)]
        {
            let scoped = DELETE_CHUNK_OBSERVER.try_with(Clone::clone).ok();
            crate::filesystem::consume_write_ack_observed(response, observer.or(scoped.as_ref()))
                .await
        }
        #[cfg(not(test))]
        crate::filesystem::consume_write_ack(response).await
    }
}

impl InterpreterContext<'_> {
    /// Request deletion using this context's exact ID and borrowed toolbox.
    ///
    /// This is only an acknowledgement, not proof of termination or erasure;
    /// cancellation and errors may follow remote effects. No retry or cleanup occurs.
    pub async fn request_delete(&self) -> Result<(), Error> {
        self.toolbox
            .request_interpreter_context_delete(&self.id)
            .await
    }
}
