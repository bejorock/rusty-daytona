use crate::{Error, InterpreterContext, InterpreterContextIdentity, SandboxBoundToolbox};

impl SandboxBoundToolbox {
    /// Capture a local identity only from a handle borrowed from this exact wrapper.
    ///
    /// This proves local ownership only, not remote existence or authorization.
    pub fn interpreter_context_identity(
        &self,
        context: &InterpreterContext<'_>,
    ) -> Result<InterpreterContextIdentity, Error> {
        if !std::ptr::eq(context.toolbox, &self.toolbox) {
            return Err(Error::InvalidConfig);
        }
        Ok(InterpreterContextIdentity {
            sandbox_id: self.sandbox_id.clone(),
            context_id: context.id.clone(),
            language: context.language.clone(),
        })
    }

    /// Rebind an untrusted identity locally using this wrapper's own toolbox.
    ///
    /// Matching sandbox text is neither authorization nor global installation
    /// identity. This makes no request and does not verify remote state.
    /// The resulting handle borrows this wrapper, not the identity:
    ///
    /// ```compile_fail
    /// use rusty_daytona::{InterpreterContext, InterpreterContextIdentity, SandboxBoundToolbox};
    /// fn escape(wrapper: SandboxBoundToolbox, identity: &InterpreterContextIdentity) -> InterpreterContext<'static> {
    ///     wrapper.reconnect_interpreter_context(identity).unwrap()
    /// }
    /// ```
    pub fn reconnect_interpreter_context(
        &self,
        identity: &InterpreterContextIdentity,
    ) -> Result<InterpreterContext<'_>, Error> {
        if identity.sandbox_id != self.sandbox_id {
            return Err(Error::InvalidConfig);
        }
        self.toolbox
            .connect_interpreter_context(&identity.context_id, &identity.language)
    }
}
