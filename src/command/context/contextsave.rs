//! Part 3 — Context Data (`TPM2_ContextSave`, `TPM2_ContextLoad`, `TPM2_EvictControl`).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::SavedContext;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ContextSave`. Returns the [`SavedContext`] for `save_handle`. The object stays loaded.
    pub fn context_save(&mut self, save_handle: impl Into<ObjectHandle>) -> Result<SavedContext> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_CONTEXT_SAVE).handle(save_handle.into()))?;
        let ctx = rsp.read()?;
        rsp.finish()?;
        Ok(ctx)
    }
}
