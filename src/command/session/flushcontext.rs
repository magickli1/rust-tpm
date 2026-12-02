//! Session start and handle flush.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_FlushContext`; the handle is forgotten by the Context.
    pub fn flush_context(&mut self, flush_handle: impl Into<ObjectHandle>) -> Result<()> {
        let h = flush_handle.into().value();
        self.execute(CommandRequest::new(TPM_CC_FLUSH_CONTEXT).handle(h))?
            .finish()?;
        self.untrack(h);
        Ok(())
    }
}
