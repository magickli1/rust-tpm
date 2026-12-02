//! Part 3 — Context Data (`TPM2_ContextSave`, `TPM2_ContextLoad`, `TPM2_EvictControl`).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::SavedContext;
use crate::tcti::Tcti;

/// `TPM2_ContextLoad` outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContextLoadResponse {
    /// Handle of the loaded context (flushed when the Context drops unless closed).
    pub loaded_handle: ObjectHandle,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_ContextLoad`. Returns the loaded handle ([`ContextLoadResponse`]).
    /// Call [`Context::tr_from_tpm_public`] before HMAC/policy use of an object.
    pub fn context_load(&mut self, context: SavedContext) -> Result<ContextLoadResponse> {
        let rsp = self.execute(
            CommandRequest::new(TPM_CC_CONTEXT_LOAD)
                .param(&context)
                .response_handles(1)
                .creates_handle(),
        )?;
        rsp.finish()?;
        let handle = self.track_created(
            &rsp,
            &[TPM_HT_TRANSIENT, TPM_HT_HMAC_SESSION, TPM_HT_POLICY_SESSION],
            None,
            None,
        )?;
        Ok(ContextLoadResponse {
            loaded_handle: ObjectHandle::from(handle),
        })
    }
}
