//! NV index commands.
//!
//! The Context caches each tracked index's public area so the index Name
//! (which covers its attributes) stays correct after the TPM sets WRITTEN,
//! WRITELOCKED, or READLOCKED.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::NvIndexHandle;
use crate::command::tpmi::Provision;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_UndefineSpace`. Deletes `nv_index`.
    pub fn nv_undefine_space(
        &mut self,
        auth_handle: Provision,
        nv_index: NvIndexHandle,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_NV_UNDEFINE_SPACE)
                .auth_handle(auth_handle.value())
                .handle(nv_index),
        )?
        .finish()?;
        self.untrack(nv_index.value());
        Ok(())
    }
}
