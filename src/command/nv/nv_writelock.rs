//! NV index commands.
//!
//! The Context caches each tracked index's public area so the index Name
//! (which covers its attributes) stays correct after the TPM sets WRITTEN,
//! WRITELOCKED, or READLOCKED.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::NvIndexHandle;
use crate::command::structures::*;
use crate::command::tpmi::NvAuth;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_WriteLock`. Sets `TPMA_NV_WRITELOCKED` on `nv_index`.
    pub fn nv_write_lock(&mut self, auth_handle: NvAuth, nv_index: NvIndexHandle) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_NV_WRITE_LOCK)
                .auth_handle(auth_handle.value())
                .handle(nv_index),
        )?
        .finish()?;
        self.nv_attributes_set(nv_index.value(), NvIndexAttributes::WRITELOCKED);
        Ok(())
    }
}
