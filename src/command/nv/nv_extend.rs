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
    /// `TPM2_NV_Extend`. Extends the digest stored in `nv_index` with `data`.
    pub fn nv_extend(
        &mut self,
        auth_handle: NvAuth,
        nv_index: NvIndexHandle,
        data: MaxNvBuffer,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_NV_EXTEND)
                .auth_handle(auth_handle.value())
                .handle(nv_index)
                .param(&data),
        )?
        .finish()?;
        self.nv_attributes_set(nv_index.value(), NvIndexAttributes::WRITTEN);
        Ok(())
    }
}
