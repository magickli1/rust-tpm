//! NV index commands.
//!
//! The Context caches each tracked index's public area so the index Name
//! (which covers its attributes) stays correct after the TPM sets WRITTEN,
//! WRITELOCKED, or READLOCKED.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::NvIndexHandle;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_UndefineSpaceSpecial` (index policy session + platform authorization).
    pub fn nv_undefine_space_special(
        &mut self,
        nv_index: NvIndexHandle,
        platform: AuthHandle,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_NV_UNDEFINE_SPACE_SPECIAL)
                .auth_handle(nv_index)
                .auth_handle(platform.value()),
        )?
        .finish()?;
        self.untrack(nv_index.value());
        Ok(())
    }
}
