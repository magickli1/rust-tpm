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
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_ChangeAuth` (requires a policy session). The response HMAC of the
    /// session that authorized the index uses `new_auth`; other sessions keep
    /// their own authValue.
    pub fn nv_change_auth(&mut self, nv_index: NvIndexHandle, new_auth: Auth) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_NV_CHANGE_AUTH)
                .auth_handle(nv_index)
                .param(&new_auth)
                .response_auth(new_auth.stripped()),
        )?
        .finish()?;
        self.track(nv_index.value(), None, Some(new_auth));
        Ok(())
    }
}
