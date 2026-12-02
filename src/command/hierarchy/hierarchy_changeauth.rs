//! Part 3 — Hierarchy Commands (`TPM2_Clear`, `TPM2_HierarchyControl`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::Auth;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_HierarchyChangeAuth`. The Context switches to `new_auth` for later
    /// commands. The response HMAC of the session that authorized the hierarchy
    /// uses the new value; other sessions keep their own authValue.
    pub fn hierarchy_change_auth(&mut self, auth_handle: AuthHandle, new_auth: Auth) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_HIERARCHY_CHANGE_AUTH)
                .auth_handle(auth_handle.value())
                .param(&new_auth)
                .response_auth(new_auth.stripped()),
        )?
        .finish()?;
        self.track(auth_handle.value(), None, Some(new_auth));
        Ok(())
    }
}
