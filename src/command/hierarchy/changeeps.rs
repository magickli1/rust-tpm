//! Part 3 — Hierarchy Commands (`TPM2_Clear`, `TPM2_HierarchyControl`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::Auth;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ChangeEPS`. Replaces the endorsement hierarchy primary seed.
    pub fn change_eps(&mut self, auth_handle: AuthHandle) -> Result<()> {
        self.execute(CommandRequest::new(TPM_CC_CHANGE_EPS).auth_handle(auth_handle.value()))?
            .finish()?;
        self.track(TPM_RH_ENDORSEMENT, None, Some(Auth::default()));
        Ok(())
    }
}
