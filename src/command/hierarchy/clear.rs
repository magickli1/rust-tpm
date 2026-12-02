//! Part 3 — Hierarchy Commands (`TPM2_Clear`, `TPM2_HierarchyControl`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::Auth;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_Clear` (lockout or platform authorization).
    pub fn clear(&mut self, auth_handle: AuthHandle) -> Result<()> {
        self.execute(CommandRequest::new(TPM_CC_CLEAR).auth_handle(auth_handle.value()))?
            .finish()?;
        for h in [TPM_RH_OWNER, TPM_RH_ENDORSEMENT, TPM_RH_LOCKOUT] {
            self.track(h, None, Some(Auth::default()));
        }
        Ok(())
    }
}
