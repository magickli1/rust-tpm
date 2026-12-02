//! Part 3 — Hierarchy Commands (`TPM2_Clear`, `TPM2_HierarchyControl`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ChangePPS`. Replaces the platform hierarchy primary seed.
    pub fn change_pps(&mut self, auth_handle: AuthHandle) -> Result<()> {
        self.execute(CommandRequest::new(TPM_CC_CHANGE_PPS).auth_handle(auth_handle.value()))?
            .finish()
    }
}
