//! Part 3 — Hierarchy Commands (`TPM2_Clear`, `TPM2_HierarchyControl`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ClearControl`. Controls whether `TPM2_Clear` is disabled (`disable`).
    pub fn clear_control(&mut self, auth: AuthHandle, disable: bool) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_CLEAR_CONTROL)
                .auth_handle(auth.value())
                .param(&disable),
        )?
        .finish()
    }
}
