//! Part 3 — Hierarchy Commands (`TPM2_Clear`, `TPM2_HierarchyControl`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_HierarchyControl`. Sets the hierarchy named by `enable` to `state`.
    pub fn hierarchy_control(
        &mut self,
        auth_handle: AuthHandle,
        enable: AuthHandle,
        state: bool,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_HIERARCHY_CONTROL)
                .auth_handle(auth_handle.value())
                .param(&enable)
                .param(&state),
        )?
        .finish()
    }
}
