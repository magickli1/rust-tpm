//! Part 3 — Authenticated Countdown Timer.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ACT_SetTimeout`. Sets the countdown on `handle` to `start_timeout` seconds.
    pub fn act_set_timeout(
        &mut self,
        handle: impl Into<ObjectHandle>,
        start_timeout: u32,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_ACT_SET_TIMEOUT)
                .auth_handle(handle.into())
                .param(&start_timeout),
        )?
        .finish()
    }
}
