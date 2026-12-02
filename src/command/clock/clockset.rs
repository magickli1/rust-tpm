//! Part 3 — Clock and Timer Commands (`TPM2_ReadClock`, `TPM2_ClockSet`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::Provision;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ClockSet`. Sets the TPM clock to `new_time`.
    pub fn clock_set(&mut self, auth: Provision, new_time: u64) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_CLOCK_SET)
                .auth_handle(auth.value())
                .param(&new_time),
        )?
        .finish()
    }
}
