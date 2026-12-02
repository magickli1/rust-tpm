//! Part 3 — Clock and Timer Commands (`TPM2_ReadClock`, `TPM2_ClockSet`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::Provision;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ClockRateAdjust`. Adjusts the clock rate by `rate_adjust`.
    pub fn clock_rate_adjust(&mut self, auth: Provision, rate_adjust: i8) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_CLOCK_RATE_ADJUST)
                .auth_handle(auth.value())
                .param(&rate_adjust),
        )?
        .finish()
    }
}
