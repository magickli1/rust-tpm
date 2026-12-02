//! Part 3 — Clock and Timer Commands (`TPM2_ReadClock`, `TPM2_ClockSet`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::TimeInfo;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ReadClock`. Returns the current [`TimeInfo`].
    pub fn read_clock(&mut self) -> Result<TimeInfo> {
        let mut rsp = self.execute(CommandRequest::new(TPM_CC_READ_CLOCK))?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
