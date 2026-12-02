//! Part 3 — Firmware Upgrade Commands (`TPM2_FieldUpgradeStart`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::MaxBuffer;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_FirmwareRead`. Returns the firmware bytes at `sequence_number` ([`MaxBuffer`]).
    pub fn firmware_read(&mut self, sequence_number: u32) -> Result<MaxBuffer> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_FIRMWARE_READ).param(&sequence_number))?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
