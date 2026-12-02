//! PCR commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PcrHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PCR_Reset`. Resets `pcr_handle`.
    pub fn pcr_reset(&mut self, pcr_handle: PcrHandle) -> Result<()> {
        self.execute(CommandRequest::new(TPM_CC_PCR_RESET).auth_handle(pcr_handle))?
            .finish()
    }
}
