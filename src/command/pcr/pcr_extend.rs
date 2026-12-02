//! PCR commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PcrHandle;
use crate::command::structures::DigestValues;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PCR_Extend`. Extends `pcr_handle` with `digests`.
    pub fn pcr_extend(&mut self, pcr_handle: PcrHandle, digests: DigestValues) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_PCR_EXTEND)
                .auth_handle(pcr_handle)
                .param(&digests),
        )?
        .finish()
    }
}
