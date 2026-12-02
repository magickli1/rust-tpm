//! PCR commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PcrHandle;
use crate::command::structures::Digest;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PCR_SetAuthValue`. Sets the authValue of `pcr_handle` from `auth`.
    pub fn pcr_set_auth_value(&mut self, pcr_handle: PcrHandle, auth: Digest) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_PCR_SET_AUTH_VALUE)
                .auth_handle(pcr_handle)
                .param(&auth),
        )?
        .finish()
    }
}
