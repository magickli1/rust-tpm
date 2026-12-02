use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_SetAlgorithmSet` (platform authorization).
    pub fn set_algorithm_set(&mut self, auth_handle: AuthHandle, algorithm_set: u32) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_SET_ALGORITHM_SET)
                .auth_handle(auth_handle.value())
                .param(&algorithm_set),
        )?
        .finish()
    }
}
