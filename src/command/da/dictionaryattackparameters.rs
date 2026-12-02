//! Part 3 — Dictionary Attack (DA) Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_DictionaryAttackParameters`. Sets `new_max_tries`, `new_recovery_time`, and `lockout_recovery`.
    pub fn dictionary_attack_parameters(
        &mut self,
        lock_handle: AuthHandle,
        new_max_tries: u32,
        new_recovery_time: u32,
        lockout_recovery: u32,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_DICTIONARY_ATTACK_PARAMETERS)
                .auth_handle(lock_handle.value())
                .param(&new_max_tries)
                .param(&new_recovery_time)
                .param(&lockout_recovery),
        )?
        .finish()
    }
}
