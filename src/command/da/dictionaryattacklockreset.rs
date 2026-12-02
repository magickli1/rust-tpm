//! Part 3 — Dictionary Attack (DA) Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_DictionaryAttackLockReset`. Clears the dictionary-attack lockout.
    pub fn dictionary_attack_lock_reset(&mut self, lock_handle: AuthHandle) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_DICTIONARY_ATTACK_LOCK_RESET)
                .auth_handle(lock_handle.value()),
        )?
        .finish()
    }
}
