//! Random number generator commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::SensitiveData;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_StirRandom`. Mixes `in_data` into the TPM RNG state.
    pub fn stir_random(&mut self, in_data: SensitiveData) -> Result<()> {
        self.execute(CommandRequest::new(TPM_CC_STIR_RANDOM).param(&in_data))?
            .finish()
    }
}
