//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::MaxBuffer;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_SequenceUpdate`. Appends `buffer` to the hash, HMAC, or event sequence.
    pub fn sequence_update(
        &mut self,
        sequence_handle: ObjectHandle,
        buffer: MaxBuffer,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_SEQUENCE_UPDATE)
                .auth_handle(sequence_handle)
                .param(&buffer),
        )?
        .finish()
    }
}
