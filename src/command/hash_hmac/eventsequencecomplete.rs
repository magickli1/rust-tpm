//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{ObjectHandle, PcrHandle};
use crate::command::structures::{DigestValues, MaxBuffer};
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_EventSequenceComplete` (`pcr_handle` `None` = `TPM_RH_NULL`). Returns the extended PCR digests.
    pub fn event_sequence_complete(
        &mut self,
        pcr_handle: Option<PcrHandle>,
        sequence_handle: ObjectHandle,
        buffer: MaxBuffer,
    ) -> Result<DigestValues> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_EVENT_SEQUENCE_COMPLETE)
                .auth_handle(pcr_handle.map_or(TPM_RH_NULL, PcrHandle::value))
                .auth_handle(sequence_handle)
                .param(&buffer),
        )?;
        self.untrack(sequence_handle.value());
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
