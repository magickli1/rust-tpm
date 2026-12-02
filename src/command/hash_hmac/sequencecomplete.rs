//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::{Digest, HashcheckTicket, MaxBuffer};
use crate::command::tpmi::Hierarchy;
use crate::tcti::Tcti;

/// `TPM2_SequenceComplete` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SequenceCompleteResponse {
    /// Digest or HMAC.
    pub result: Digest,
    /// Hashcheck ticket.
    pub validation: HashcheckTicket,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_SequenceComplete`. Returns [`SequenceCompleteResponse`]. The sequence object is gone afterwards.
    pub fn sequence_complete(
        &mut self,
        sequence_handle: ObjectHandle,
        buffer: MaxBuffer,
        hierarchy: Hierarchy,
    ) -> Result<SequenceCompleteResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_SEQUENCE_COMPLETE)
                .auth_handle(sequence_handle)
                .param(&buffer)
                .param(&hierarchy),
        )?;
        self.untrack(sequence_handle.value());
        let result = rsp.read()?;
        let validation = rsp.read()?;
        rsp.finish()?;
        Ok(SequenceCompleteResponse { result, validation })
    }
}
