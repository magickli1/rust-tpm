//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::Auth;
use crate::command::tpmi::HashingAlgorithm;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_HashSequenceStart` (`TPM_ALG_NULL` starts an event sequence). Returns the sequence handle.
    pub fn hash_sequence_start(
        &mut self,
        auth: Auth,
        hash_alg: HashingAlgorithm,
    ) -> Result<ObjectHandle> {
        let rsp = self.execute(
            CommandRequest::new(TPM_CC_HASH_SEQUENCE_START)
                .param(&auth)
                .param(&hash_alg)
                .response_handles(1)
                .creates_handle(),
        )?;
        rsp.finish()?;
        self.sequence_started(&rsp, auth)
    }
}
