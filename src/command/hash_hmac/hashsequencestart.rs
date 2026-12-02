//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::Auth;
use crate::command::tpmi::HashingAlgorithm;
use crate::tcti::Tcti;

use super::hmacstart::SequenceStartResponse;

impl<T: Tcti> Context<T> {
    /// `TPM2_HashSequenceStart` (`TPM_ALG_NULL` starts an event sequence). Returns [`SequenceStartResponse`].
    pub fn hash_sequence_start(
        &mut self,
        auth: Auth,
        hash_alg: HashingAlgorithm,
    ) -> Result<SequenceStartResponse> {
        let rsp = self.execute(
            CommandRequest::new(TPM_CC_HASH_SEQUENCE_START)
                .param(&auth)
                .param(&hash_alg)
                .response_handles(1)
                .creates_handle(),
        )?;
        let handle = rsp.handle(0);
        rsp.finish()?;
        self.sequence_started(handle, auth)
    }
}
