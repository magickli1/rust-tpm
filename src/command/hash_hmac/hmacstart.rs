//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::structures::Auth;
use crate::command::tpmi::HashingAlgorithm;
use crate::tcti::Tcti;

/// `TPM2_HMAC_Start` / `TPM2_HashSequenceStart` outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SequenceStartResponse {
    /// Sequence object (flushed when the Context drops unless completed or closed).
    pub sequence_handle: ObjectHandle,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_HMAC_Start`. Returns [`SequenceStartResponse`]. The sequence authValue is `auth`.
    pub fn hmac_start(
        &mut self,
        handle: KeyHandle,
        auth: Auth,
        hash_alg: HashingAlgorithm,
    ) -> Result<SequenceStartResponse> {
        let rsp = self.execute(
            CommandRequest::new(TPM_CC_HMAC_START)
                .auth_handle(handle)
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
