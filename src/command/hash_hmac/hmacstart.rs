//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::structures::Auth;
use crate::command::tpmi::HashingAlgorithm;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_HMAC_Start`. Returns the sequence handle. The sequence authValue is `auth`.
    pub fn hmac_start(
        &mut self,
        handle: KeyHandle,
        auth: Auth,
        hash_alg: HashingAlgorithm,
    ) -> Result<ObjectHandle> {
        let rsp = self.execute(
            CommandRequest::new(TPM_CC_HMAC_START)
                .auth_handle(handle)
                .param(&auth)
                .param(&hash_alg)
                .response_handles(1)
                .creates_handle(),
        )?;
        rsp.finish()?;
        self.sequence_started(&rsp, auth)
    }
}
