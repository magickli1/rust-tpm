//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Digest, MaxBuffer};
use crate::command::tpmi::HashingAlgorithm;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_HMAC`. Returns the HMAC of `buffer` under the key in `handle` (`hash_alg`).
    pub fn hmac(
        &mut self,
        handle: KeyHandle,
        buffer: MaxBuffer,
        hash_alg: HashingAlgorithm,
    ) -> Result<Digest> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_HMAC)
                .auth_handle(handle)
                .param(&buffer)
                .param(&hash_alg),
        )?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
