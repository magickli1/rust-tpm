//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_VerifySignature`. Returns a [`VerifiedTicket`] when `signature` matches `digest`.
    pub fn verify_signature(
        &mut self,
        key_handle: KeyHandle,
        digest: Digest,
        signature: Signature,
    ) -> Result<VerifiedTicket> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_VERIFY_SIGNATURE)
                .handle(key_handle)
                .param(&digest)
                .param(&signature),
        )?;
        let ticket = rsp.read()?;
        rsp.finish()?;
        Ok(ticket)
    }
}
