//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_Sign`. Returns the [`Signature`] over `digest` using `in_scheme`.
    pub fn sign(
        &mut self,
        key_handle: KeyHandle,
        digest: Digest,
        in_scheme: SignatureScheme,
        validation: HashcheckTicket,
    ) -> Result<Signature> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_SIGN)
                .auth_handle(key_handle)
                .param(&digest)
                .param(&in_scheme)
                .param(&validation),
        )?;
        let sig = rsp.read()?;
        rsp.finish()?;
        Ok(sig)
    }
}
