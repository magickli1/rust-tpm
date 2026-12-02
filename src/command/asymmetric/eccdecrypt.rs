//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ECC_Decrypt` → `plaintext`.
    pub fn ecc_decrypt(
        &mut self,
        key_handle: KeyHandle,
        c1: EccPoint,
        c2: MaxBuffer,
        c3: Digest,
        in_scheme: KdfScheme,
    ) -> Result<MaxBuffer> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_ECC_DECRYPT)
                .auth_handle(key_handle)
                .param_sized(&c1)
                .param(&c2)
                .param(&c3)
                .param(&in_scheme),
        )?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
