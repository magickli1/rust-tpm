//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_RSA_Encrypt`. Returns the ciphertext for `message` under `in_scheme`.
    pub fn rsa_encrypt(
        &mut self,
        key_handle: KeyHandle,
        message: PublicKeyRsa,
        in_scheme: RsaDecryptScheme,
        label: Data,
    ) -> Result<PublicKeyRsa> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_RSA_ENCRYPT)
                .handle(key_handle)
                .param(&message)
                .param(&in_scheme)
                .param(&label),
        )?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
