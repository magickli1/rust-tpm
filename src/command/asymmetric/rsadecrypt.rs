//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_RSA_Decrypt`. Returns the plaintext for `cipher_text` under `in_scheme`.
    pub fn rsa_decrypt(
        &mut self,
        key_handle: KeyHandle,
        cipher_text: PublicKeyRsa,
        in_scheme: RsaDecryptScheme,
        label: Data,
    ) -> Result<PublicKeyRsa> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_RSA_DECRYPT)
                .auth_handle(key_handle)
                .param(&cipher_text)
                .param(&in_scheme)
                .param(&label),
        )?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
