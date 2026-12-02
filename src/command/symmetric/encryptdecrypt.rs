//! Part 3 — Symmetric Algorithm Commands (`TPM2_EncryptDecrypt`, `TPM2_EncryptDecrypt2`).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Iv, MaxBuffer};
use crate::command::tpmi::SymmetricMode;
use crate::tcti::Tcti;

/// `TPM2_EncryptDecrypt` / `TPM2_EncryptDecrypt2` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncryptDecryptResponse {
    /// Output data.
    pub out_data: MaxBuffer,
    /// Chaining value for the next call.
    pub iv_out: Iv,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_EncryptDecrypt`. `decrypt` selects decryption. Returns [`EncryptDecryptResponse`] (`out_data` and `iv_out`).
    pub fn encrypt_decrypt(
        &mut self,
        key_handle: KeyHandle,
        decrypt: bool,
        mode: SymmetricMode,
        iv_in: Iv,
        in_data: MaxBuffer,
    ) -> Result<EncryptDecryptResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_ENCRYPT_DECRYPT)
                .auth_handle(key_handle)
                .param(&decrypt)
                .param(&mode)
                .param(&iv_in)
                .param(&in_data),
        )?;
        let out_data = rsp.read()?;
        let iv_out = rsp.read()?;
        rsp.finish()?;
        Ok(EncryptDecryptResponse { out_data, iv_out })
    }
}
