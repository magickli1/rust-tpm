//! Part 3 — Symmetric Algorithm Commands (`TPM2_EncryptDecrypt`, `TPM2_EncryptDecrypt2`).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Iv, MaxBuffer};
use crate::command::tpmi::SymmetricMode;
use crate::tcti::Tcti;

use super::encryptdecrypt::EncryptDecryptResponse;
impl<T: Tcti> Context<T> {
    /// `TPM2_EncryptDecrypt2`. `decrypt` selects decryption. Returns [`EncryptDecryptResponse`] (`out_data` and `iv_out`).
    pub fn encrypt_decrypt_2(
        &mut self,
        key_handle: KeyHandle,
        in_data: MaxBuffer,
        decrypt: bool,
        mode: SymmetricMode,
        iv_in: Iv,
    ) -> Result<EncryptDecryptResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_ENCRYPT_DECRYPT2)
                .auth_handle(key_handle)
                .param(&in_data)
                .param(&decrypt)
                .param(&mode)
                .param(&iv_in),
        )?;
        let out_data = rsp.read()?;
        let iv_out = rsp.read()?;
        rsp.finish()?;
        Ok(EncryptDecryptResponse { out_data, iv_out })
    }
}
