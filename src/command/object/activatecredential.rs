//! `TPM2_ActivateCredential`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Digest, EncryptedSecret, IdObject};
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ActivateCredential` → `certInfo`.
    pub fn activate_credential(
        &mut self,
        activate_handle: KeyHandle,
        key_handle: KeyHandle,
        credential_blob: IdObject,
        secret: EncryptedSecret,
    ) -> Result<Digest> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_ACTIVATE_CREDENTIAL)
                .auth_handle(activate_handle)
                .auth_handle(key_handle)
                .param(&credential_blob)
                .param(&secret),
        )?;
        let cert_info = rsp.read()?;
        rsp.finish()?;
        Ok(cert_info)
    }
}
