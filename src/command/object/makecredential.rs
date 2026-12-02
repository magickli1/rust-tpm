//! `TPM2_MakeCredential`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Digest, EncryptedSecret, IdObject, Name};
use crate::tcti::Tcti;

/// `TPM2_MakeCredential` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MakeCredentialResponse {
    /// Encrypted credential.
    pub credential_blob: IdObject,
    /// Seed encrypted to the EK.
    pub secret: EncryptedSecret,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_MakeCredential`. Returns [`MakeCredentialResponse`], protecting `credential` for the object named `object_name`.
    pub fn make_credential(
        &mut self,
        handle: KeyHandle,
        credential: Digest,
        object_name: Name,
    ) -> Result<MakeCredentialResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_MAKE_CREDENTIAL)
                .handle(handle)
                .param(&credential)
                .param(&object_name),
        )?;
        let credential_blob = rsp.read()?;
        let secret = rsp.read()?;
        rsp.finish()?;
        Ok(MakeCredentialResponse {
            credential_blob,
            secret,
        })
    }
}
