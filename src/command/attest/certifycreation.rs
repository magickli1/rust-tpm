//! Part 3 — Attestation Commands (`TPM2_Quote`, `TPM2_Certify`, audit digests, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::structures::*;
use crate::tcti::Tcti;

use super::CertifyResponse;

impl<T: Tcti> Context<T> {
    /// `TPM2_CertifyCreation`. Returns [`CertifyResponse`] for `object_handle`. `sign_handle` `None` means `TPM_RH_NULL`.
    pub fn certify_creation(
        &mut self,
        sign_handle: Option<KeyHandle>,
        object_handle: impl Into<ObjectHandle>,
        qualifying_data: Data,
        creation_hash: Digest,
        in_scheme: SignatureScheme,
        creation_ticket: CreationTicket,
    ) -> Result<CertifyResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_CERTIFY_CREATION)
                .auth_handle(sign_handle.map_or(TPM_RH_NULL, KeyHandle::value))
                .handle(object_handle.into())
                .param(&qualifying_data)
                .param(&creation_hash)
                .param(&in_scheme)
                .param(&creation_ticket),
        )?;
        let certify_info = rsp.read_sized()?;
        let signature = rsp.read()?;
        rsp.finish()?;
        Ok(CertifyResponse {
            certify_info,
            signature,
        })
    }
}
