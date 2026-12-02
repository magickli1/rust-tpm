//! Part 3 — Attestation Commands (`TPM2_Quote`, `TPM2_Certify`, audit digests, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::structures::*;
use crate::tcti::Tcti;

/// `TPM2_Certify` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertifyResponse {
    /// Certified attestation structure.
    pub certify_info: Attest,
    /// Signature over `certify_info`.
    pub signature: Signature,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_Certify` (`sign_handle` `None` = `TPM_RH_NULL`). Returns [`CertifyResponse`].
    pub fn certify(
        &mut self,
        object_handle: impl Into<ObjectHandle>,
        sign_handle: Option<KeyHandle>,
        qualifying_data: Data,
        in_scheme: SignatureScheme,
    ) -> Result<CertifyResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_CERTIFY)
                .auth_handle(object_handle.into())
                .auth_handle(sign_handle.map_or(TPM_RH_NULL, KeyHandle::value))
                .param(&qualifying_data)
                .param(&in_scheme),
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
