//! Part 3 — Attestation Commands (`TPM2_Quote`, `TPM2_Certify`, audit digests, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::structures::*;
use crate::tcti::Tcti;

/// `TPM2_CertifyX509` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertifyX509Response {
    /// Data added to the X.509 certificate.
    pub added_to_certificate: MaxBuffer,
    /// TBS digest.
    pub tbs_digest: Digest,
    /// Signature over the TBS digest.
    pub signature: Signature,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_CertifyX509`. Returns [`CertifyX509Response`] (added certificate bytes, TBS digest, and signature).
    pub fn certify_x509(
        &mut self,
        object_handle: impl Into<ObjectHandle>,
        sign_handle: KeyHandle,
        reserved: Data,
        in_scheme: SignatureScheme,
        partial_certificate: MaxBuffer,
    ) -> Result<CertifyX509Response> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_CERTIFY_X509)
                .auth_handle(object_handle.into())
                .auth_handle(sign_handle)
                .param(&reserved)
                .param(&in_scheme)
                .param(&partial_certificate),
        )?;
        let added_to_certificate = rsp.read()?;
        let tbs_digest = rsp.read()?;
        let signature = rsp.read()?;
        rsp.finish()?;
        Ok(CertifyX509Response {
            added_to_certificate,
            tbs_digest,
            signature,
        })
    }
}
