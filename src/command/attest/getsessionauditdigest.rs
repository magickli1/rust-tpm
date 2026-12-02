//! Part 3 — Attestation Commands (`TPM2_Quote`, `TPM2_Certify`, audit digests, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, SessionHandle};
use crate::command::structures::*;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

use super::{decode_audit_digest, AuditDigestResponse};

impl<T: Tcti> Context<T> {
    /// `TPM2_GetSessionAuditDigest`. Returns [`AuditDigestResponse`] for `session_handle`. `sign_handle` `None` means `TPM_RH_NULL`.
    pub fn get_session_audit_digest(
        &mut self,
        privacy_admin_handle: AuthHandle,
        sign_handle: Option<KeyHandle>,
        session_handle: SessionHandle,
        qualifying_data: Data,
        in_scheme: SignatureScheme,
    ) -> Result<AuditDigestResponse> {
        let rsp = self.execute(
            CommandRequest::new(TPM_CC_GET_SESSION_AUDIT_DIGEST)
                .auth_handle(privacy_admin_handle.value())
                .auth_handle(sign_handle.map_or(TPM_RH_NULL, KeyHandle::value))
                .handle(session_handle)
                .param(&qualifying_data)
                .param(&in_scheme),
        )?;
        decode_audit_digest(rsp, TPM_ST_ATTEST_SESSION_AUDIT)
    }
}
