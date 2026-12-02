//! NV index commands.
//!
//! The Context caches each tracked index's public area so the index Name
//! (which covers its attributes) stays correct after the TPM sets WRITTEN,
//! WRITELOCKED, or READLOCKED.

use crate::command::attest::CertifyResponse;
use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, NvIndexHandle};
use crate::command::structures::*;
use crate::command::tpmi::NvAuth;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_Certify` (`sign_handle` `None` = `TPM_RH_NULL`). Returns [`CertifyResponse`].
    #[allow(clippy::too_many_arguments, reason = "Part 3 parameter list")]
    pub fn nv_certify(
        &mut self,
        sign_handle: Option<KeyHandle>,
        auth_handle: NvAuth,
        nv_index: NvIndexHandle,
        qualifying_data: Data,
        in_scheme: SignatureScheme,
        size: u16,
        offset: u16,
    ) -> Result<CertifyResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_NV_CERTIFY)
                .auth_handle(sign_handle.map_or(TPM_RH_NULL, KeyHandle::value))
                .auth_handle(auth_handle.value())
                .handle(nv_index)
                .param(&qualifying_data)
                .param(&in_scheme)
                .param(&size)
                .param(&offset),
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
