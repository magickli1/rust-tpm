//! Part 3 — Attestation Commands (`TPM2_Quote`, `TPM2_Certify`, audit digests, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;
use crate::types::AttestInfo;

/// `TPM2_GetTime` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GetTimeResponse {
    /// Time and clock from the attestation payload.
    pub time_info: TimeInfo,
    /// Complete TPM attestation, including the bytes covered by the signature.
    pub attestation: Attest,
    /// Signature over `attestation`, or [`Signature::Null`] with a null signing handle.
    pub signature: Signature,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_GetTime`. Pass `None` for `sign_handle` to request an unsigned attestation.
    pub fn get_time(
        &mut self,
        privacy_admin_handle: AuthHandle,
        sign_handle: Option<KeyHandle>,
        qualifying_data: Data,
        in_scheme: SignatureScheme,
    ) -> Result<GetTimeResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_GET_TIME)
                .auth_handle(privacy_admin_handle.value())
                .auth_handle(sign_handle.map_or(TPM_RH_NULL, KeyHandle::value))
                .param(&qualifying_data)
                .param(&in_scheme),
        )?;
        let attestation: Attest = rsp.read_sized()?;
        let AttestInfo::Time { time, .. } = attestation.attested() else {
            return Err(rsp.unverified("unexpected time attestation type"));
        };
        let time_info = *time;
        let signature = rsp.read()?;
        rsp.finish()?;
        Ok(GetTimeResponse {
            time_info,
            attestation,
            signature,
        })
    }
}
