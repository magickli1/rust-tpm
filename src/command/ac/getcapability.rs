//! Part 3 — Attached Components.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::tcti::Tcti;
use crate::types::marshal::decode_list;

/// `TPM2_AC_GetCapability` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AcGetCapabilityResponse {
    /// More data is available.
    pub more_data: bool,
    /// `TPML_AC_CAPABILITIES` entries.
    pub capabilities_data: Vec<crate::types::ac::AcOutput>,
}

const MAX_ENTRIES: usize = 256;

impl<T: Tcti> Context<T> {
    /// `TPM2_AC_GetCapability`. Returns [`AcGetCapabilityResponse`] for `component`.
    pub fn ac_get_capability(
        &mut self,
        component: impl Into<ObjectHandle>,
        capability: u32,
        count: u32,
    ) -> Result<AcGetCapabilityResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_AC_GET_CAPABILITY)
                .handle(component.into())
                .param(&capability)
                .param(&count),
        )?;
        let more_data = rsp.read()?;
        let capabilities_data = rsp.read_with(|r| {
            decode_list(r, MAX_ENTRIES).map_err(crate::command::error::Error::from)
        })?;
        rsp.finish()?;
        Ok(AcGetCapabilityResponse {
            more_data,
            capabilities_data,
        })
    }
}
