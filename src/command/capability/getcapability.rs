//! Capability queries.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::CapabilityData;
use crate::command::tpmi::CapabilityType;
use crate::tcti::Tcti;

/// `TPM2_GetCapability` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GetCapabilityResponse {
    /// More data is available.
    pub more_data: bool,
    /// Capability data.
    pub capability_data: CapabilityData,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_GetCapability`. Returns one page ([`GetCapabilityResponse`]) starting at `property`.
    pub fn get_capability(
        &mut self,
        capability: CapabilityType,
        property: u32,
        property_count: u32,
    ) -> Result<GetCapabilityResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_GET_CAPABILITY)
                .param(&capability)
                .param(&property)
                .param(&property_count),
        )?;
        let more_data = rsp.read()?;
        let capability_data = rsp.read()?;
        rsp.finish()?;
        Ok(GetCapabilityResponse {
            more_data,
            capability_data,
        })
    }
}
