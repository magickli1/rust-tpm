//! Capability queries.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::{Error, Result};
use crate::command::structures::CapabilityData;
use crate::command::tpmi::CapabilityType;
use crate::tcti::Tcti;

const MAX_PAGES: usize = 64;
const PAGE_PROPERTY_COUNT: u32 = u16::MAX as u32;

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

    /// Page through `TPM2_GetCapability` from `property` until `moreData` is clear.
    ///
    /// Returns an error if a continuation is missing or the 64-page limit is reached
    /// while the TPM still reports more data.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{CapabilityData, CapabilityType, StartupType};
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// // Enumerate the algorithms the TPM implements; paging is handled for you.
    /// if let CapabilityData::Algorithms(algorithms) =
    ///     ctx.get_capability_all(CapabilityType::Algorithms, 0)?
    /// {
    ///     assert!(!algorithms.is_empty());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn get_capability_all(
        &mut self,
        capability: CapabilityType,
        property: u32,
    ) -> Result<CapabilityData> {
        let first = self.get_capability(capability, property, PAGE_PROPERTY_COUNT)?;
        expect_class(capability, &first.capability_data)?;
        let mut all = first.capability_data;
        let mut more_data = first.more_data;
        let mut pages = 1;
        while more_data {
            if pages >= MAX_PAGES {
                return Err(Error::invalid(
                    "GetCapability paging stopped before moreData cleared",
                ));
            }
            let next = all.next_property().ok_or_else(|| {
                Error::invalid("GetCapability reported more data without a continuation")
            })?;
            let page = self.get_capability(capability, next, PAGE_PROPERTY_COUNT)?;
            expect_class(capability, &page.capability_data)?;
            if page.capability_data.is_empty() {
                return Err(Error::invalid(
                    "GetCapability moreData set on an empty page",
                ));
            }
            all.extend(page.capability_data);
            more_data = page.more_data;
            pages += 1;
        }
        Ok(all)
    }
}

fn expect_class(requested: CapabilityType, data: &CapabilityData) -> Result<()> {
    if data.matches_capability(requested as u32) {
        Ok(())
    } else {
        Err(Error::invalid(
            "GetCapability response class does not match the request",
        ))
    }
}
