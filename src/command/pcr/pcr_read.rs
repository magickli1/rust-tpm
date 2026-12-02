//! PCR commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::{Error, Result};
use crate::command::structures::{CapabilityData, DigestList, PcrSelectionList};
use crate::command::tpmi::CapabilityType;
use crate::tcti::Tcti;

/// `TPM2_PCR_Read` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PcrReadResponse {
    /// PCR update counter at the time of the read.
    pub pcr_update_counter: u32,
    /// PCRs actually returned. Unallocated or deferred PCRs may be omitted.
    pub pcr_selection_out: PcrSelectionList,
    /// PCR values in selection order.
    pub pcr_values: DigestList,
}

impl<T: Tcti> Context<T> {
    /// PolicyPCR can silently omit unallocated PCRs when computing its digest.
    pub(crate) fn require_allocated_pcrs(&mut self, selection: &PcrSelectionList) -> Result<()> {
        // TPM_CAP_PCRS returns the complete allocation in a single response.
        let capability = self.get_capability(CapabilityType::AssignedPcr, 0, 1)?;
        let CapabilityData::AssignedPcr(allocated) = capability.capability_data else {
            return Err(Error::ResponseUnverified {
                command: CommandCode::from(TPM_CC_GET_CAPABILITY),
                created_handle: None,
                reason: "expected the assigned PCR capability",
            });
        };
        for requested in selection.selections() {
            let allocation = allocated
                .selections()
                .iter()
                .find(|bank| bank.hash() == requested.hash())
                .map(|bank| bank.indices())
                .unwrap_or_default();
            if requested
                .indices()
                .iter()
                .any(|index| !allocation.contains(index))
            {
                return Err(Error::invalid("PCR policy selects an unallocated PCR"));
            }
        }
        Ok(())
    }

    /// `TPM2_PCR_Read`. Returns [`PcrReadResponse`] for `pcr_selection_in` (the TPM may return a prefix of the selection).
    ///
    /// Compare [`PcrReadResponse::pcr_selection_out`] with the request before indexing
    /// [`PcrReadResponse::pcr_values`]: `pcr_values` follows the order of the PCRs the
    /// TPM actually returned, not the order you asked for.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{HashingAlgorithm, PcrSelectionList, StartupType};
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// // PCR 0 and 7 in the SHA-256 bank.
    /// let requested = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0, 7])?;
    /// let pcrs = ctx.pcr_read(requested)?;
    ///
    /// assert_eq!(pcrs.pcr_selection_out.selections()[0].hash(), HashingAlgorithm::Sha256);
    /// for digest in pcrs.pcr_values.digests() {
    ///     let _bytes: &[u8] = digest.as_bytes();
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn pcr_read(&mut self, pcr_selection_in: PcrSelectionList) -> Result<PcrReadResponse> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_PCR_READ).param(&pcr_selection_in))?;
        let pcr_update_counter = rsp.read()?;
        let pcr_selection_out = rsp.read()?;
        let pcr_values = rsp.read()?;
        rsp.finish()?;
        Ok(PcrReadResponse {
            pcr_update_counter,
            pcr_selection_out,
            pcr_values,
        })
    }
}
