//! PCR commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::PcrSelectionList;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

/// `TPM2_PCR_Allocate` outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PcrAllocateResponse {
    /// Allocation succeeded.
    pub allocation_success: bool,
    /// Maximum number of PCRs.
    pub max_pcr: u32,
    /// Bytes needed for the requested allocation.
    pub size_needed: u32,
    /// Bytes available.
    pub size_available: u32,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_PCR_Allocate` (platform authorization). Returns [`PcrAllocateResponse`].
    pub fn pcr_allocate(
        &mut self,
        auth_handle: AuthHandle,
        pcr_allocation: PcrSelectionList,
    ) -> Result<PcrAllocateResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_PCR_ALLOCATE)
                .auth_handle(auth_handle.value())
                .param(&pcr_allocation),
        )?;
        let allocation_success = rsp.read()?;
        let max_pcr = rsp.read()?;
        let size_needed = rsp.read()?;
        let size_available = rsp.read()?;
        rsp.finish()?;
        Ok(PcrAllocateResponse {
            allocation_success,
            max_pcr,
            size_needed,
            size_available,
        })
    }
}
