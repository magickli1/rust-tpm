//! PCR commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PcrHandle;
use crate::command::structures::{DigestValues, Event};
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PCR_Event` → digests extended into the PCR.
    ///
    /// The TPM hashes `event_data` once per allocated bank and extends each result,
    /// so the returned [`DigestValues`] holds the digests that went into the PCR.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM and a resettable PCR (16–23 on a PC client).
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::types::Event;
    /// use rust_tpm::{PcrHandle, StartupType};
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// let pcr = PcrHandle::pcr(16)?;
    /// let extended = ctx.pcr_event(pcr, Event::try_from(&b"boot-stage"[..])?)?;
    /// assert!(!extended.values().is_empty());
    /// # Ok(())
    /// # }
    /// ```
    pub fn pcr_event(&mut self, pcr_handle: PcrHandle, event_data: Event) -> Result<DigestValues> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_PCR_EVENT)
                .auth_handle(pcr_handle)
                .param(&event_data),
        )?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
