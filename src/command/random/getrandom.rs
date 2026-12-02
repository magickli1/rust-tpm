//! Random number generator commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::Digest;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_GetRandom` (the TPM may return fewer bytes than requested).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::StartupType;
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// let bytes = ctx.get_random(32)?;
    /// // Short reads are legal; ask again if you need the full length.
    /// assert!(!bytes.as_bytes().is_empty());
    /// # Ok(())
    /// # }
    /// ```
    pub fn get_random(&mut self, bytes_requested: u16) -> Result<Digest> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_GET_RANDOM).param(&bytes_requested))?;
        let bytes = rsp.read()?;
        rsp.finish()?;
        Ok(bytes)
    }
}
