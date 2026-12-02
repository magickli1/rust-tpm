//! NV index commands.
//!
//! The Context caches each tracked index's public area so the index Name
//! (which covers its attributes) stays correct after the TPM sets WRITTEN,
//! WRITELOCKED, or READLOCKED.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::NvIndexHandle;
use crate::command::structures::*;
use crate::command::tpmi::NvAuth;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_Read`. Returns up to `size` bytes from `nv_index` at `offset`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM. Assumes the index was defined and written already.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{NvAuth, NvIndexHandle, StartupType};
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// let index = NvIndexHandle::new(0x0100_00D1)?;
    /// // `size` may not exceed the index's dataSize.
    /// let payload = ctx.nv_read(NvAuth::Owner, index, 16, 0)?;
    /// let _bytes: &[u8] = payload.as_bytes();
    /// # Ok(())
    /// # }
    /// ```
    pub fn nv_read(
        &mut self,
        auth_handle: NvAuth,
        nv_index: NvIndexHandle,
        size: u16,
        offset: u16,
    ) -> Result<MaxNvBuffer> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_NV_READ)
                .auth_handle(auth_handle.value())
                .handle(nv_index)
                .param(&size)
                .param(&offset),
        )?;
        let data = rsp.read()?;
        rsp.finish()?;
        Ok(data)
    }
}
