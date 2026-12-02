//! NV index commands.
//!
//! The Context caches each tracked index's public area so the index Name
//! (which covers its attributes) stays correct after the TPM sets WRITTEN,
//! WRITELOCKED, or READLOCKED.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::*;
use crate::command::tpmi::Provision;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_GlobalWriteLock`: write-locks every index with GLOBALLOCK.
    pub fn nv_global_write_lock(&mut self, auth_handle: Provision) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_NV_GLOBAL_WRITE_LOCK).auth_handle(auth_handle.value()),
        )?
        .finish()?;
        let global: Vec<u32> = self
            .handles
            .nv_indexes()
            .filter(|(_, p)| p.attributes().contains(NvIndexAttributes::GLOBALLOCK))
            .map(|(h, _)| h)
            .collect();
        for h in global {
            self.nv_attributes_set(h, NvIndexAttributes::WRITELOCKED);
        }
        Ok(())
    }
}
