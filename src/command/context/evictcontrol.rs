//! Part 3 — Context Data (`TPM2_ContextSave`, `TPM2_ContextLoad`, `TPM2_EvictControl`).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{ObjectHandle, Persistent};
use crate::command::tpmi::Provision;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_EvictControl`: persist a transient object, or evict when
    /// `object_handle` is the persistent handle itself.
    ///
    /// Both directions need owner (or platform) authorization. Passing the same
    /// value for both handles removes the object; passing a transient handle plus
    /// a persistent one keeps the object across reboots.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM and a loaded transient object.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{ObjectHandle, Persistent, Provision, StartupType};
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// let transient = ObjectHandle::from(0x8000_0000u32);
    /// let persistent = Persistent::new(0x8100_0001)?;
    ///
    /// // Persist, then evict the same persistent handle when done.
    /// ctx.evict_control(Provision::Owner, transient, persistent)?;
    /// ctx.evict_control(Provision::Owner, persistent, persistent)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn evict_control(
        &mut self,
        auth: Provision,
        object_handle: impl Into<ObjectHandle>,
        persistent_handle: Persistent,
    ) -> Result<()> {
        let object = object_handle.into().value();
        let persistent = persistent_handle.value();
        self.execute(
            CommandRequest::new(TPM_CC_EVICT_CONTROL)
                .auth_handle(auth.value())
                .handle(object)
                .param(&persistent),
        )?
        .finish()?;
        if object == persistent {
            self.untrack(persistent);
        } else if let Some(e) = self.handles.get(object).cloned() {
            self.track(persistent, e.name, Some(e.auth));
        }
        Ok(())
    }
}
