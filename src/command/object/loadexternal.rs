//! `TPM2_LoadExternal`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Name, Public, Sensitive};
use crate::command::tpmi::Hierarchy;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// Load an external object with its sensitive area (`TPM2_LoadExternal`).
    pub fn load_external(
        &mut self,
        in_private: Sensitive,
        in_public: Public,
        hierarchy: Hierarchy,
    ) -> Result<KeyHandle> {
        self.load_external_with_sensitive(&in_private, in_public, hierarchy)
    }

    /// Load only the public area of an external object (`TPM2_LoadExternal`).
    pub fn load_external_public(
        &mut self,
        public: Public,
        hierarchy: Hierarchy,
    ) -> Result<KeyHandle> {
        self.load_external_with_sensitive(&Sensitive::default(), public, hierarchy)
    }

    fn load_external_with_sensitive(
        &mut self,
        sensitive: &Sensitive,
        public: Public,
        hierarchy: Hierarchy,
    ) -> Result<KeyHandle> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_LOAD_EXTERNAL)
                .param(sensitive)
                .param_sized(&public)
                .param(&hierarchy)
                .response_handles(1)
                .creates_handle(),
        )?;
        let name: Name = rsp.read()?;
        rsp.finish()?;
        let handle = self.track_created(&rsp, &[TPM_HT_TRANSIENT], Some(name), None)?;
        Ok(KeyHandle::from_tpm(handle))
    }
}
