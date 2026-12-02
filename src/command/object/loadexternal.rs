//! `TPM2_LoadExternal`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Name, Public, Sensitive};
use crate::command::tpmi::Hierarchy;
use crate::tcti::Tcti;

use super::load::LoadResponse;

impl<T: Tcti> Context<T> {
    /// `TPM2_LoadExternal` (`in_private` empty for a public-only load). Returns the loaded object ([`LoadResponse`]).
    pub fn load_external(
        &mut self,
        in_private: Sensitive,
        in_public: Public,
        hierarchy: Hierarchy,
    ) -> Result<LoadResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_LOAD_EXTERNAL)
                .param(&in_private)
                .param_sized(&in_public)
                .param(&hierarchy)
                .response_handles(1)
                .creates_handle(),
        )?;
        let name: Name = rsp.read()?;
        rsp.finish()?;
        let handle = self.track_created(&rsp, &[TPM_HT_TRANSIENT], Some(name.clone()), None)?;
        Ok(LoadResponse {
            object_handle: KeyHandle::from_tpm(handle),
            name,
        })
    }
}
