//! `TPM2_Load`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Name, Private, Public};
use crate::tcti::Tcti;

use super::name_match::{name_matches, NAME_MISMATCH};

impl<T: Tcti> Context<T> {
    /// `TPM2_Load`. Returns the key handle. Use [`Context::tr_get_name`] to read its cached Name.
    /// Set the object's authValue with [`Context::tr_set_auth`] before use.
    pub fn load(
        &mut self,
        parent_handle: KeyHandle,
        in_private: Private,
        in_public: Public,
    ) -> Result<KeyHandle> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_LOAD)
                .auth_handle(parent_handle)
                .param(&in_private)
                .param_sized(&in_public)
                .response_handles(1)
                .creates_handle(),
        )?;
        let name: Name = rsp.read()?;
        rsp.finish()?;
        rsp.ensure(name_matches(&in_public, &name)?, NAME_MISMATCH)?;
        let handle = self.track_created(&rsp, &[TPM_HT_TRANSIENT], Some(name), None)?;
        Ok(KeyHandle::from_tpm(handle))
    }
}
