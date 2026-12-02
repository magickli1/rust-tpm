//! `TPM2_ObjectChangeAuth`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::structures::{Auth, Private};
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ObjectChangeAuth` → new `outPrivate` (the loaded object keeps its old authValue).
    pub fn object_change_auth(
        &mut self,
        object_handle: impl Into<ObjectHandle>,
        parent_handle: KeyHandle,
        new_auth: Auth,
    ) -> Result<Private> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_OBJECT_CHANGE_AUTH)
                .auth_handle(object_handle.into())
                .handle(parent_handle)
                .param(&new_auth),
        )?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
