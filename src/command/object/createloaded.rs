//! `TPM2_CreateLoaded`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::structures::{Name, Private, Public, SensitiveCreate, Template};
use crate::tcti::Tcti;

use super::name_match::{name_matches, NAME_MISMATCH};

/// `TPM2_CreateLoaded` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreateLoadedResponse {
    /// Loaded object (flushed when the Context drops unless closed).
    pub object_handle: KeyHandle,
    /// Wrapped private area.
    pub out_private: Private,
    /// Public area.
    pub out_public: Public,
    /// Object Name.
    pub name: Name,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_CreateLoaded` under `parent_handle`. Returns the loaded object ([`CreateLoadedResponse`]).
    /// The new object's authValue is taken from `in_sensitive`.
    pub fn create_loaded(
        &mut self,
        parent_handle: impl Into<ObjectHandle>,
        in_sensitive: SensitiveCreate,
        in_public: Template,
    ) -> Result<CreateLoadedResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_CREATE_LOADED)
                .auth_handle(parent_handle.into())
                .param_sized(&in_sensitive)
                .param_sized(&in_public)
                .response_handles(1)
                .creates_handle(),
        )?;
        let out_private = rsp.read()?;
        let out_public: Public = rsp.read_sized()?;
        let name: Name = rsp.read()?;
        rsp.finish()?;
        rsp.ensure(name_matches(&out_public, &name)?, NAME_MISMATCH)?;
        let handle = self.track_created(
            &rsp,
            &[TPM_HT_TRANSIENT],
            Some(name.clone()),
            Some(in_sensitive.user_auth().clone()),
        )?;
        Ok(CreateLoadedResponse {
            object_handle: KeyHandle::from_tpm(handle),
            out_private,
            out_public,
            name,
        })
    }
}
