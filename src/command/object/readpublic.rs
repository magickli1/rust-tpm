//! `TPM2_ReadPublic`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::{Name, Public};
use crate::tcti::Tcti;

use super::name_match::{name_matches, NAME_MISMATCH};

/// `TPM2_ReadPublic` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadPublicResponse {
    /// Public area.
    pub out_public: Public,
    /// Object Name.
    pub name: Name,
    /// Qualified Name.
    pub qualified_name: Name,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_ReadPublic`. Returns [`ReadPublicResponse`] (public area, Name, and qualified Name).
    pub fn read_public(
        &mut self,
        object_handle: impl Into<ObjectHandle>,
    ) -> Result<ReadPublicResponse> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_READ_PUBLIC).handle(object_handle.into()))?;
        let out_public: Public = rsp.read_sized()?;
        let name: Name = rsp.read()?;
        let qualified_name = rsp.read()?;
        rsp.finish()?;
        rsp.ensure(name_matches(&out_public, &name)?, NAME_MISMATCH)?;
        Ok(ReadPublicResponse {
            out_public,
            name,
            qualified_name,
        })
    }
}
