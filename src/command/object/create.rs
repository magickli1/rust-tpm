//! `TPM2_Create`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{
    CreationData, CreationTicket, Data, Digest, PcrSelectionList, Private, Public, SensitiveCreate,
};
use crate::tcti::Tcti;

/// `TPM2_Create` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreateResponse {
    /// Wrapped private area.
    pub out_private: Private,
    /// Public area.
    pub out_public: Public,
    /// Creation data.
    pub creation_data: CreationData,
    /// Digest of the creation data.
    pub creation_hash: Digest,
    /// Creation ticket.
    pub creation_ticket: CreationTicket,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_Create` under `parent_handle`. Returns [`CreateResponse`] (private, public, and creation data). The object is not loaded.
    pub fn create(
        &mut self,
        parent_handle: KeyHandle,
        in_sensitive: SensitiveCreate,
        in_public: Public,
        outside_info: Data,
        creation_pcr: PcrSelectionList,
    ) -> Result<CreateResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_CREATE)
                .auth_handle(parent_handle)
                .param_sized(&in_sensitive)
                .param_sized(&in_public)
                .param(&outside_info)
                .param(&creation_pcr),
        )?;
        let out_private = rsp.read()?;
        let out_public = rsp.read_sized()?;
        let creation_data = rsp.read_sized()?;
        let creation_hash = rsp.read()?;
        let creation_ticket = rsp.read()?;
        rsp.finish()?;
        Ok(CreateResponse {
            out_private,
            out_public,
            creation_data,
            creation_hash,
            creation_ticket,
        })
    }
}
