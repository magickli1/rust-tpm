//! `TPM2_CreatePrimary`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{
    CreationData, CreationTicket, Data, Digest, Name, PcrSelectionList, Public, SensitiveCreate,
};
use crate::command::tpmi::Hierarchy;
use crate::tcti::Tcti;

use super::name_match::{name_matches, NAME_MISMATCH};

/// `TPM2_CreatePrimary` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreatePrimaryResponse {
    /// Loaded primary object (flushed when the Context drops unless closed).
    pub object_handle: KeyHandle,
    /// Public area.
    pub out_public: Public,
    /// Creation data.
    pub creation_data: CreationData,
    /// Digest of the creation data.
    pub creation_hash: Digest,
    /// Creation ticket.
    pub creation_ticket: CreationTicket,
    /// Object Name.
    pub name: Name,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_CreatePrimary` in `primary_handle`. Returns the loaded primary ([`CreatePrimaryResponse`]).
    /// The new object's authValue is taken from `in_sensitive`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{
    ///     Data, Hierarchy, PcrSelectionList, PrimaryTemplate, SensitiveCreate, StartupType,
    /// };
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    /// let primary = ctx.create_primary(
    ///     Hierarchy::Endorsement,
    ///     SensitiveCreate::default(),
    ///     PrimaryTemplate::EkEccNistP256H2.to_public()?,
    ///     Data::default(),
    ///     PcrSelectionList::default(),
    /// )?;
    /// let _ = primary.object_handle;
    /// # Ok(())
    /// # }
    /// ```
    pub fn create_primary(
        &mut self,
        primary_handle: Hierarchy,
        in_sensitive: SensitiveCreate,
        in_public: Public,
        outside_info: Data,
        creation_pcr: PcrSelectionList,
    ) -> Result<CreatePrimaryResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_CREATE_PRIMARY)
                .auth_handle(primary_handle.value())
                .param_sized(&in_sensitive)
                .param_sized(&in_public)
                .param(&outside_info)
                .param(&creation_pcr)
                .response_handles(1)
                .creates_handle(),
        )?;
        let out_public: Public = rsp.read_sized()?;
        let creation_data = rsp.read_sized()?;
        let creation_hash = rsp.read()?;
        let creation_ticket = rsp.read()?;
        let name: Name = rsp.read()?;
        rsp.finish()?;
        rsp.ensure(name_matches(&out_public, &name)?, NAME_MISMATCH)?;
        let handle = self.track_created(
            &rsp,
            &[TPM_HT_TRANSIENT],
            Some(name.clone()),
            Some(in_sensitive.user_auth().clone()),
        )?;
        Ok(CreatePrimaryResponse {
            object_handle: KeyHandle::from_tpm(handle),
            out_public,
            creation_data,
            creation_hash,
            creation_ticket,
            name,
        })
    }
}
