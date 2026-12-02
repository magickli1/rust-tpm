//! `TPM2_Create`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{
    Auth, Data, PcrSelectionList, Private, Public, SensitiveCreate, SensitiveData,
};
use crate::tcti::Tcti;
use crate::types::CreationEvidence;

/// Optional inputs shared by [`Context::create`] and [`Context::create_primary`].
///
/// The default uses empty authorization, sensitive data, outside information,
/// and PCR selection.
#[derive(Default)]
pub struct CreateOptions {
    /// Authorization value for the new object.
    pub auth: Auth,
    /// Initial sensitive data, such as plaintext to seal.
    pub sensitive_data: SensitiveData,
    /// Data the TPM includes in its creation evidence.
    pub outside_info: Data,
    /// PCR banks and indices to include in the creation evidence.
    pub creation_pcr: PcrSelectionList,
}

impl<T: Tcti> Context<T> {
    /// Create an object under `parent_handle` with `TPM2_Create`.
    ///
    /// Returns its wrapped private area, public area, and creation evidence.
    /// Use [`Context::load`] to load the two areas into the TPM.
    pub fn create(
        &mut self,
        parent_handle: KeyHandle,
        public: Public,
        options: CreateOptions,
    ) -> Result<(Private, Public, CreationEvidence)> {
        let sensitive = SensitiveCreate::new(options.auth, options.sensitive_data);
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_CREATE)
                .auth_handle(parent_handle)
                .param_sized(&sensitive)
                .param_sized(&public)
                .param(&options.outside_info)
                .param(&options.creation_pcr),
        )?;
        let private = rsp.read()?;
        let public = rsp.read_sized()?;
        let evidence = CreationEvidence {
            data: rsp.read_sized()?,
            hash: rsp.read()?,
            ticket: rsp.read()?,
        };
        rsp.finish()?;
        Ok((private, public, evidence))
    }
}
