//! `TPM2_Unseal`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::SensitiveData;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_Unseal`. Returns the sealed sensitive data ([`SensitiveData`]).
    pub fn unseal(&mut self, item_handle: impl Into<ObjectHandle>) -> Result<SensitiveData> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_UNSEAL).auth_handle(item_handle.into()))?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
