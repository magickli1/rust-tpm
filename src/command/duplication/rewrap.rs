//! Part 3 — Duplication Commands (`TPM2_Duplicate`, `TPM2_Rewrap`, `TPM2_Import`).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{EncryptedSecret, Name, Private};
use crate::tcti::Tcti;

/// `TPM2_Rewrap` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RewrapResponse {
    /// Re-wrapped duplicate.
    pub out_duplicate: Private,
    /// Seed encrypted to the new parent.
    pub out_sym_seed: EncryptedSecret,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_Rewrap` (`None` parents = `TPM_RH_NULL`). Returns [`RewrapResponse`].
    pub fn rewrap(
        &mut self,
        old_parent: Option<KeyHandle>,
        new_parent: Option<KeyHandle>,
        in_duplicate: Private,
        name: Name,
        in_sym_seed: EncryptedSecret,
    ) -> Result<RewrapResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_REWRAP)
                .auth_handle(old_parent.map_or(TPM_RH_NULL, KeyHandle::value))
                .handle(new_parent.map_or(TPM_RH_NULL, KeyHandle::value))
                .param(&in_duplicate)
                .param(&name)
                .param(&in_sym_seed),
        )?;
        let out_duplicate = rsp.read()?;
        let out_sym_seed = rsp.read()?;
        rsp.finish()?;
        Ok(RewrapResponse {
            out_duplicate,
            out_sym_seed,
        })
    }
}
