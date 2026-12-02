//! Part 3 — Duplication Commands (`TPM2_Duplicate`, `TPM2_Rewrap`, `TPM2_Import`).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, ObjectHandle};
use crate::command::structures::{Data, EncryptedSecret, Private, SymmetricDefinition};
use crate::tcti::Tcti;

/// `TPM2_Duplicate` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DuplicateResponse {
    /// TPM-generated inner wrapper key (when requested).
    pub encryption_key_out: Data,
    /// Duplicated private area.
    pub duplicate: Private,
    /// Seed encrypted to the new parent.
    pub out_sym_seed: EncryptedSecret,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_Duplicate` (`new_parent_handle` `None` = `TPM_RH_NULL`). Returns [`DuplicateResponse`].
    pub fn duplicate(
        &mut self,
        object_handle: impl Into<ObjectHandle>,
        new_parent_handle: Option<KeyHandle>,
        encryption_key_in: Data,
        symmetric_alg: SymmetricDefinition,
    ) -> Result<DuplicateResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_DUPLICATE)
                .auth_handle(object_handle.into())
                .handle(new_parent_handle.map_or(TPM_RH_NULL, KeyHandle::value))
                .param(&encryption_key_in)
                .param(&symmetric_alg),
        )?;
        let encryption_key_out = rsp.read()?;
        let duplicate = rsp.read()?;
        let out_sym_seed = rsp.read()?;
        rsp.finish()?;
        Ok(DuplicateResponse {
            encryption_key_out,
            duplicate,
            out_sym_seed,
        })
    }
}
