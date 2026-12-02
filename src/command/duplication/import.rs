//! Part 3 — Duplication Commands (`TPM2_Duplicate`, `TPM2_Rewrap`, `TPM2_Import`).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Data, EncryptedSecret, Private, Public, SymmetricDefinition};
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_Import` → `outPrivate`.
    pub fn import(
        &mut self,
        parent_handle: KeyHandle,
        encryption_key: Data,
        object_public: Public,
        duplicate: Private,
        in_sym_seed: EncryptedSecret,
        symmetric_alg: SymmetricDefinition,
    ) -> Result<Private> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_IMPORT)
                .auth_handle(parent_handle)
                .param(&encryption_key)
                .param_sized(&object_public)
                .param(&duplicate)
                .param(&in_sym_seed)
                .param(&symmetric_alg),
        )?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
