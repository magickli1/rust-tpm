//! Part 3 — Firmware Upgrade Commands (`TPM2_FieldUpgradeStart`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::{Digest, Signature};
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_FieldUpgradeStart`. Starts a field upgrade using `fu_digest` and `manifest_signature`.
    pub fn field_upgrade_start(
        &mut self,
        authorization: AuthHandle,
        key_handle: KeyHandle,
        fu_digest: Digest,
        manifest_signature: Signature,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_FIELD_UPGRADE_START)
                .auth_handle(authorization.value())
                .handle(key_handle)
                .param(&fu_digest)
                .param(&manifest_signature),
        )?
        .finish()
    }
}
