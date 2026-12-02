//! Part 3 — Firmware Upgrade Commands (`TPM2_FieldUpgradeStart`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::{MaxBuffer, TaggedHash};
use crate::tcti::Tcti;

/// `TPM2_FieldUpgradeData` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FieldUpgradeDataResponse {
    /// Digest of the next block (`TPM_ALG_NULL` when done).
    pub next_digest: TaggedHash,
    /// Digest of the first block.
    pub first_digest: TaggedHash,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_FieldUpgradeData`. Returns [`FieldUpgradeDataResponse`] (next-block and first-block digests).
    pub fn field_upgrade_data(&mut self, fu_data: MaxBuffer) -> Result<FieldUpgradeDataResponse> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_FIELD_UPGRADE_DATA).param(&fu_data))?;
        let next_digest = rsp.read()?;
        let first_digest = rsp.read()?;
        rsp.finish()?;
        Ok(FieldUpgradeDataResponse {
            next_digest,
            first_digest,
        })
    }
}
