//! Part 3 — Hierarchy Commands (`TPM2_Clear`, `TPM2_HierarchyControl`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::Digest;
use crate::command::tpmi::{AuthHandle, HashingAlgorithm};
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_SetPrimaryPolicy`. Sets the auth policy of `auth_handle` to `auth_policy` (`hash_alg`).
    pub fn set_primary_policy(
        &mut self,
        auth_handle: AuthHandle,
        auth_policy: Digest,
        hash_alg: HashingAlgorithm,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_SET_PRIMARY_POLICY)
                .auth_handle(auth_handle.value())
                .param(&auth_policy)
                .param(&hash_alg),
        )?
        .finish()
    }
}
