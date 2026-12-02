//! Enhanced-authorization (policy) commands.
//!
//! PolicyAuthValue / PolicyPassword mark the session so the executor sends
//! an HMAC or the clear authValue the next time the session authorizes an
//! entity; PolicyRestart clears the mark.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{NvIndexHandle, PolicySession};
use crate::command::structures::*;
use crate::command::tpmi::{ArithmeticOperation, NvAuth};
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PolicyNV`. Asserts `operand_b` against bytes of `nv_index` at `offset` (`operation`).
    pub fn policy_nv(
        &mut self,
        auth_handle: NvAuth,
        nv_index: NvIndexHandle,
        policy_session: PolicySession,
        operand_b: Operand,
        offset: u16,
        operation: ArithmeticOperation,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_NV)
                .auth_handle(auth_handle.value())
                .handle(nv_index)
                .handle(policy_session)
                .param(&operand_b)
                .param(&offset)
                .param(&operation),
        )
    }
}
