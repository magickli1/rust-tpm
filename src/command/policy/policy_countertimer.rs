//! Enhanced-authorization (policy) commands.
//!
//! PolicyAuthValue / PolicyPassword mark the session so the executor sends
//! an HMAC or the clear authValue the next time the session authorizes an
//! entity; PolicyRestart clears the mark.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PolicySession;
use crate::command::structures::*;
use crate::command::tpmi::ArithmeticOperation;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PolicyCounterTimer`. Asserts `operand_b` against clock/timer data at `offset` (`operation`).
    pub fn policy_counter_timer(
        &mut self,
        policy_session: PolicySession,
        operand_b: Operand,
        offset: u16,
        operation: ArithmeticOperation,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_COUNTER_TIMER)
                .handle(policy_session)
                .param(&operand_b)
                .param(&offset)
                .param(&operation),
        )
    }
}
