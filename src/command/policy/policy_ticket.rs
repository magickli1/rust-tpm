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
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PolicyTicket`. Satisfies `policy_session` from a previously issued ticket.
    pub fn policy_ticket(
        &mut self,
        policy_session: PolicySession,
        timeout: Timeout,
        cp_hash_a: Digest,
        policy_ref: Nonce,
        auth_name: Name,
        ticket: AuthTicket,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_TICKET)
                .handle(policy_session)
                .param(&timeout)
                .param(&cp_hash_a)
                .param(&policy_ref)
                .param(&auth_name)
                .param(&ticket),
        )
    }
}
