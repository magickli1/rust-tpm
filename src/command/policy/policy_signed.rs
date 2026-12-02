//! Enhanced-authorization (policy) commands.
//!
//! PolicyAuthValue / PolicyPassword mark the session so the executor sends
//! an HMAC or the clear authValue the next time the session authorizes an
//! entity; PolicyRestart clears the mark.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{KeyHandle, PolicySession};
use crate::command::structures::*;
use crate::tcti::Tcti;

/// `TPM2_PolicySigned` / `TPM2_PolicySecret` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyTicketResponse {
    /// TPM-defined expiration bytes (`TPM2B_TIMEOUT`).
    pub timeout: Timeout,
    /// Authorization ticket for `TPM2_PolicyTicket`.
    pub policy_ticket: AuthTicket,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_PolicySigned`. Extends `policy_session` and returns [`PolicyTicketResponse`] (timeout and ticket).
    #[allow(clippy::too_many_arguments, reason = "Part 3 parameter list")]
    pub fn policy_signed(
        &mut self,
        auth_object: KeyHandle,
        policy_session: PolicySession,
        nonce_tpm: Nonce,
        cp_hash_a: Digest,
        policy_ref: Nonce,
        expiration: i32,
        auth: Signature,
    ) -> Result<PolicyTicketResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_POLICY_SIGNED)
                .handle(auth_object)
                .handle(policy_session)
                .param(&nonce_tpm)
                .param(&cp_hash_a)
                .param(&policy_ref)
                .param(&expiration)
                .param(&auth),
        )?;
        let timeout = rsp.read()?;
        let policy_ticket = rsp.read()?;
        rsp.finish()?;
        Ok(PolicyTicketResponse {
            timeout,
            policy_ticket,
        })
    }
}
