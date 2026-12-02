//! Enhanced-authorization (policy) commands.
//!
//! PolicyAuthValue / PolicyPassword mark the session so the executor sends
//! an HMAC or the clear authValue the next time the session authorizes an
//! entity; PolicyRestart clears the mark.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{ObjectHandle, PolicySession};
use crate::command::structures::*;
use crate::tcti::Tcti;

use super::policy_signed::PolicyTicketResponse;
impl<T: Tcti> Context<T> {
    /// `TPM2_PolicySecret`. Extends `policy_session` using `auth_handle` and returns [`PolicyTicketResponse`].
    pub fn policy_secret(
        &mut self,
        auth_handle: impl Into<ObjectHandle>,
        policy_session: PolicySession,
        nonce_tpm: Nonce,
        cp_hash_a: Digest,
        policy_ref: Nonce,
        expiration: i32,
    ) -> Result<PolicyTicketResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_POLICY_SECRET)
                .auth_handle(auth_handle.into())
                .handle(policy_session)
                .param(&nonce_tpm)
                .param(&cp_hash_a)
                .param(&policy_ref)
                .param(&expiration),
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
