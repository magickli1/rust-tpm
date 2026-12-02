//! Enhanced-authorization (policy) commands.
//!
//! PolicyAuthValue / PolicyPassword mark the session so the executor sends
//! an HMAC or the clear authValue the next time the session authorizes an
//! entity; PolicyRestart clears the mark.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PolicySession;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PolicyRestart`. Restarts `session_handle` (policy digest and the PolicyAuthValue / PolicyPassword mark).
    pub fn policy_restart(&mut self, session_handle: PolicySession) -> Result<()> {
        self.policy_simple(CommandRequest::new(TPM_CC_POLICY_RESTART).handle(session_handle))?;
        self.policy_auth.remove(&session_handle.value());
        Ok(())
    }
}
