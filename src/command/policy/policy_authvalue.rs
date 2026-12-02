//! Enhanced-authorization (policy) commands.
//!
//! PolicyAuthValue / PolicyPassword mark the session so the executor sends
//! an HMAC or the clear authValue the next time the session authorizes an
//! entity; PolicyRestart clears the mark.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PolicySession;
use crate::command::sessions::PolicyAuth;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PolicyAuthValue`: the session will carry an HMAC over the entity authValue.
    pub fn policy_auth_value(&mut self, policy_session: PolicySession) -> Result<()> {
        self.policy_simple(CommandRequest::new(TPM_CC_POLICY_AUTH_VALUE).handle(policy_session))?;
        self.policy_auth
            .insert(policy_session.value(), PolicyAuth::AuthValue);
        Ok(())
    }
}
