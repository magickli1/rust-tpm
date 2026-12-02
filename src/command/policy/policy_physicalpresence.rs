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
    /// `TPM2_PolicyPhysicalPresence`. Requires physical presence for `policy_session`.
    pub fn policy_physical_presence(&mut self, policy_session: PolicySession) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_PHYSICAL_PRESENCE).handle(policy_session),
        )
    }
}
