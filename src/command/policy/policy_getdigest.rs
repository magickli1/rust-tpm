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
    /// `TPM2_PolicyGetDigest`. Returns the current policy digest of `policy_session`.
    pub fn policy_get_digest(&mut self, policy_session: PolicySession) -> Result<Digest> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_POLICY_GET_DIGEST).handle(policy_session))?;
        let d = rsp.read()?;
        rsp.finish()?;
        Ok(d)
    }
}
