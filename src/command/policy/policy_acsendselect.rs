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
    /// `TPM2_Policy_AC_SendSelect`. Binds `policy_session` to the AC_Send object, auth, and component names.
    pub fn policy_ac_send_select(
        &mut self,
        policy_session: PolicySession,
        object_name: Name,
        auth_handle_name: Name,
        component_name: Name,
        include_object: bool,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_AC_SEND_SELECT)
                .handle(policy_session)
                .param(&object_name)
                .param(&auth_handle_name)
                .param(&component_name)
                .param(&include_object),
        )
    }
}
