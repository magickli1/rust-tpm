//! Policy session helpers shared by `TPM2_Policy_*` commands.

use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    pub(crate) fn policy_simple(&mut self, request: CommandRequest) -> Result<()> {
        self.execute(request)?.finish()
    }
}
