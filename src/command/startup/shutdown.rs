//! Startup and shutdown (Part 3 startup family).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::StartupType;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_Shutdown`. Prepares the TPM to power off with `shutdown_type`.
    pub fn shutdown(&mut self, shutdown_type: StartupType) -> Result<()> {
        self.execute(CommandRequest::new(TPM_CC_SHUTDOWN).param(&shutdown_type))?
            .finish()
    }
}
