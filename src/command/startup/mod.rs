//! Startup and shutdown (Part 3 startup family).

mod shutdown;

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::StartupType;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_Startup`. Starts the TPM with `startup_type` (`Clear` or `State`).
    pub fn startup(&mut self, startup_type: StartupType) -> Result<()> {
        self.execute(CommandRequest::new(TPM_CC_STARTUP).param(&startup_type))?
            .finish()
    }
}
