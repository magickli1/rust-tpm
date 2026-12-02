//! Capability queries.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::PublicParameters;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_TestParms` (`TPMT_PUBLIC_PARMS`).
    pub fn test_parms(&mut self, parameters: PublicParameters) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_TEST_PARMS)
                .param(&parameters.object_type())
                .param(&parameters),
        )?
        .finish()
    }
}
