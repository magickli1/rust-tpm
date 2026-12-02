//! Part 3 — Self-Test Functions (`TPM2_SelfTest`, `TPM2_IncrementalSelfTest`, `TPM2_GetTestResult`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_SelfTest`. `full_test` is the TPM `fullTest` selector.
    pub fn self_test(&mut self, full_test: bool) -> Result<()> {
        self.execute(CommandRequest::new(TPM_CC_SELF_TEST).param(&full_test))?
            .finish()
    }
}
