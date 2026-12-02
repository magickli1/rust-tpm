//! Part 3 — Self-Test Functions (`TPM2_SelfTest`, `TPM2_IncrementalSelfTest`, `TPM2_GetTestResult`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::Data;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_Vendor_TCG_Test`. Returns vendor-defined output for `input_data`.
    pub fn vendor_tcg_test(&mut self, input_data: Data) -> Result<Data> {
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_VENDOR_TCG_TEST).param(&input_data))?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
