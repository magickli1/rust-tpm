//! Part 3 — Self-Test Functions (`TPM2_SelfTest`, `TPM2_IncrementalSelfTest`, `TPM2_GetTestResult`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::{ResponseCode, Result};
use crate::command::structures::MaxBuffer;
use crate::tcti::Tcti;

/// `TPM2_GetTestResult` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GetTestResultResponse {
    /// Manufacturer-specific test information.
    pub out_data: MaxBuffer,
    /// Self-test result code.
    pub test_result: ResponseCode,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_GetTestResult`. Returns [`GetTestResultResponse`] (manufacturer data and the self-test code).
    pub fn get_test_result(&mut self) -> Result<GetTestResultResponse> {
        let mut rsp = self.execute(CommandRequest::new(TPM_CC_GET_TEST_RESULT))?;
        let out_data = rsp.read()?;
        let test_result = ResponseCode::from_raw(rsp.read()?);
        rsp.finish()?;
        Ok(GetTestResultResponse {
            out_data,
            test_result,
        })
    }
}
