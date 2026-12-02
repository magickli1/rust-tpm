//! Part 3 — Self-Test Functions (`TPM2_SelfTest`, `TPM2_IncrementalSelfTest`, `TPM2_GetTestResult`, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::AlgorithmId;
use crate::tcti::Tcti;
use crate::types::marshal::{decode_list, encode_list};

impl<T: Tcti> Context<T> {
    /// `TPM2_IncrementalSelfTest` → algorithms still to be tested (`toDoList`).
    pub fn incremental_self_test(&mut self, to_test: &[AlgorithmId]) -> Result<Vec<AlgorithmId>> {
        let mut params = Vec::new();
        encode_list(to_test, &mut params);
        let mut rsp =
            self.execute(CommandRequest::new(TPM_CC_INCREMENTAL_SELF_TEST).param(&params[..]))?;
        let list =
            rsp.read_with(|r| decode_list(r, 128).map_err(crate::command::error::Error::from))?;
        rsp.finish()?;
        Ok(list)
    }
}
