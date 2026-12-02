//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::*;
use crate::command::tpmi::EccCurve;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ECC_Parameters`. Returns [`AlgorithmDetailEcc`] for `curve_id`.
    pub fn ecc_parameters(&mut self, curve_id: EccCurve) -> Result<AlgorithmDetailEcc> {
        let mut rsp = self.execute(CommandRequest::new(TPM_CC_ECC_PARAMETERS).param(&curve_id))?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
