//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context, ResponseBody};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

/// `TPM2_Commit` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommitResponse {
    /// Optional point K.
    pub k: Option<EccPoint>,
    /// Optional point L.
    pub l: Option<EccPoint>,
    /// Optional point E.
    pub e: Option<EccPoint>,
    /// Commit counter.
    pub counter: u16,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_Commit`. Pass [`EccPoint::default()`] for an empty `p1`.
    pub fn commit(
        &mut self,
        sign_handle: KeyHandle,
        p1: EccPoint,
        s2: SensitiveData,
        y2: EccParameter,
    ) -> Result<CommitResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_COMMIT)
                .auth_handle(sign_handle)
                .param_sized(&p1)
                .param(&s2)
                .param(&y2),
        )?;
        let k = read_optional_point(&mut rsp)?;
        let l = read_optional_point(&mut rsp)?;
        let e = read_optional_point(&mut rsp)?;
        let counter = rsp.read()?;
        rsp.finish()?;
        Ok(CommitResponse { k, l, e, counter })
    }
}

fn read_optional_point(rsp: &mut ResponseBody) -> Result<Option<EccPoint>> {
    let point: EccPoint = rsp.read_sized()?;
    // A TPM Empty Point has two empty coordinate buffers.
    Ok((!point.x.is_empty() || !point.y.is_empty()).then_some(point))
}
