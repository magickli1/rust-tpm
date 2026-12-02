//! Part 3 — Attestation Commands (`TPM2_Quote`, `TPM2_Certify`, audit digests, …).

mod certify;
mod certifycreation;
mod certifyx509;
mod getcommandauditdigest;
mod getsessionauditdigest;
mod gettime;
mod quote;

pub use certify::CertifyResponse;
pub use certifyx509::CertifyX509Response;
pub use gettime::GetTimeResponse;
pub use quote::QuoteResponse;

use crate::command::context::ResponseBody;
use crate::command::error::Result;
use crate::types::{Attest, AuditDigestResponse};

fn decode_audit_digest(
    mut response: ResponseBody,
    attest_type: u16,
) -> Result<AuditDigestResponse> {
    let audit_info: Attest = response.read_sized()?;
    response.ensure(
        audit_info.attest_type() == attest_type,
        "unexpected audit attestation type",
    )?;
    let signature = response.read()?;
    response.finish()?;
    Ok(AuditDigestResponse {
        audit_info,
        signature,
    })
}
