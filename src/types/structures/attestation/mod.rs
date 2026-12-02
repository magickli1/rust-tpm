//! Part 2 §10.11 TPM Attestation Structures.

mod attest;

pub use attest::{Attest, AttestInfo};

use crate::types::algorithm::Signature;

/// `TPM2_GetCommandAuditDigest` / `TPM2_GetSessionAuditDigest` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditDigestResponse {
    /// Audit digest attestation.
    pub audit_info: Attest,
    /// Signature over `audit_info`, or [`Signature::Null`] with a null signing handle.
    pub signature: Signature,
}
