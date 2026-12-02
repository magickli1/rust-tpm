//! Part 3 — Duplication Commands (`TPM2_Duplicate`, `TPM2_Rewrap`, `TPM2_Import`).

mod duplicate;
mod import;
mod rewrap;

pub use duplicate::DuplicateResponse;
pub use rewrap::RewrapResponse;
