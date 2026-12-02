//! Part 3 — Self-Test Functions (`TPM2_SelfTest`, `TPM2_IncrementalSelfTest`, `TPM2_GetTestResult`, …).

mod gettestresult;
mod incrementalselftest;
mod selftest;
mod vendortcgtest;

pub use gettestresult::GetTestResultResponse;
