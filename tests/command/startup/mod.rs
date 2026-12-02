//! Startup / simulator bring-up (mirrors `src/command/startup`).

mod shutdown;

#[cfg(feature = "integration-mssim")]
mod mssim;
#[cfg(feature = "integration-swtpm")]
mod swtpm;

#[cfg(any(feature = "integration-swtpm", feature = "integration-mssim"))]
mod simulator_smoke;
