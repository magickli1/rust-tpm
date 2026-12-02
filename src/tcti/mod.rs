//! TPM 2.0 TCTI: device, swtpm, and mssim backends over [`Tcti`].
//!
//! # Layout
//!
//! * `transport` — [`Tcti`] trait (sync transmit/receive)
//! * `error` / `kind` — transport errors and backend identifiers
//! * `frame` — TPM header-framed read/write helpers (crate-private)
//! * `tcp` — shared TCP helpers for simulator backends (crate-private)
//! * `device` / `swtpm` / `mssim` — concrete transports (feature-gated)
//! * `tctildr` — name/conf parsing and [`LoadedTcti`]
//! * [`mock`] — queued-response test double and reply builders
//!
//! **Runtime selection:** [`TctiNameConf`] (env: `TPM2TOOLS_TCTI` for
//! compatibility, then `TCTI`) and [`load()`] → [`LoadedTcti`] or
//! [`TctiNameConf::open`] → `Box<dyn Tcti>`.
//!
//! **Compile-time selection:** Cargo features `device`, `swtpm`, `mssim` (defaults
//! include all three). There is **no** dynamic shared-object TCTI plugin loading.

// Framed I/O is only needed by device/swtpm/mssim (and their unit tests).
#[cfg(any(feature = "device", feature = "swtpm", feature = "mssim", test))]
pub(crate) mod frame;
mod kind;
mod transport;

pub mod tctildr;

#[cfg(any(feature = "swtpm", feature = "mssim"))]
pub(crate) mod tcp;

#[cfg(feature = "device")]
mod device;
#[cfg(feature = "mssim")]
mod mssim;
#[cfg(feature = "swtpm")]
mod swtpm;

pub mod error;

/// Mock TCTI and response builders for offline tests.
pub mod mock;

pub use error::{Error, Result};
pub use kind::TctiKind;
pub use mock::MockTcti;
pub use tctildr::{load, LoadedTcti, TctiNameConf};
pub use transport::Tcti;

#[cfg(feature = "device")]
pub use device::DeviceTcti;
#[cfg(feature = "mssim")]
pub use mssim::MssimTcti;
#[cfg(feature = "swtpm")]
pub use swtpm::SwtpmTcti;
