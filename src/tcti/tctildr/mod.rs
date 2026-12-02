//! Static **tctildr** — `name:conf` selection and backend open.
//!
//! This crate **does not** `dlopen` shared TCTI plugins; [`load`] dispatches to
//! Cargo-featured backends (`device`, `swtpm`, `mssim`).

mod name_conf;

pub use name_conf::TctiNameConf;

use crate::tcti::error::{Error, Result};
use crate::tcti::Tcti;
use crate::tcti::TctiKind;

#[cfg(feature = "device")]
use crate::tcti::DeviceTcti;
#[cfg(feature = "mssim")]
use crate::tcti::MssimTcti;
#[cfg(feature = "swtpm")]
use crate::tcti::SwtpmTcti;

/// Opened TCTI from [`load`] — one variant per statically linked backend.
#[derive(Debug)]
#[non_exhaustive]
pub enum LoadedTcti {
    /// Character device path (`/dev/tpmrm0`, …).
    #[cfg(feature = "device")]
    Device(DeviceTcti),
    /// swtpm TCP backend.
    #[cfg(feature = "swtpm")]
    Swtpm(SwtpmTcti),
    /// IBM / Microsoft reference simulator TCP backend.
    #[cfg(feature = "mssim")]
    Mssim(MssimTcti),
}

impl LoadedTcti {
    /// Which backend variant is active.
    pub fn kind(&self) -> TctiKind {
        match self {
            #[cfg(feature = "device")]
            Self::Device(_) => TctiKind::Device,
            #[cfg(feature = "swtpm")]
            Self::Swtpm(_) => TctiKind::Swtpm,
            #[cfg(feature = "mssim")]
            Self::Mssim(_) => TctiKind::Mssim,
            // Empty enum when no TCTI features are enabled; refs are still inhabited.
            #[cfg(not(any(feature = "device", feature = "swtpm", feature = "mssim")))]
            _ => unreachable!("no TCTI backends compiled in"),
        }
    }

    /// `true` when the given backend was enabled as a Cargo feature at build time.
    pub fn is_compiled(kind: TctiKind) -> bool {
        match kind {
            TctiKind::Device => cfg!(feature = "device"),
            TctiKind::Swtpm => cfg!(feature = "swtpm"),
            TctiKind::Mssim => cfg!(feature = "mssim"),
        }
    }

    pub(crate) fn require_compiled(kind: TctiKind) -> Result<()> {
        if Self::is_compiled(kind) {
            Ok(())
        } else {
            Err(Error::backend_disabled(kind))
        }
    }
}

impl Tcti for LoadedTcti {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        match self {
            #[cfg(feature = "device")]
            Self::Device(t) => t.transmit(command),
            #[cfg(feature = "swtpm")]
            Self::Swtpm(t) => t.transmit(command),
            #[cfg(feature = "mssim")]
            Self::Mssim(t) => t.transmit(command),
            #[cfg(not(any(feature = "device", feature = "swtpm", feature = "mssim")))]
            _ => {
                let _ = command;
                unreachable!("no TCTI backends compiled in")
            }
        }
    }
}

/// Open the backend described by `conf` (static dispatch; feature-gated backends).
pub fn load(conf: &TctiNameConf) -> Result<LoadedTcti> {
    LoadedTcti::require_compiled(conf.kind())?;
    #[cfg(not(any(feature = "device", feature = "swtpm", feature = "mssim")))]
    {
        let _ = conf;
        unreachable!("require_compiled rejects every backend when none are enabled");
    }
    #[cfg(any(feature = "device", feature = "swtpm", feature = "mssim"))]
    Ok(match conf {
        #[cfg(feature = "device")]
        TctiNameConf::Device { path } => LoadedTcti::Device(DeviceTcti::open(path)?),
        #[cfg(not(feature = "device"))]
        TctiNameConf::Device { .. } => unreachable!(),
        #[cfg(feature = "swtpm")]
        TctiNameConf::Swtpm { host, port } => {
            LoadedTcti::Swtpm(SwtpmTcti::new(host.clone(), *port))
        }
        #[cfg(not(feature = "swtpm"))]
        TctiNameConf::Swtpm { .. } => unreachable!(),
        #[cfg(feature = "mssim")]
        TctiNameConf::Mssim { host, port } => {
            let mut t = MssimTcti::connect(host, *port)?;
            t.power_on_nv()?;
            LoadedTcti::Mssim(t)
        }
        #[cfg(not(feature = "mssim"))]
        TctiNameConf::Mssim { .. } => unreachable!(),
    })
}
