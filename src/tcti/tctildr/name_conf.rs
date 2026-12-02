//! [`TctiNameConf`] — `name:conf` strings for selecting a TCTI backend.
//!
//! Environment (library helper [`TctiNameConf::from_environment_variable`]):
//! 1. `TPM2TOOLS_TCTI` — kept for compatibility
//! 2. `TCTI` — preferred generic name

use std::path::PathBuf;
use std::str::FromStr;

use super::{load, LoadedTcti};
use crate::tcti::error::{Error, Result};
use crate::tcti::kind::TctiKind;
use crate::tcti::Tcti;

const DEFAULT_DEVICE: &str = "/dev/tpmrm0";
const DEFAULT_HOST: &str = "localhost";
const DEFAULT_SWTPM_PORT: u16 = 2321;
const DEFAULT_MSSIM_PORT: u16 = 2321;

/// Loader configuration: backend **name** plus **conf** (`device:/dev/tpmrm0`,
/// `swtpm:host=127.0.0.1,port=2321`, `mssim:host=127.0.0.1,port=2321`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TctiNameConf {
    /// Character device (`tcti-device`).
    Device {
        /// Device path.
        path: PathBuf,
    },
    /// swtpm socket (`tcti-swtpm`).
    Swtpm {
        /// Host name or address.
        host: String,
        /// Command port.
        port: u16,
    },
    /// Microsoft / IBM reference simulator (`tcti-mssim`).
    Mssim {
        /// Host name or address.
        host: String,
        /// Command port (platform port is `port + 1`).
        port: u16,
    },
}

impl TctiNameConf {
    /// Read the first non-empty of `TPM2TOOLS_TCTI` (compatibility), then `TCTI`.
    pub fn from_environment_variable() -> Result<Self> {
        for key in ["TPM2TOOLS_TCTI", "TCTI"] {
            if let Ok(v) = std::env::var(key) {
                if !v.is_empty() {
                    return v.parse();
                }
            }
        }
        Err(Error::invalid("neither TPM2TOOLS_TCTI nor TCTI is set"))
    }

    /// Backend discriminator for runtime dispatch.
    pub const fn kind(&self) -> TctiKind {
        match self {
            Self::Device { .. } => TctiKind::Device,
            Self::Swtpm { .. } => TctiKind::Swtpm,
            Self::Mssim { .. } => TctiKind::Mssim,
        }
    }

    /// Open the selected backend as [`LoadedTcti`] (static link; feature-gated).
    pub fn load(&self) -> Result<LoadedTcti> {
        load(self)
    }

    /// Open as `Box<dyn Tcti>` for `Context::new`.
    pub fn open(&self) -> Result<Box<dyn Tcti>> {
        Ok(Box::new(load(self)?))
    }
}

fn host_port(conf: &str, default_port: u16) -> Result<(String, u16)> {
    let mut host = DEFAULT_HOST.to_string();
    let mut port = default_port;
    for kv in conf.split(',').filter(|s| !s.is_empty()) {
        let (k, v) = kv
            .split_once('=')
            .ok_or(Error::invalid("TCTI conf entries must be key=value"))?;
        match k {
            "host" => host = v.to_string(),
            "port" => port = v.parse().map_err(|_| Error::invalid("invalid TCTI port"))?,
            _ => return Err(Error::invalid("unknown TCTI conf key")),
        }
    }
    Ok((host, port))
}

impl FromStr for TctiNameConf {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let (name, conf) = s.split_once(':').unwrap_or((s, ""));
        match name {
            "device" => Ok(Self::Device {
                path: PathBuf::from(if conf.is_empty() {
                    DEFAULT_DEVICE
                } else {
                    conf
                }),
            }),
            "swtpm" => {
                let (host, port) = host_port(conf, DEFAULT_SWTPM_PORT)?;
                Ok(Self::Swtpm { host, port })
            }
            "mssim" => {
                let (host, port) = host_port(conf, DEFAULT_MSSIM_PORT)?;
                Ok(Self::Mssim { host, port })
            }
            _ => Err(Error::invalid("unknown TCTI name (device, swtpm, mssim)")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tpm2_tss_syntax() {
        assert_eq!(
            "device:/dev/tpm0".parse::<TctiNameConf>().unwrap(),
            TctiNameConf::Device {
                path: "/dev/tpm0".into()
            }
        );
        assert_eq!(
            "device".parse::<TctiNameConf>().unwrap(),
            TctiNameConf::Device {
                path: DEFAULT_DEVICE.into()
            }
        );
        assert_eq!(
            "swtpm:host=127.0.0.1,port=2421"
                .parse::<TctiNameConf>()
                .unwrap(),
            TctiNameConf::Swtpm {
                host: "127.0.0.1".into(),
                port: 2421
            }
        );
        assert_eq!(
            "mssim:port=2400".parse::<TctiNameConf>().unwrap(),
            TctiNameConf::Mssim {
                host: DEFAULT_HOST.into(),
                port: 2400
            }
        );
        assert_eq!(
            "swtpm".parse::<TctiNameConf>().unwrap(),
            TctiNameConf::Swtpm {
                host: DEFAULT_HOST.into(),
                port: DEFAULT_SWTPM_PORT
            }
        );
        assert!("tabrmd".parse::<TctiNameConf>().is_err());
        assert!("swtpm:port=x".parse::<TctiNameConf>().is_err());
        assert!("swtpm:bogus".parse::<TctiNameConf>().is_err());
        assert!("mssim:path=/x".parse::<TctiNameConf>().is_err());
    }

    #[test]
    fn open_reports_backend_errors() {
        let dev = TctiNameConf::Device {
            path: "/no/such/tpm".into(),
        };
        let sw = TctiNameConf::Swtpm {
            host: "127.0.0.1".into(),
            port: 1,
        };
        #[cfg(not(feature = "mssim"))]
        let ms = TctiNameConf::Mssim {
            host: "127.0.0.1".into(),
            port: 1,
        };

        #[cfg(feature = "device")]
        assert!(
            matches!(dev.open(), Err(Error::Tcti { .. })),
            "missing device path must surface as Tcti I/O"
        );
        #[cfg(not(feature = "device"))]
        assert!(
            matches!(dev.open(), Err(Error::InvalidInput { .. })),
            "device backend disabled => InvalidInput"
        );

        #[cfg(feature = "swtpm")]
        assert!(sw.open().is_ok(), "swtpm defers connect until transmit");
        #[cfg(not(feature = "swtpm"))]
        assert!(
            matches!(sw.open(), Err(Error::InvalidInput { .. })),
            "swtpm backend disabled => InvalidInput"
        );

        #[cfg(not(feature = "mssim"))]
        assert!(
            matches!(ms.open(), Err(Error::InvalidInput { .. })),
            "mssim backend disabled => InvalidInput"
        );
    }

    #[cfg(feature = "mssim")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support the TCP timeout ioctl")]
    fn unreachable_mssim_reports_transport_error() {
        let config = TctiNameConf::Mssim {
            host: "127.0.0.1".into(),
            port: 1,
        };
        assert!(matches!(config.open(), Err(Error::Tcti { .. })));
    }

    /// Exclusive create under this crate's `target/` (shared with tools env tests).
    fn with_tcti_env_lock<R>(f: impl FnOnce() -> R) -> R {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/tcti-env-test.lock");
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => {
                    struct Guard(PathBuf);
                    impl Drop for Guard {
                        fn drop(&mut self) {
                            let _ = std::fs::remove_file(&self.0);
                        }
                    }
                    let _g = Guard(path);
                    return f();
                }
                Err(_) if std::time::Instant::now() >= deadline => {
                    panic!("timed out waiting for the TCTI env-test lock");
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
    }

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: test-only; restores prior process env for this key.
            unsafe {
                match self.prev.take() {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    fn guard(key: &'static str) -> EnvGuard {
        EnvGuard {
            key,
            prev: std::env::var_os(key),
        }
    }

    #[test]
    fn from_environment_tpm2tools_then_generic_tcti() {
        with_tcti_env_lock(|| {
            let _g1 = guard("TPM2TOOLS_TCTI");
            let _g2 = guard("TCTI");
            // SAFETY: test-only env mutation; Drop guards restore.
            unsafe {
                std::env::set_var("TPM2TOOLS_TCTI", "swtpm:host=10.0.0.2,port=3333");
                std::env::set_var("TCTI", "device:/dev/tpm0");
            }
            assert_eq!(
                TctiNameConf::from_environment_variable().unwrap(),
                TctiNameConf::Swtpm {
                    host: "10.0.0.2".into(),
                    port: 3333,
                }
            );
            // SAFETY: test-only env mutation; Drop guards restore.
            unsafe {
                std::env::remove_var("TPM2TOOLS_TCTI");
            }
            assert_eq!(
                TctiNameConf::from_environment_variable().unwrap(),
                TctiNameConf::Device {
                    path: "/dev/tpm0".into()
                }
            );
        });
    }
}
