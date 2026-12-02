//! Transport-layer errors (no TPM response codes).

use std::fmt;
use std::io;

/// TCTI failures before or during byte exchange.
#[derive(Debug)]
pub enum Error {
    /// Bad address, empty command, or other local args.
    InvalidInput {
        /// Short reason.
        reason: &'static str,
    },
    /// Nothing reached the device (safe to retry).
    Tcti {
        /// Backend I/O error.
        source: io::Error,
    },
    /// Send may have completed; response incomplete or inconsistent.
    OutcomeUnknown {
        /// Nested cause when available.
        source: Option<io::Error>,
        /// Short reason.
        reason: &'static str,
    },
}

impl Error {
    /// Shorthand for [`Error::InvalidInput`].
    pub fn invalid(reason: &'static str) -> Self {
        Self::InvalidInput { reason }
    }

    /// Backend name in conf/env but not built into this binary.
    pub fn backend_disabled(kind: crate::tcti::TctiKind) -> Self {
        Self::InvalidInput {
            reason: match kind {
                crate::tcti::TctiKind::Device => {
                    "device TCTI not enabled (rebuild tpm-tcti with feature `device`)"
                }
                crate::tcti::TctiKind::Swtpm => {
                    "swtpm TCTI not enabled (rebuild tpm-tcti with feature `swtpm`)"
                }
                crate::tcti::TctiKind::Mssim => {
                    "mssim TCTI not enabled (rebuild tpm-tcti with feature `mssim`)"
                }
            },
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { reason } => write!(f, "invalid input: {reason}"),
            Self::Tcti { source } => write!(f, "tcti error: {source}"),
            Self::OutcomeUnknown { reason, source } => {
                write!(f, "tcti outcome unknown: {reason}")?;
                if let Some(e) = source {
                    write!(f, " ({e})")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tcti { source } => Some(source),
            Self::OutcomeUnknown {
                source: Some(source),
                ..
            } => Some(source),
            _ => None,
        }
    }
}

/// Crate result type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcti::TctiKind;

    #[test]
    fn display_helpers_and_backend_disabled() {
        let invalid = Error::invalid("empty command");
        assert_eq!(invalid.to_string(), "invalid input: empty command");

        let tcti = Error::Tcti {
            source: io::Error::other("refused"),
        };
        assert!(tcti.to_string().contains("tcti error"));
        assert!(std::error::Error::source(&tcti).is_some());

        let unknown = Error::OutcomeUnknown {
            source: Some(io::Error::other("eof")),
            reason: "short read",
        };
        assert!(unknown.to_string().contains("outcome unknown"));
        assert!(unknown.to_string().contains("eof"));
        assert!(std::error::Error::source(&unknown).is_some());

        let unknown_bare = Error::OutcomeUnknown {
            source: None,
            reason: "size",
        };
        assert_eq!(unknown_bare.to_string(), "tcti outcome unknown: size");

        for kind in [TctiKind::Device, TctiKind::Swtpm, TctiKind::Mssim] {
            let e = Error::backend_disabled(kind);
            assert!(matches!(e, Error::InvalidInput { .. }));
            assert!(e.to_string().contains("not enabled"));
        }
    }
}
