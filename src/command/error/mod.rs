//! Context-layer errors: merges marshal, TCTI, and TPM response semantics.

use std::fmt;
use std::io;

use crate::types::constants::CommandCode;
pub use crate::types::{decode_response_code, DecodedResponseCode, RcSubject, ResponseCode};

/// Public error type for Context command execution.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Local validation or marshaling failed; nothing was sent.
    InvalidInput {
        /// Short reason for callers / CLI.
        reason: &'static str,
    },
    /// The TCTI failed before any command byte was written; safe to retry.
    Tcti {
        /// Backend I/O error.
        source: io::Error,
    },
    /// Bytes may have been sent; no complete, size-consistent response.
    OutcomeUnknown {
        /// Command in flight, when known.
        command: Option<CommandCode>,
        /// Nested cause when available.
        source: Option<io::Error>,
        /// Short reason for callers / CLI.
        reason: &'static str,
    },
    /// The TPM returned a non-success response code.
    Tpm {
        /// Response code (after internal warning retries).
        rc: ResponseCode,
        /// Command that failed.
        command: CommandCode,
    },
    /// Success RC but parse or session authentication failed.
    ResponseUnverified {
        /// Command that executed.
        command: CommandCode,
        /// Candidate handle reported by the TPM. Verify its identity before cleanup.
        created_handle: Option<u32>,
        /// Short reason for callers / CLI.
        reason: &'static str,
    },
}

impl Error {
    /// Shorthand for [`Error::InvalidInput`].
    pub(crate) fn invalid(reason: &'static str) -> Self {
        Self::InvalidInput { reason }
    }

    /// TPM response code for [`Error::Tpm`].
    pub fn response_code(&self) -> Option<ResponseCode> {
        match self {
            Self::Tpm { rc, .. } => Some(*rc),
            _ => None,
        }
    }

    /// One actionable suggestion for the caller.
    pub fn suggestion(&self) -> &'static str {
        match self {
            Self::InvalidInput { reason } if reason.contains("PCR") => {
                "check PCR selection syntax, bank allocation, and PCR indexes (0..31)"
            }
            Self::InvalidInput { reason } if reason.contains("Name unknown") => {
                "call tr_from_tpm_public for externally created handles before HMAC/policy use"
            }
            Self::InvalidInput { .. } => "check the command arguments",
            Self::Tcti { .. } => {
                "check the transport configuration and simulator or device reachability"
            }
            Self::Tpm { rc, .. } if rc.base() == ResponseCode::INITIALIZE => {
                "run Startup(CLEAR) first"
            }
            Self::Tpm { rc, .. }
                if rc.base() == ResponseCode::AUTH_FAIL
                    || rc.base() == ResponseCode::BAD_AUTH
                    || rc.base() == ResponseCode::POLICY_FAIL =>
            {
                "authentication failed — check password or PCR policy"
            }
            Self::Tpm { rc, .. } if rc.base() == ResponseCode::HANDLE => {
                "invalid or flushed handle — query/ReadPublic before reuse"
            }
            Self::Tpm { .. } => {
                "inspect TPM_RC against the Library spec; retry after Flush if needed"
            }
            Self::OutcomeUnknown { reason, .. } if reason.contains("pubkey") => {
                "certificate public key does not match TPM object — check identity profile"
            }
            Self::OutcomeUnknown { .. } => {
                "execution outcome unknown — query handle/Name before assuming state"
            }
            Self::ResponseUnverified { .. } => {
                "response unverified — verify TPM resource state before retrying"
            }
        }
    }
}

impl From<crate::types::Error> for Error {
    fn from(e: crate::types::Error) -> Self {
        match e {
            crate::types::Error::InvalidInput { reason } => Self::InvalidInput { reason },
        }
    }
}

impl From<crate::tcti::Error> for Error {
    fn from(e: crate::tcti::Error) -> Self {
        match e {
            crate::tcti::Error::InvalidInput { reason } => Self::InvalidInput { reason },
            crate::tcti::Error::Tcti { source } => Self::Tcti { source },
            crate::tcti::Error::OutcomeUnknown { source, reason } => Self::OutcomeUnknown {
                command: None,
                source,
                reason,
            },
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { reason } => write!(f, "invalid input: {reason}"),
            Self::Tcti { source } => write!(f, "tcti error: {source}"),
            Self::OutcomeUnknown {
                reason,
                source,
                command,
            } => {
                write!(f, "execution outcome unknown: {reason}")?;
                if let Some(cmd) = command {
                    write!(f, " (command {cmd:?})")?;
                }
                if let Some(e) = source {
                    write!(f, " ({e})")?;
                }
                Ok(())
            }
            Self::Tpm { rc, command } => write!(f, "{command} failed: {rc}"),
            Self::ResponseUnverified {
                command,
                reason,
                created_handle,
            } => {
                write!(f, "{command} response unverified: {reason}")?;
                if let Some(h) = created_handle {
                    write!(f, " (created handle 0x{h:08X})")?;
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

/// Context result type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::constants::{
        CommandCode, TPM_CC_CREATE, TPM_CC_CREATE_PRIMARY, TPM_CC_GET_RANDOM, TPM_CC_READ_PUBLIC,
        TPM_CC_STARTUP, TPM_CC_UNSEAL,
    };
    use std::io;

    #[test]
    fn suggestions_display_and_conversions() {
        let invalid_pcr = Error::InvalidInput {
            reason: "bad PCR list",
        };
        assert!(invalid_pcr.suggestion().contains("PCR"));
        assert_eq!(invalid_pcr.to_string(), "invalid input: bad PCR list");
        assert!(invalid_pcr.response_code().is_none());

        let name = Error::InvalidInput {
            reason: "Name unknown for handle",
        };
        assert!(name.suggestion().contains("tr_from_tpm_public"));

        let other_invalid = Error::invalid("x");
        assert!(other_invalid.suggestion().contains("arguments"));

        let tcti = Error::Tcti {
            source: io::Error::other("down"),
        };
        assert!(tcti.suggestion().contains("simulator"));
        assert!(tcti.to_string().contains("tcti error"));
        assert!(std::error::Error::source(&tcti).is_some());

        let init = Error::Tpm {
            rc: ResponseCode::INITIALIZE,
            command: CommandCode::from(TPM_CC_STARTUP),
        };
        assert!(init.suggestion().contains("Startup"));
        assert_eq!(init.response_code(), Some(ResponseCode::INITIALIZE));
        assert!(init.to_string().contains("failed"));

        for rc in [
            ResponseCode::AUTH_FAIL,
            ResponseCode::BAD_AUTH,
            ResponseCode::POLICY_FAIL,
        ] {
            let e = Error::Tpm {
                rc,
                command: CommandCode::from(TPM_CC_UNSEAL),
            };
            assert!(e.suggestion().contains("authentication"));
        }

        let handle = Error::Tpm {
            rc: ResponseCode::HANDLE,
            command: CommandCode::from(TPM_CC_READ_PUBLIC),
        };
        assert!(handle.suggestion().contains("handle"));

        let other_tpm = Error::Tpm {
            rc: ResponseCode::FAILURE,
            command: CommandCode::from(TPM_CC_GET_RANDOM),
        };
        assert!(other_tpm.suggestion().contains("Library spec"));

        let outcome_pubkey = Error::OutcomeUnknown {
            command: Some(CommandCode::from(TPM_CC_CREATE_PRIMARY)),
            source: Some(io::Error::other("x")),
            reason: "pubkey mismatch",
        };
        assert!(outcome_pubkey.suggestion().contains("certificate"));
        let s = outcome_pubkey.to_string();
        assert!(s.contains("outcome unknown"));
        assert!(s.contains("CreatePrimary"));
        assert!(std::error::Error::source(&outcome_pubkey).is_some());

        let outcome_other = Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: "mid-flight",
        };
        assert!(outcome_other.suggestion().contains("query handle"));

        let unverified = Error::ResponseUnverified {
            command: CommandCode::from(TPM_CC_CREATE),
            created_handle: Some(0x8000_0001),
            reason: "hmac fail",
        };
        assert!(unverified
            .suggestion()
            .contains("verify TPM resource state"));
        assert!(unverified.to_string().contains("0x80000001"));

        let from_types: Error = crate::types::Error::invalid("local").into();
        assert!(matches!(from_types, Error::InvalidInput { .. }));

        let from_tcti_invalid: Error = crate::tcti::Error::invalid("bad conf").into();
        assert!(matches!(from_tcti_invalid, Error::InvalidInput { .. }));
        let from_tcti_io: Error = crate::tcti::Error::Tcti {
            source: io::Error::other("e"),
        }
        .into();
        assert!(matches!(from_tcti_io, Error::Tcti { .. }));
        let from_tcti_unknown: Error = crate::tcti::Error::OutcomeUnknown {
            source: None,
            reason: "partial",
        }
        .into();
        assert!(matches!(from_tcti_unknown, Error::OutcomeUnknown { .. }));
    }
}
