//! Event log errors.

use std::fmt;

/// Parse, serialize, or replay failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventLogError {
    /// Auto-detect could not pick a unique format.
    AmbiguousFormat,
    /// Input truncated or malformed.
    InvalidData {
        /// Context for callers.
        reason: &'static str,
    },
    /// Explicit format does not match bytes.
    FormatMismatch {
        /// Expected codec.
        expected: &'static str,
    },
}

impl fmt::Display for EventLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AmbiguousFormat => write!(f, "ambiguous event log format; use --format"),
            Self::InvalidData { reason } => write!(f, "invalid event log: {reason}"),
            Self::FormatMismatch { expected } => {
                write!(f, "bytes do not match format {expected}")
            }
        }
    }
}

impl std::error::Error for EventLogError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_variants() {
        assert!(EventLogError::AmbiguousFormat
            .to_string()
            .contains("ambiguous"));
        assert!(EventLogError::InvalidData { reason: "x" }
            .to_string()
            .contains("x"));
        assert!(EventLogError::FormatMismatch { expected: "cel" }
            .to_string()
            .contains("cel"));
    }
}
