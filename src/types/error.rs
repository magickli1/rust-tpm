//! Codec-layer errors (pre-send validation only).

use std::fmt;

/// Marshal/unmarshal and local structure validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Local validation failed before any I/O.
    InvalidInput {
        /// Short reason.
        reason: &'static str,
    },
}

impl Error {
    /// Shorthand for [`Error::InvalidInput`].
    pub fn invalid(reason: &'static str) -> Self {
        Self::InvalidInput { reason }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { reason } => write!(f, "invalid input: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

/// Crate result type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_invalid_helper() {
        let e = Error::invalid("boom");
        assert_eq!(e.to_string(), "invalid input: boom");
        assert_eq!(format!("{e:?}"), "InvalidInput { reason: \"boom\" }");
    }
}
