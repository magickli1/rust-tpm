//! Heuristic format detection.

use crate::eventlog::{cel, error::EventLogError, ima, tcg, EventLogFormat};

/// Guess format from magic / line shape. Returns error when nothing matches or both TCG and IMA match.
pub fn detect_format(bytes: &[u8]) -> Result<EventLogFormat, EventLogError> {
    let mut candidates = 0u8;
    let mut pick = EventLogFormat::TcgBinary;

    if cel::looks_like_cel(bytes) {
        candidates += 1;
        pick = EventLogFormat::Cel;
    }
    if tcg::looks_like_tcg(bytes) {
        candidates += 1;
        pick = EventLogFormat::TcgBinary;
    }
    if ima::looks_like_ima_ascii(bytes) {
        candidates += 1;
        pick = EventLogFormat::Ima;
    }

    if candidates == 0 {
        return Err(EventLogError::InvalidData {
            reason: "unrecognized header",
        });
    }
    if candidates > 1 && ima::looks_like_ima_ascii(bytes) && tcg::looks_like_tcg(bytes) {
        return Err(EventLogError::AmbiguousFormat);
    }
    Ok(pick)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eventlog::{cel, ima, tcg};

    #[test]
    fn detects_each_format() {
        assert_eq!(
            detect_format(cel::synthetic_cel().as_slice()).unwrap(),
            EventLogFormat::Cel
        );
        assert_eq!(
            detect_format(&tcg::synthetic_spec_id_and_event()).unwrap(),
            EventLogFormat::TcgBinary
        );
        assert_eq!(
            detect_format(&ima::synthetic_ima()).unwrap(),
            EventLogFormat::Ima
        );
    }

    #[test]
    fn rejects_empty_garbage() {
        assert!(detect_format(b"not a log").is_err());
    }
}
