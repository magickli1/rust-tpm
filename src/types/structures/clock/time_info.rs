//! Time info (`TPMS_TIME_INFO`).

use super::clock_info::ClockInfo;
use crate::types::error::Result;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// Time and clock (`TPMS_TIME_INFO`).
#[doc(alias = "TPMS_TIME_INFO")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeInfo {
    /// Milliseconds since last `_TPM_Init`.
    pub time: u64,
    /// Clock state.
    pub clock_info: ClockInfo,
}

impl Decode for TimeInfo {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            time: r.u64()?,
            clock_info: ClockInfo::decode(r)?,
        })
    }
}

impl Encode for TimeInfo {
    fn encode(&self, out: &mut Vec<u8>) {
        self.time.encode(out);
        self.clock_info.encode(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_nests_clock_info() {
        let t = TimeInfo {
            time: 42,
            clock_info: ClockInfo {
                clock: 99,
                reset_count: 1,
                restart_count: 2,
                safe: true,
            },
        };
        let s = t.to_string();
        assert!(s.starts_with("TimeInfo {"));
        assert!(s.contains("time: 42"));
        assert!(s.contains("clock_info: ClockInfo {"));
        assert!(s.contains("clock: 99"));
        assert!(s.contains("safe: true"));
    }
}

impl_marshal!(TimeInfo);

impl std::fmt::Display for TimeInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TimeInfo {{ time: {}, clock_info: {} }}",
            self.time, self.clock_info
        )
    }
}
