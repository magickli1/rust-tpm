//! Clock / counter structures (`TPMS_CLOCK_INFO`, `TPMS_TIME_INFO`).

use crate::types::error::Result;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// Clock state (`TPMS_CLOCK_INFO`).
#[doc(alias = "TPMS_CLOCK_INFO")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockInfo {
    /// Milliseconds the TPM has been powered since last clear.
    pub clock: u64,
    /// TPM reset count.
    pub reset_count: u32,
    /// Restart count.
    pub restart_count: u32,
    /// `clock` has not gone backwards since last reported.
    pub safe: bool,
}

impl Decode for ClockInfo {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            clock: r.u64()?,
            reset_count: r.u32()?,
            restart_count: r.u32()?,
            safe: bool::decode(r)?,
        })
    }
}

impl Encode for ClockInfo {
    fn encode(&self, out: &mut Vec<u8>) {
        self.clock.encode(out);
        self.reset_count.encode(out);
        self.restart_count.encode(out);
        self.safe.encode(out);
    }
}

impl_marshal!(ClockInfo);

impl std::fmt::Display for ClockInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ClockInfo {{ clock: {}, reset_count: {}, restart_count: {}, safe: {} }}",
            self.clock, self.reset_count, self.restart_count, self.safe
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::marshal::{Decode, Encode, Reader};

    #[test]
    fn clock_info_round_trip_and_display() {
        let c = ClockInfo {
            clock: 10,
            reset_count: 1,
            restart_count: 2,
            safe: true,
        };
        let mut out = Vec::new();
        c.encode(&mut out);
        let back = ClockInfo::decode(&mut Reader::new(&out)).unwrap();
        assert_eq!(back, c);
        let s = c.to_string();
        assert!(s.contains("clock: 10"));
        assert!(s.contains("safe: true"));
    }
}
