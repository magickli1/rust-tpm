//! One PCR index slot (logical helper for `TPMS_PCR_SELECTION`).

use crate::types::error::{Error, Result};

/// Highest PCR index addressable by this crate (`sizeofSelect` ≤ 4).
const MAX_PCR: u8 = 31;

/// One PCR index (`0..=31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PcrSlot(u8);

impl PcrSlot {
    /// PCR index.
    pub const fn index(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for PcrSlot {
    type Error = Error;
    fn try_from(index: u8) -> Result<Self> {
        if index > MAX_PCR {
            return Err(Error::invalid("PCR index out of 0..31"));
        }
        Ok(Self(index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_bounds() {
        assert_eq!(PcrSlot::try_from(5).unwrap().index(), 5);
        assert!(PcrSlot::try_from(32).is_err());
    }
}
