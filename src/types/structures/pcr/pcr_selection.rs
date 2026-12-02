//! One bank PCR selection (`TPMS_PCR_SELECTION`).

use super::PcrSlot;
use crate::types::error::{Error, Result};
use crate::types::interface_types::HashingAlgorithm;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// One bank selection (`TPMS_PCR_SELECTION`).
#[doc(alias = "TPMS_PCR_SELECTION")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrSelection {
    hash: HashingAlgorithm,
    select: Vec<u8>,
}

impl PcrSelection {
    /// Select `slots` in `hash`'s bank (`sizeofSelect` = 3, or 4 above PCR 23).
    pub fn new(hash: HashingAlgorithm, slots: &[PcrSlot]) -> Self {
        let size = if slots.iter().any(|s| s.index() > 23) {
            4
        } else {
            3
        };
        let mut select = vec![0u8; size];
        for s in slots {
            let i = s.index();
            select[usize::from(i / 8)] |= 1 << (i % 8);
        }
        Self { hash, select }
    }

    /// Bank hash algorithm.
    pub fn hash(&self) -> HashingAlgorithm {
        self.hash
    }

    /// Selected PCR indices in ascending order.
    pub fn indices(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for (byte, bits) in self.select.iter().enumerate() {
            for bit in 0..8u8 {
                if bits & (1 << bit) != 0 {
                    v.push(byte as u8 * 8 + bit);
                }
            }
        }
        v
    }

    /// Raw `pcrSelect` bitmap.
    pub fn select_bytes(&self) -> &[u8] {
        &self.select
    }
}

impl Encode for PcrSelection {
    fn encode(&self, out: &mut Vec<u8>) {
        self.hash.encode(out);
        (self.select.len() as u8).encode(out);
        out.extend_from_slice(&self.select);
    }
}

impl Decode for PcrSelection {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let hash = HashingAlgorithm::decode(r)?;
        let n = usize::from(r.u8()?);
        if n > 32 {
            return Err(Error::invalid("PCR sizeofSelect too large"));
        }
        Ok(Self {
            hash,
            select: r.bytes(n)?.to_vec(),
        })
    }
}

impl_marshal!(PcrSelection);
