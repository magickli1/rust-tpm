use super::macros::handle_type;
use crate::types::constants::TPM_HT_PCR;

handle_newtype!(
    /// PCR handle (`TPMI_DH_PCR`).
    #[doc(alias = "TPMI_DH_PCR")]
    PcrHandle
);

ranged!(
    PcrHandle,
    "PCR handle must be in 0..=31",
    |raw| handle_type(raw) == TPM_HT_PCR && raw <= 31
);

impl PcrHandle {
    /// PCR index as a handle.
    pub fn pcr(index: u8) -> crate::types::error::Result<Self> {
        Self::new(u32::from(index))
    }
}
