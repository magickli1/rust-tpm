use super::macros::handle_type;
use crate::types::constants::*;

handle_newtype!(
    /// NV index handle (`TPMI_RH_NV_INDEX`, `0x01xxxxxx`).
    #[doc(alias = "TPMI_RH_NV_INDEX")]
    NvIndexHandle
);

ranged!(
    NvIndexHandle,
    "NV index handle must be in 0x01000000..=0x01FFFFFF",
    |raw| handle_type(raw) == TPM_HT_NV_INDEX
);
