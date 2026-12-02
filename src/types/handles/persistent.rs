use super::macros::handle_type;
use crate::types::constants::*;

handle_newtype!(
    /// Persistent object handle (`TPMI_DH_PERSISTENT`, `0x81xxxxxx`).
    #[doc(alias = "TPMI_DH_PERSISTENT")]
    Persistent
);

ranged!(
    Persistent,
    "persistent handle must be in 0x81000000..=0x81FFFFFF",
    |raw| handle_type(raw) == TPM_HT_PERSISTENT
);
