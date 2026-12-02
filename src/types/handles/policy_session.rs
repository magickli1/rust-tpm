use super::macros::handle_type;
use crate::types::constants::*;

handle_newtype!(
    /// Policy or trial session handle (`TPMI_SH_POLICY`).
    #[doc(alias = "TPMI_SH_POLICY")]
    PolicySession
);

ranged!(
    PolicySession,
    "policy session handle must be 0x03…",
    |raw| handle_type(raw) == TPM_HT_POLICY_SESSION
);
