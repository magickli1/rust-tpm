use super::macros::handle_type;
use crate::types::constants::{TPM_HT_HMAC_SESSION, TPM_HT_POLICY_SESSION};

handle_newtype!(
    /// HMAC or policy session handle (`TPMI_SH_AUTH_SESSION`).
    #[doc(alias = "TPMI_SH_AUTH_SESSION")]
    SessionHandle
);

ranged!(
    SessionHandle,
    "session handle must be 0x02… or 0x03…",
    |raw| matches!(
        handle_type(raw),
        TPM_HT_HMAC_SESSION | TPM_HT_POLICY_SESSION
    )
);
