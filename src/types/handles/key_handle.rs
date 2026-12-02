use super::macros::handle_type;
use crate::types::constants::{TPM_HT_PERSISTENT, TPM_HT_TRANSIENT};

handle_newtype!(
    /// Loaded key or object (`TPMI_DH_OBJECT`): transient or persistent.
    #[doc(alias = "TPMI_DH_OBJECT")]
    KeyHandle
);

ranged!(
    KeyHandle,
    "key handle must be transient (0x80…) or persistent (0x81…)",
    |raw| matches!(handle_type(raw), TPM_HT_TRANSIENT | TPM_HT_PERSISTENT)
);
