use crate::types::constants::*;
use crate::types::handles::NvIndexHandle;

/// NV authorization entity (`TPMI_RH_NV_AUTH`).
#[doc(alias = "TPMI_RH_NV_AUTH")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NvAuth {
    /// Owner authorization.
    Owner,
    /// Platform authorization.
    Platform,
    /// The index's own authValue / policy.
    NvIndex(NvIndexHandle),
}

impl NvAuth {
    /// TPM handle value.
    pub fn value(self) -> u32 {
        match self {
            Self::Owner => TPM_RH_OWNER,
            Self::Platform => TPM_RH_PLATFORM,
            Self::NvIndex(h) => h.value(),
        }
    }
}
