use crate::types::constants::*;

/// Owner or platform authorization (`TPMI_RH_PROVISION`).
#[doc(alias = "TPMI_RH_PROVISION")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provision {
    /// `TPM_RH_OWNER`.
    Owner,
    /// `TPM_RH_PLATFORM`.
    Platform,
}

impl Provision {
    /// TPM handle value.
    pub const fn value(self) -> u32 {
        match self {
            Self::Owner => TPM_RH_OWNER,
            Self::Platform => TPM_RH_PLATFORM,
        }
    }
}
