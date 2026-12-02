use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::marshal::{Decode, Encode, Reader};

/// Hierarchy selector (`TPMI_RH_HIERARCHY`, nullable via [`Hierarchy::Null`]).
#[doc(alias = "TPMI_RH_HIERARCHY")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hierarchy {
    /// Storage hierarchy (`TPM_RH_OWNER`).
    Owner,
    /// Endorsement hierarchy.
    Endorsement,
    /// Platform hierarchy.
    Platform,
    /// `TPM_RH_NULL`.
    Null,
}

impl Hierarchy {
    /// TPM handle value.
    pub const fn value(self) -> u32 {
        match self {
            Self::Owner => TPM_RH_OWNER,
            Self::Endorsement => TPM_RH_ENDORSEMENT,
            Self::Platform => TPM_RH_PLATFORM,
            Self::Null => TPM_RH_NULL,
        }
    }
}

impl TryFrom<u32> for Hierarchy {
    type Error = Error;
    fn try_from(raw: u32) -> Result<Self> {
        Ok(match raw {
            TPM_RH_OWNER => Self::Owner,
            TPM_RH_ENDORSEMENT => Self::Endorsement,
            TPM_RH_PLATFORM => Self::Platform,
            TPM_RH_NULL => Self::Null,
            _ => return Err(Error::invalid("not a hierarchy handle")),
        })
    }
}

impl Encode for Hierarchy {
    fn encode(&self, out: &mut Vec<u8>) {
        self.value().encode(out);
    }
}

impl Decode for Hierarchy {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Self::try_from(r.u32()?)
    }
}
