use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::marshal::{Decode, Encode, Reader};

use super::{Hierarchy, Provision};

/// Any permanent authorization handle (`TPMI_RH_ENABLES`, `_HIERARCHY_AUTH`,
/// `_CLEAR`, `_LOCKOUT`, `_PLATFORM`, `_ENDORSEMENT`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthHandle {
    /// `TPM_RH_OWNER`.
    Owner,

    /// `TPM_RH_ENDORSEMENT`.
    Endorsement,

    /// `TPM_RH_PLATFORM`.
    Platform,

    /// `TPM_RH_PLATFORM_NV`.
    PlatformNv,

    /// `TPM_RH_LOCKOUT`.
    Lockout,

    /// `TPM_RH_NULL`.
    Null,
}

impl AuthHandle {
    /// TPM handle value.
    pub const fn value(self) -> u32 {
        match self {
            Self::Owner => TPM_RH_OWNER,

            Self::Endorsement => TPM_RH_ENDORSEMENT,

            Self::Platform => TPM_RH_PLATFORM,

            Self::PlatformNv => TPM_RH_PLATFORM_NV,

            Self::Lockout => TPM_RH_LOCKOUT,

            Self::Null => TPM_RH_NULL,
        }
    }
}

impl TryFrom<u32> for AuthHandle {
    type Error = Error;

    fn try_from(raw: u32) -> Result<Self> {
        Ok(match raw {
            TPM_RH_OWNER => Self::Owner,

            TPM_RH_ENDORSEMENT => Self::Endorsement,

            TPM_RH_PLATFORM => Self::Platform,

            TPM_RH_PLATFORM_NV => Self::PlatformNv,

            TPM_RH_LOCKOUT => Self::Lockout,

            TPM_RH_NULL => Self::Null,

            _ => return Err(Error::invalid("not a permanent auth handle")),
        })
    }
}

impl Encode for AuthHandle {
    fn encode(&self, out: &mut Vec<u8>) {
        self.value().encode(out);
    }
}

impl Decode for AuthHandle {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Self::try_from(r.u32()?)
    }
}

impl From<Hierarchy> for AuthHandle {
    fn from(h: Hierarchy) -> Self {
        match h {
            Hierarchy::Owner => Self::Owner,

            Hierarchy::Endorsement => Self::Endorsement,

            Hierarchy::Platform => Self::Platform,

            Hierarchy::Null => Self::Null,
        }
    }
}

impl From<Provision> for AuthHandle {
    fn from(p: Provision) -> Self {
        match p {
            Provision::Owner => Self::Owner,

            Provision::Platform => Self::Platform,
        }
    }
}
