//! NV index attributes (`TPMA_NV`).

use std::ops::BitOr;

/// NV index attributes (`TPMA_NV`).
#[doc(alias = "TPMA_NV")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NvIndexAttributes(u32);

impl NvIndexAttributes {
    /// `PPWRITE`
    pub const PPWRITE: Self = Self(1 << 0);
    /// `OWNERWRITE`
    pub const OWNERWRITE: Self = Self(1 << 1);
    /// `AUTHWRITE`
    pub const AUTHWRITE: Self = Self(1 << 2);
    /// `POLICYWRITE`
    pub const POLICYWRITE: Self = Self(1 << 3);
    /// `TPM_NT_COUNTER` in the type field.
    pub const NT_COUNTER: Self = Self(1 << 4);
    /// `TPM_NT_BITS` in the type field.
    pub const NT_BITS: Self = Self(1 << 5);
    /// `TPM_NT_EXTEND` in the type field.
    pub const NT_EXTEND: Self = Self(1 << 6);
    /// `POLICY_DELETE`
    pub const POLICY_DELETE: Self = Self(1 << 10);
    /// `WRITELOCKED`
    pub const WRITELOCKED: Self = Self(1 << 11);
    /// `WRITEALL`
    pub const WRITEALL: Self = Self(1 << 12);
    /// `WRITEDEFINE`
    pub const WRITEDEFINE: Self = Self(1 << 13);
    /// `WRITE_STCLEAR`
    pub const WRITE_STCLEAR: Self = Self(1 << 14);
    /// `GLOBALLOCK`
    pub const GLOBALLOCK: Self = Self(1 << 15);
    /// `PPREAD`
    pub const PPREAD: Self = Self(1 << 16);
    /// `OWNERREAD`
    pub const OWNERREAD: Self = Self(1 << 17);
    /// `AUTHREAD`
    pub const AUTHREAD: Self = Self(1 << 18);
    /// `POLICYREAD`
    pub const POLICYREAD: Self = Self(1 << 19);
    /// `NO_DA`
    pub const NO_DA: Self = Self(1 << 25);
    /// `ORDERLY`
    pub const ORDERLY: Self = Self(1 << 26);
    /// `CLEAR_STCLEAR`
    pub const CLEAR_STCLEAR: Self = Self(1 << 27);
    /// `READLOCKED`
    pub const READLOCKED: Self = Self(1 << 28);
    /// `WRITTEN`
    pub const WRITTEN: Self = Self(1 << 29);
    /// `PLATFORMCREATE`
    pub const PLATFORMCREATE: Self = Self(1 << 30);
    /// `READ_STCLEAR`
    pub const READ_STCLEAR: Self = Self(1 << 31);

    /// Ordinary index read/written with its own authValue (AUTHREAD|AUTHWRITE|NO_DA).
    pub const fn auth_read_write() -> Self {
        Self(Self::AUTHREAD.0 | Self::AUTHWRITE.0 | Self::NO_DA.0)
    }
    /// Ordinary index read/written with owner auth (OWNERREAD|OWNERWRITE|NO_DA).
    pub const fn owner_read_write() -> Self {
        Self(Self::OWNERREAD.0 | Self::OWNERWRITE.0 | Self::NO_DA.0)
    }
    /// Wrap raw bits.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }
    /// Raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }
    /// All bits of `other` are set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for NvIndexAttributes {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}
