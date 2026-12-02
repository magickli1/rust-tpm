//! Object attributes (`TPMA_OBJECT`).

use std::ops::BitOr;

/// Object attributes (`TPMA_OBJECT`).
#[doc(alias = "TPMA_OBJECT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ObjectAttributes(u32);

impl ObjectAttributes {
    /// `fixedTPM`
    pub const FIXED_TPM: Self = Self(1 << 1);
    /// `stClear`
    pub const ST_CLEAR: Self = Self(1 << 2);
    /// `fixedParent`
    pub const FIXED_PARENT: Self = Self(1 << 4);
    /// `sensitiveDataOrigin`
    pub const SENSITIVE_DATA_ORIGIN: Self = Self(1 << 5);
    /// `userWithAuth`
    pub const USER_WITH_AUTH: Self = Self(1 << 6);
    /// `adminWithPolicy`
    pub const ADMIN_WITH_POLICY: Self = Self(1 << 7);
    /// `userWithPolicy`
    pub const USER_WITH_POLICY: Self = Self(1 << 22);
    /// `noDA`
    pub const NO_DA: Self = Self(1 << 10);
    /// `encryptedDuplication`
    pub const ENCRYPTED_DUPLICATION: Self = Self(1 << 11);
    /// `restricted`
    pub const RESTRICTED: Self = Self(1 << 16);
    /// `decrypt`
    pub const DECRYPT: Self = Self(1 << 17);
    /// `sign` / `encrypt`
    pub const SIGN_ENCRYPT: Self = Self(1 << 18);
    /// `x509sign`
    pub const X509_SIGN: Self = Self(1 << 19);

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

impl BitOr for ObjectAttributes {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_flags() {
        assert_eq!(
            (ObjectAttributes::FIXED_TPM | ObjectAttributes::ST_CLEAR).bits(),
            0b110
        );
        assert!(!ObjectAttributes::X509_SIGN.contains(ObjectAttributes::ENCRYPTED_DUPLICATION));
    }
}
