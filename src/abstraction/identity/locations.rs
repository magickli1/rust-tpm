//! Readable defaults for certificate NV indexes and persistent key handles.
//!
//! Defaults follow the TCG EK Credential Profile and *TPM 2.0 Keys for Device
//! Identity and Attestation* v1.10r9. Every field can be overridden with
//! [`IdentityStorage::with_cert_nv`] / [`IdentityStorage::with_key_persistent`].

use crate::abstraction::identity::nv_indexes::{
    HANDLE_EK_ECC_PERSISTENT, HANDLE_EK_PERSISTENT_TCG, HANDLE_IAK_PERSISTENT,
    HANDLE_IDEVID_PERSISTENT, NV_EK_CERT_ECC, NV_EK_CERT_ECC_NIST_P256_H2,
    NV_EK_CERT_ECC_NIST_P384_H3, NV_EK_CERT_ECC_NIST_P521_H4, NV_EK_CERT_ECC_SM2_P256_H5,
    NV_EK_CERT_RSA, NV_EK_CERT_RSA2048_H1, NV_EK_CERT_RSA3072_H6, NV_EK_CERT_RSA4096_H7,
    NV_IAK_CERT_CHAIN_START, NV_IDEVID_CERT_CHAIN_START,
};
use crate::types::PrimaryTemplate;

/// Suggested pair: where the certificate lives (NV) and where the key is persisted.
///
/// This is a defaults bundle (NV index + persistent handle), not a key factory.
/// Build keys with helpers such as [`super::create_ek_ecc`] /
/// [`super::create_iak_ecc`], then use [`Self::key_persistent`] with
/// `persist_to` or [`super::read_certificate_at`] with the same value.
///
/// # Examples
///
/// ```
/// use rust_tpm::abstraction::identity::IdentityStorage;
/// use rust_tpm::PrimaryTemplate;
///
/// // Defaults for the H-2 ECC EK (cert NV + persistent handle).
/// let storage = IdentityStorage::for_primary_template(PrimaryTemplate::EkEccNistP256H2);
/// assert_eq!(storage, IdentityStorage::ek_ecc_nist_p256_h2());
///
/// // Override either field when a platform uses non-TCG indexes.
/// let custom = storage.with_cert_nv(0x01C9_00AA);
/// assert_eq!(custom.cert_nv_index, 0x01C9_00AA);
/// assert_eq!(custom.key_persistent, storage.key_persistent);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityStorage {
    /// NV index holding the X.509 certificate (DER).
    pub cert_nv_index: u32,
    /// Persistent object handle for the key (`TPM2_EvictControl` target).
    pub key_persistent: u32,
}

impl IdentityStorage {
    /// Low-Range RSA-2048 EK (L-1 cert + TCG EK persistent handle).
    #[must_use]
    pub const fn ek_rsa2048_l1() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_RSA,
            key_persistent: HANDLE_EK_PERSISTENT_TCG,
        }
    }

    /// Low-Range ECC NIST P-256 EK (L-2 cert + common ECC EK handle).
    #[must_use]
    pub const fn ek_ecc_nist_p256_l2() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_ECC,
            key_persistent: HANDLE_EK_ECC_PERSISTENT,
        }
    }

    /// High-Range RSA-2048 EK (H-1).
    #[must_use]
    pub const fn ek_rsa2048_h1() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_RSA2048_H1,
            key_persistent: HANDLE_EK_PERSISTENT_TCG,
        }
    }

    /// High-Range ECC NIST P-256 EK (H-2).
    #[must_use]
    pub const fn ek_ecc_nist_p256_h2() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_ECC_NIST_P256_H2,
            key_persistent: HANDLE_EK_ECC_PERSISTENT,
        }
    }

    /// High-Range ECC NIST P-384 EK (H-3).
    #[must_use]
    pub const fn ek_ecc_nist_p384_h3() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_ECC_NIST_P384_H3,
            key_persistent: HANDLE_EK_ECC_PERSISTENT,
        }
    }

    /// High-Range ECC NIST P-521 EK (H-4).
    #[must_use]
    pub const fn ek_ecc_nist_p521_h4() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_ECC_NIST_P521_H4,
            key_persistent: HANDLE_EK_ECC_PERSISTENT,
        }
    }

    /// High-Range ECC SM2 P-256 EK (H-5).
    #[must_use]
    pub const fn ek_ecc_sm2_p256_h5() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_ECC_SM2_P256_H5,
            key_persistent: HANDLE_EK_ECC_PERSISTENT,
        }
    }

    /// High-Range RSA-3072 EK (H-6).
    #[must_use]
    pub const fn ek_rsa3072_h6() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_RSA3072_H6,
            key_persistent: HANDLE_EK_PERSISTENT_TCG,
        }
    }

    /// High-Range RSA-4096 EK (H-7).
    #[must_use]
    pub const fn ek_rsa4096_h7() -> Self {
        Self {
            cert_nv_index: NV_EK_CERT_RSA4096_H7,
            key_persistent: HANDLE_EK_PERSISTENT_TCG,
        }
    }

    /// IAK: Table 4 chain start plus the Table 2 persistent handle.
    #[must_use]
    pub const fn iak_ecc_nist_p256() -> Self {
        Self {
            cert_nv_index: NV_IAK_CERT_CHAIN_START,
            key_persistent: HANDLE_IAK_PERSISTENT,
        }
    }

    /// IDevID: Table 4 chain start plus the Table 2 persistent handle.
    #[must_use]
    pub const fn idevid_ecc_nist_p256() -> Self {
        Self {
            cert_nv_index: NV_IDEVID_CERT_CHAIN_START,
            key_persistent: HANDLE_IDEVID_PERSISTENT,
        }
    }

    /// Map a [`PrimaryTemplate`] to its default storage locations.
    ///
    /// See the [`IdentityStorage`] type-level examples for defaults and overrides.
    #[must_use]
    pub const fn for_primary_template(template: PrimaryTemplate) -> Self {
        match template {
            PrimaryTemplate::EkRsa2048L1 => Self::ek_rsa2048_l1(),
            PrimaryTemplate::EkEccNistP256L2 => Self::ek_ecc_nist_p256_l2(),
            PrimaryTemplate::EkRsa2048H1 => Self::ek_rsa2048_h1(),
            PrimaryTemplate::EkEccNistP256H2 => Self::ek_ecc_nist_p256_h2(),
            PrimaryTemplate::EkEccNistP384H3 => Self::ek_ecc_nist_p384_h3(),
            PrimaryTemplate::EkEccNistP521H4 => Self::ek_ecc_nist_p521_h4(),
            PrimaryTemplate::EkEccSm2P256H5 => Self::ek_ecc_sm2_p256_h5(),
            PrimaryTemplate::EkRsa3072H6 => Self::ek_rsa3072_h6(),
            PrimaryTemplate::EkRsa4096H7 => Self::ek_rsa4096_h7(),
            PrimaryTemplate::IakEccNistP256 => Self::iak_ecc_nist_p256(),
            PrimaryTemplate::IdevidEccNistP256 => Self::idevid_ecc_nist_p256(),
        }
    }

    /// Override the certificate NV index.
    #[must_use]
    pub const fn with_cert_nv(mut self, cert_nv_index: u32) -> Self {
        self.cert_nv_index = cert_nv_index;
        self
    }

    /// Override the persistent key handle.
    #[must_use]
    pub const fn with_key_persistent(mut self, key_persistent: u32) -> Self {
        self.key_persistent = key_persistent;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_mapping_and_overrides() {
        let h2 = IdentityStorage::for_primary_template(PrimaryTemplate::EkEccNistP256H2);
        assert_eq!(h2.cert_nv_index, NV_EK_CERT_ECC_NIST_P256_H2);
        assert_eq!(h2.key_persistent, HANDLE_EK_ECC_PERSISTENT);

        let custom = h2
            .with_cert_nv(0x01C9_00AA)
            .with_key_persistent(0x8102_00BB);
        assert_eq!(custom.cert_nv_index, 0x01C9_00AA);
        assert_eq!(custom.key_persistent, 0x8102_00BB);

        let idev = IdentityStorage::idevid_ecc_nist_p256();
        assert_eq!(idev.cert_nv_index, NV_IDEVID_CERT_CHAIN_START);
        assert_eq!(idev.key_persistent, HANDLE_IDEVID_PERSISTENT);
    }
}
