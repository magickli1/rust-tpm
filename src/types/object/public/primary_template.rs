//! Default primary-key templates from TCG profiles.
//!
//! - **EK:** TCG EK Credential Profile for TPM Family 2.0 (Annex B default
//!   templates L-1/L-2 and H-1…H-7).
//! - **IAK / IDevID:** TCG TPM 2.0 Keys for Device Identity and Attestation
//!   (ECC NIST P-256 defaults used by this crate).

use crate::types::algorithm::ecc::{EccParameter, EccPoint};
use crate::types::algorithm::rsa::PublicKeyRsa;
use crate::types::algorithm::schemes::{AsymmetricScheme, KdfScheme};
use crate::types::algorithm::symmetric::SymmetricDefinition;
use crate::types::attributes::ObjectAttributes;
use crate::types::error::Result;
use crate::types::interface_types::{EccCurve, HashingAlgorithm};
use crate::types::structures::digest::Digest;

use super::{Public, PublicBuilder, PublicParameters, PublicUnique};

/// PolicyA (SHA-256): `TPM2_PolicySecret(TPM_RH_ENDORSEMENT)`.
const POLICY_A_SHA256: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
    0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
];

/// PolicyB (SHA-256): PolicyOR(PolicyA, PolicyAuthorizeNV).
const POLICY_B_SHA256: [u8; 32] = [
    0xCA, 0x3D, 0x0A, 0x99, 0xA2, 0xB9, 0x39, 0x06, 0xF7, 0xA3, 0x34, 0x24, 0x14, 0xEF, 0xCF, 0xB3,
    0xA3, 0x85, 0xD4, 0x4C, 0xD1, 0xFD, 0x45, 0x90, 0x89, 0xD1, 0x9B, 0x50, 0x71, 0xC0, 0xB7, 0xA0,
];

/// PolicyB (SHA-384).
const POLICY_B_SHA384: [u8; 48] = [
    0xB2, 0x6E, 0x7D, 0x28, 0xD1, 0x1A, 0x50, 0xBC, 0x53, 0xD8, 0x82, 0xBC, 0xF5, 0xFD, 0x3A, 0x1A,
    0x07, 0x41, 0x48, 0xBB, 0x35, 0xD3, 0xB4, 0xE4, 0xCB, 0x1C, 0x0A, 0xD9, 0xBD, 0xE4, 0x19, 0xCA,
    0xCB, 0x47, 0xBA, 0x09, 0x69, 0x96, 0x46, 0x15, 0x0F, 0x9F, 0xC0, 0x00, 0xF3, 0xF8, 0x0E, 0x12,
];

/// PolicyB (SHA-512).
const POLICY_B_SHA512: [u8; 64] = [
    0xB8, 0x22, 0x1C, 0xA6, 0x9E, 0x85, 0x50, 0xA4, 0x91, 0x4D, 0xE3, 0xFA, 0xA6, 0xA1, 0x8C, 0x07,
    0x2C, 0xC0, 0x12, 0x08, 0x07, 0x3A, 0x92, 0x8D, 0x5D, 0x66, 0xD5, 0x9E, 0xF7, 0x9E, 0x49, 0xA4,
    0x29, 0xC4, 0x1A, 0x6B, 0x26, 0x95, 0x71, 0xD5, 0x7E, 0xDB, 0x25, 0xFB, 0xDB, 0x18, 0x38, 0x42,
    0x56, 0x08, 0xB4, 0x13, 0xCD, 0x61, 0x6A, 0x5F, 0x6D, 0xB5, 0xB6, 0x07, 0x1A, 0xF9, 0x9B, 0xEA,
];

/// PolicyB (SM3-256).
const POLICY_B_SM3_256: [u8; 32] = [
    0x16, 0x78, 0x60, 0xA3, 0x5F, 0x2C, 0x5C, 0x35, 0x67, 0xF9, 0xC9, 0x27, 0xAC, 0x56, 0xC0, 0x32,
    0xF3, 0xB3, 0xA6, 0x46, 0x2F, 0x8D, 0x03, 0x79, 0x98, 0xE7, 0xA1, 0x0F, 0x77, 0xFA, 0x45, 0x4A,
];

/// EK Low-Range attributes (PolicyA): no `userWithAuth`, `noDA` clear.
const EK_ATTRS_A: ObjectAttributes = ObjectAttributes::from_bits(
    ObjectAttributes::FIXED_TPM.bits()
        | ObjectAttributes::FIXED_PARENT.bits()
        | ObjectAttributes::SENSITIVE_DATA_ORIGIN.bits()
        | ObjectAttributes::ADMIN_WITH_POLICY.bits()
        | ObjectAttributes::RESTRICTED.bits()
        | ObjectAttributes::DECRYPT.bits(),
);

/// EK High-Range attributes (PolicyB): `userWithAuth` set.
const EK_ATTRS_B: ObjectAttributes =
    ObjectAttributes::from_bits(EK_ATTRS_A.bits() | ObjectAttributes::USER_WITH_AUTH.bits());

/// Restricted IAK signing attributes (`fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|sign`).
const IAK_ATTRS: ObjectAttributes =
    ObjectAttributes::from_bits(crate::types::attributes::TPMA_OBJECT_IAK_SIGN);

/// Unrestricted IDevID signing attributes (`fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|sign`).
const IDEVID_ATTRS: ObjectAttributes = ObjectAttributes::from_bits(0x0004_0072);

fn digest_policy(bytes: &[u8]) -> Result<Digest> {
    Digest::try_from(bytes.to_vec())
}

fn rsa_unique_zeros(bytes: usize) -> Result<PublicUnique> {
    Ok(PublicUnique::Rsa(PublicKeyRsa::try_from(vec![0u8; bytes])?))
}

fn ecc_unique_zeros(coord_bytes: usize) -> Result<PublicUnique> {
    Ok(PublicUnique::Ecc(EccPoint {
        x: EccParameter::try_from(vec![0u8; coord_bytes])?,
        y: EccParameter::try_from(vec![0u8; coord_bytes])?,
    }))
}

fn ek_rsa(
    key_bits: u16,
    name_alg: HashingAlgorithm,
    symmetric: SymmetricDefinition,
    attrs: ObjectAttributes,
    policy: &[u8],
    unique_bytes: usize,
) -> Result<Public> {
    PublicBuilder::new(PublicParameters::Rsa {
        symmetric,
        scheme: AsymmetricScheme::Null,
        key_bits,
        exponent: 0,
    })
    .with_name_alg(name_alg)
    .with_object_attributes(attrs)
    .with_auth_policy(digest_policy(policy)?)
    .with_unique(rsa_unique_zeros(unique_bytes)?)
    .build()
}

fn ek_ecc(
    curve: EccCurve,
    name_alg: HashingAlgorithm,
    symmetric: SymmetricDefinition,
    attrs: ObjectAttributes,
    policy: &[u8],
    coord_bytes: usize,
) -> Result<Public> {
    PublicBuilder::new(PublicParameters::Ecc {
        symmetric,
        scheme: AsymmetricScheme::Null,
        curve,
        kdf: KdfScheme::Null,
    })
    .with_name_alg(name_alg)
    .with_object_attributes(attrs)
    .with_auth_policy(digest_policy(policy)?)
    .with_unique(ecc_unique_zeros(coord_bytes)?)
    .build()
}

/// Built-in primary-key templates (TCG default profiles).
///
/// Storage SRK-style helpers remain on [`super::PublicBuilder::ecc_storage`] /
/// [`super::PublicBuilder::rsa_storage`] and are not part of this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrimaryTemplate {
    /// EK Credential Profile **L-1**: RSA-2048, PolicyA (SHA-256), Low Range.
    EkRsa2048L1,
    /// EK Credential Profile **L-2**: ECC NIST P-256, PolicyA (SHA-256), Low Range.
    EkEccNistP256L2,
    /// EK Credential Profile **H-1**: RSA-2048, PolicyB (SHA-256), High Range.
    EkRsa2048H1,
    /// EK Credential Profile **H-2**: ECC NIST P-256, PolicyB (SHA-256), High Range.
    EkEccNistP256H2,
    /// EK Credential Profile **H-3**: ECC NIST P-384, PolicyB (SHA-384).
    EkEccNistP384H3,
    /// EK Credential Profile **H-4**: ECC NIST P-521, PolicyB (SHA-512).
    EkEccNistP521H4,
    /// EK Credential Profile **H-5**: ECC SM2 P-256, PolicyB (SM3-256).
    EkEccSm2P256H5,
    /// EK Credential Profile **H-6**: RSA-3072, PolicyB (SHA-384).
    EkRsa3072H6,
    /// EK Credential Profile **H-7**: RSA-4096, PolicyB (SHA-384).
    EkRsa4096H7,
    /// Device Identity: ECC NIST P-256 restricted signing IAK.
    IakEccNistP256,
    /// Device Identity: ECC NIST P-256 unrestricted signing IDevID.
    IdevidEccNistP256,
}

impl PrimaryTemplate {
    /// `TPMT_PUBLIC` for this template (`unique` zero-filled as in the profile).
    ///
    /// Pass the result to [`crate::Context::create_primary`], or use the higher-level
    /// helpers [`crate::identity::create_ek_ecc`] / [`crate::identity::create_iak_ecc`].
    /// Pair with [`crate::identity::IdentityStorage::for_primary_template`] when you
    /// also need the default certificate NV index and persistent handle.
    ///
    /// # Examples
    ///
    /// ```
    /// use rust_tpm::{Marshal, PrimaryTemplate};
    ///
    /// let public = PrimaryTemplate::EkEccNistP256H2.to_public().unwrap();
    /// assert!(!public.to_tpm_bytes().is_empty());
    /// ```
    ///
    /// Feed into `TPM2_CreatePrimary` (needs a live TPM):
    ///
    /// ```no_run
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{
    ///     Data, Hierarchy, PcrSelectionList, PrimaryTemplate, SensitiveCreate, StartupType,
    /// };
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    /// let _ek = ctx.create_primary(
    ///     Hierarchy::Endorsement,
    ///     SensitiveCreate::default(),
    ///     PrimaryTemplate::EkEccNistP256H2.to_public()?,
    ///     Data::default(),
    ///     PcrSelectionList::default(),
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn to_public(self) -> Result<Public> {
        match self {
            Self::EkRsa2048L1 => ek_rsa(
                2048,
                HashingAlgorithm::Sha256,
                SymmetricDefinition::AES_128_CFB,
                EK_ATTRS_A,
                &POLICY_A_SHA256,
                256,
            ),
            Self::EkEccNistP256L2 => ek_ecc(
                EccCurve::NistP256,
                HashingAlgorithm::Sha256,
                SymmetricDefinition::AES_128_CFB,
                EK_ATTRS_A,
                &POLICY_A_SHA256,
                32,
            ),
            Self::EkRsa2048H1 => ek_rsa(
                2048,
                HashingAlgorithm::Sha256,
                SymmetricDefinition::AES_128_CFB,
                EK_ATTRS_B,
                &POLICY_B_SHA256,
                256,
            ),
            Self::EkEccNistP256H2 => ek_ecc(
                EccCurve::NistP256,
                HashingAlgorithm::Sha256,
                SymmetricDefinition::AES_128_CFB,
                EK_ATTRS_B,
                &POLICY_B_SHA256,
                32,
            ),
            Self::EkEccNistP384H3 => ek_ecc(
                EccCurve::NistP384,
                HashingAlgorithm::Sha384,
                SymmetricDefinition::AES_256_CFB,
                EK_ATTRS_B,
                &POLICY_B_SHA384,
                48,
            ),
            Self::EkEccNistP521H4 => ek_ecc(
                EccCurve::NistP521,
                HashingAlgorithm::Sha512,
                SymmetricDefinition::AES_256_CFB,
                EK_ATTRS_B,
                &POLICY_B_SHA512,
                66,
            ),
            Self::EkEccSm2P256H5 => ek_ecc(
                EccCurve::Sm2P256,
                HashingAlgorithm::Sm3_256,
                SymmetricDefinition::SM4_128_CFB,
                EK_ATTRS_B,
                &POLICY_B_SM3_256,
                32,
            ),
            Self::EkRsa3072H6 => ek_rsa(
                3072,
                HashingAlgorithm::Sha384,
                SymmetricDefinition::AES_256_CFB,
                EK_ATTRS_B,
                &POLICY_B_SHA384,
                384,
            ),
            Self::EkRsa4096H7 => ek_rsa(
                4096,
                HashingAlgorithm::Sha384,
                SymmetricDefinition::AES_256_CFB,
                EK_ATTRS_B,
                &POLICY_B_SHA384,
                512,
            ),
            Self::IakEccNistP256 => PublicBuilder::new(PublicParameters::Ecc {
                symmetric: SymmetricDefinition::Null,
                scheme: AsymmetricScheme::EcDsa(HashingAlgorithm::Sha256),
                curve: EccCurve::NistP256,
                kdf: KdfScheme::Null,
            })
            .with_object_attributes(IAK_ATTRS)
            .build(),
            Self::IdevidEccNistP256 => PublicBuilder::new(PublicParameters::Ecc {
                symmetric: SymmetricDefinition::Null,
                scheme: AsymmetricScheme::EcDsa(HashingAlgorithm::Sha256),
                curve: EccCurve::NistP256,
                kdf: KdfScheme::Null,
            })
            .with_object_attributes(IDEVID_ATTRS)
            .build(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::marshal::Marshal;

    /// TPMT_PUBLIC for L-1 from Coconut-SVSM / TCG EK Credential Profile.
    const L1_TPMT_PUBLIC: &[u8] = &[
        0x00, 0x01, 0x00, 0x0B, 0x00, 0x03, 0x00, 0xb2, 0x00, 0x20, 0x83, 0x71, 0x97, 0x67, 0x44,
        0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24, 0xfd, 0x52, 0xd7, 0x6e,
        0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa, 0x00, 0x06, 0x00,
        0x80, 0x00, 0x43, 0x00, 0x10, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
    ];

    #[test]
    fn ek_rsa2048_l1_matches_profile_prefix() {
        let public = PrimaryTemplate::EkRsa2048L1.to_public().unwrap();
        let bytes = public.to_tpm_bytes();
        assert!(
            bytes.starts_with(L1_TPMT_PUBLIC),
            "L-1 prefix mismatch: got {:02x?}",
            &bytes[..L1_TPMT_PUBLIC.len().min(bytes.len())]
        );
        assert_eq!(bytes.len(), L1_TPMT_PUBLIC.len() + 256);
        assert!(bytes[L1_TPMT_PUBLIC.len()..].iter().all(|&b| b == 0));
    }

    #[test]
    fn ek_ecc_p256_l2_has_policy_a_and_zero_unique() {
        let public = PrimaryTemplate::EkEccNistP256L2.to_public().unwrap();
        assert_eq!(public.auth_policy().as_bytes(), POLICY_A_SHA256);
        assert_eq!(public.object_attributes().bits(), EK_ATTRS_A.bits());
        match public.unique() {
            PublicUnique::Ecc(p) => {
                assert_eq!(p.x.as_bytes(), &[0u8; 32]);
                assert_eq!(p.y.as_bytes(), &[0u8; 32]);
            }
            other => panic!("unexpected unique {other:?}"),
        }
    }

    #[test]
    fn ek_high_range_h1_h2_use_policy_b_and_user_with_auth() {
        let h1 = PrimaryTemplate::EkRsa2048H1.to_public().unwrap();
        assert_eq!(h1.auth_policy().as_bytes(), POLICY_B_SHA256);
        assert!(h1
            .object_attributes()
            .contains(ObjectAttributes::USER_WITH_AUTH));

        let h2 = PrimaryTemplate::EkEccNistP256H2.to_public().unwrap();
        assert_eq!(h2.auth_policy().as_bytes(), POLICY_B_SHA256);
        assert!(h2
            .object_attributes()
            .contains(ObjectAttributes::USER_WITH_AUTH));
    }

    #[test]
    fn all_default_templates_build() {
        for t in [
            PrimaryTemplate::EkRsa2048L1,
            PrimaryTemplate::EkEccNistP256L2,
            PrimaryTemplate::EkRsa2048H1,
            PrimaryTemplate::EkEccNistP256H2,
            PrimaryTemplate::EkEccNistP384H3,
            PrimaryTemplate::EkEccNistP521H4,
            PrimaryTemplate::EkEccSm2P256H5,
            PrimaryTemplate::EkRsa3072H6,
            PrimaryTemplate::EkRsa4096H7,
            PrimaryTemplate::IakEccNistP256,
            PrimaryTemplate::IdevidEccNistP256,
        ] {
            t.to_public().unwrap_or_else(|e| panic!("{t:?}: {e}"));
        }
    }
}
